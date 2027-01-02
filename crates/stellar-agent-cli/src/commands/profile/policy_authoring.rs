//! Editing, signing, and publishing a profile policy.
//!
//! Enrollment always uses the unsigned writer. It leaves any old signature in
//! place for the owner to replace with a separate signing command.
//!
//! For edits that can sign, a root `signature` key selects the signed path,
//! whatever its value. A file without it is a draft. A damaged signature
//! thus never lets a signed policy be edited as a draft.
//!
//! # Signed path
//!
//! The installed body must first verify against the enrolled owner key.
//! Otherwise the new signature would approve an edit that the owner never saw.
//! The preview summarizes the body that the owner is about to sign. Plain lines
//! right before the prompt describe the change.
//!
//! The file, profile, enrolled owner, and pin are compared with the previewed state
//! before the prompt, after it, and before the file is replaced. The owner
//! therefore signs the body used to compute the preview. The seed comes from a
//! terminal prompt only. `profile sign-policy --yes --secret-env` serves unattended
//! signing.
//!
//! A writer reads the file under the authoring lock and holds it until it
//! replaces the file. Otherwise two writers could sign the same sequence
//! number or drop each other's change. A command that previews the file
//! before taking the lock compares it again under the lock.
//!
//! Writers take the authoring lock before the policy-state lock.
//!
//! # Draft path
//!
//! A draft carries no authority, so it needs no seed, keyring, pin or terminal.
//! A new protected profile needs a passkey before `profile enable-protections`
//! signs the draft. Later edits use `profile sign-policy`.
//!
//! # Result
//!
//! An unchanged policy exits `0` with `changed = false` and
//! writes nothing. In that case the pin is not read, so the reported summary is
//! not compared with it. If stdout fails after the file was replaced, the
//! command exits `1` although the change is in the file.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;
use stellar_agent_core::approval::PresenceApprovalCredential;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::WalletError;
use stellar_agent_core::file_lock::HeldFileLock;
use stellar_agent_core::policy::PolicyError;
use stellar_agent_core::policy::pin::{self, PinScope, PinState};
use stellar_agent_core::policy::state_lock::{LOCK_ATTEMPTS, LOCK_RETRY_DELAY};
use stellar_agent_core::policy::v1::approval_credentials::{
    EnrollmentError, append_approval_credential,
};
use stellar_agent_core::policy::v1::canonical::canonical_bytes;
use stellar_agent_core::policy::v1::loader::{
    installed_signing_command, load_signed_policy_text, needs_installation_binding,
};
use stellar_agent_core::policy::v1::presets::{
    AuthorityStatus, RecipientRefusal, SpendingSummary, summarize_for_profile,
};
use stellar_agent_core::policy::v1::schema::protections_item;
use stellar_agent_core::policy::v1::signature::digest;
use stellar_agent_core::policy::v1::{
    parse_approval_credentials, validate_unsigned_policy, validate_unsigned_policy_document,
};
use stellar_agent_core::profile::ResolvedProfileName;
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::name::{
    enable_protections_command, shell_word, sign_policy_command,
};
use stellar_agent_core::profile::owner_key::owner_key_fingerprint;
use stellar_agent_core::profile::ownership::{normalized_path, same_path};
use stellar_agent_core::profile::schema::{
    Profile, default_policy_dir, default_policy_window_state_path_for,
};
use stellar_agent_core::wallet::MlockRequired;
use toml_edit::DocumentMut;
use zeroize::Zeroizing;

use stellar_agent_core::policy::v1::verified::{
    OwnerKeySource, PolicyLoad, acquire_publication_lock, advance_pin_to_signed,
    read_pin_without_creating,
};

use super::init::passkey_step;
use super::policy_check::{BootstrapPolicy, validate_bootstrap_policy};
use super::sign_policy::{
    INVALID_OWNER_SEED, OWNER_SEED_UNLOCK_FAILED, OwnerReadError, POLICY_BODY_INVALID,
    PreparedPolicy, PromptSignError, atomic_write_string, change_owner_hint, prepare_policy,
    read_owner_pubkey, render_with_signature, sign_with_seed_text, write_failure,
};
use crate::common::profile_access::{
    injected_profile_load, profile_access_envelope, reconcile_loaded_profile,
};
use crate::common::render;
use crate::common::spending_preview::{
    SpendingPreview, summary_after_preview, with_shown_preview, write_preview_text,
};
use crate::common::tty::{HiddenLine, read_hidden_line, stdin_and_stderr_are_terminals};

pub(super) const CHANGED_DURING_EDIT: &str = "profile.policy_changed_during_edit";
/// Only version 2 rules can advance the policy pin.
pub(super) const POLICY_VERSION_REQUIRED: &str = "profile.policy_version_required";
const PROMPT_REQUIRED: &str = "profile.policy_owner_prompt_required";
const SEED_PROMPT: &str = "Owner key (hidden): ";
/// The signed body, the public key, the signature and the digest.
type Signed = (String, [u8; 32], [u8; 64], [u8; 32]);

/// The dependencies that tests replace.
struct Dependencies<
    'a,
    LoadProfile,
    InitKeyring,
    IsTerminal,
    ReadPolicy,
    ReadSeed,
    Sign,
    WritePolicy,
> {
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
    is_terminal: IsTerminal,
    /// Used for the first read and for every later comparison.
    read_policy: ReadPolicy,
    read_seed: ReadSeed,
    sign: Sign,
    write_policy: WritePolicy,
    stderr: &'a mut dyn Write,
}

pub(super) type Failure = (&'static str, String);

#[cfg(unix)]
const AUTHORING_LOCK_FILE_MODE: u32 = 0o600;

/// The held authoring lock. Bind it to a name that lives until the policy file
/// is replaced: dropping it releases the lock.
pub(super) struct AuthoringGuard {
    _lock: HeldFileLock,
}

/// Where the policy path came from, so that a refusal names `--file` only when
/// the operator passed it.
#[derive(Clone, Copy)]
pub(super) enum PolicyPathSource {
    ProfileDefault,
    ExplicitFile,
}

/// Builds the refusal for a policy file that cannot be read.
pub(super) fn unreadable_policy_file(source: PolicyPathSource, error: &std::io::Error) -> Failure {
    let subject = match source {
        PolicyPathSource::ProfileDefault => "the profile's policy file",
        PolicyPathSource::ExplicitFile => "the policy file --file names",
    };
    (
        "sign_policy.policy_file_unreadable",
        format!("could not read {subject}: {error}"),
    )
}

/// Takes the authoring lock for the policy file of the profile. See
/// [`acquire_for`].
pub(super) fn acquire(policy_path: &Path) -> Result<AuthoringGuard, Failure> {
    acquire_for(policy_path, PolicyPathSource::ProfileDefault)
}

/// Takes the authoring lock that lies beside `policy_path`.
///
/// The lock file stays on disk after the release. Another writer could
/// otherwise lock a file that is already unlinked.
///
/// # Errors
///
/// A lock that stays held for [`LOCK_ATTEMPTS`] attempts refuses with
/// `sign_policy.authoring_lock_busy`. A missing directory refuses as an
/// unreadable policy file, under the name that `source` gives.
pub(super) fn acquire_for(
    policy_path: &Path,
    source: PolicyPathSource,
) -> Result<AuthoringGuard, Failure> {
    let mut path = policy_path.as_os_str().to_owned();
    path.push(".authoring.lock");
    let io_failure = |error: std::io::Error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            return unreadable_policy_file(source, &error);
        }
        (
            "sign_policy.authoring_lock_io",
            "the policy authoring lock cannot be opened or acquired".into(),
        )
    };
    for attempt in 0..LOCK_ATTEMPTS {
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(AUTHORING_LOCK_FILE_MODE);
        }
        let file = options.open(&path).map_err(io_failure)?;
        match HeldFileLock::try_lock(file) {
            Ok(lock) => return Ok(AuthoringGuard { _lock: lock }),
            Err(std::fs::TryLockError::Error(error)) => return Err(io_failure(error)),
            Err(std::fs::TryLockError::WouldBlock) => {
                if attempt + 1 < LOCK_ATTEMPTS {
                    std::thread::sleep(LOCK_RETRY_DELAY);
                }
            }
        }
    }
    Err((
        "sign_policy.authoring_lock_busy",
        "another author holds the policy authoring lock; retry when that author finishes".into(),
    ))
}

/// Reads the policy pin of the profile without creating its lock file.
///
/// [`read_pin_without_creating`] reports a missing lock file as an absent pin.
/// This function looks at the keyring entry as well and refuses when a pin
/// exists. A writer would otherwise take a pinned profile for a new one and
/// sign a sequence number that the pin rejects.
pub(super) fn read_pin_checked(
    name: &str,
    profile: &Profile,
    window_path: &Path,
) -> Result<PinState, Failure> {
    let state = read_pin_without_creating(window_path, profile)
        .map_err(|error| pin_read_failure(name, error))?;
    if matches!(state, PinState::Absent)
        && pin::entry_present(&profile.policy_window_state_key_id)
            .map_err(|error| pin_read_failure(name, PolicyError::from(error)))?
    {
        return Err((
            PolicyError::PinAbsent.wire_code(),
            missing_pin_lock_detail(name),
        ));
    }
    Ok(state)
}

/// Explains how to recover when a pin exists and its lock file does not.
pub(super) fn missing_pin_lock_detail(name: &str) -> String {
    format!(
        "the policy-state lock file of profile '{name}' is missing, so its policy pin \
         cannot be read; a command that builds the V1 policy engine recreates the lock \
         file, and this command can run after it; nothing was written"
    )
}

/// Turns a failed pin read into a refusal.
///
/// An unusable pin gets its own advice: a replacement could lower the recorded
/// sequence and let an older policy pass.
pub(super) fn pin_read_failure(name: &str, error: PolicyError) -> Failure {
    let code = error.wire_code();
    match error {
        PolicyError::PinUnusable { detail } => (
            code,
            format!(
                "the policy pin of profile '{name}' cannot be used ({detail}); nothing was \
                 written. Rerun this command once the keyring is reachable if it was \
                 unavailable. No command repairs a malformed pin in this release, since a \
                 replacement could lower its recorded sequence; create a profile under a new \
                 name."
            ),
        ),
        other => (code, other.to_string()),
    }
}

/// A signature changes the digest that keys the total budget.
pub(super) const TOTAL_RESTART: &str = "The total budget of these rules starts again at zero.";

/// Canonical intents bind the old policy digest. Other requests can survive a pin advance.
pub(super) const APPROVALS_ENDED: &str = "Approval requests that were still waiting have ended, except for x402 payments and clawback opt-ins. A payment that you still want needs a new request with a new business ID.";

/// Running services load the signed rules at startup.
pub(super) const RESTART: &str = "Restart the agent program and, if used, the approval page.";

/// A separate file can advance the pin before the owner installs it.
pub(super) fn publication_steps(
    approvals_ended: bool,
    installed: bool,
) -> impl Iterator<Item = String> {
    [
        approvals_ended.then_some(APPROVALS_ENDED),
        installed.then_some(RESTART),
    ]
    .into_iter()
    .flatten()
    .map(str::to_owned)
}

/// Commands validate their arguments before the first profile read.
pub(super) trait EditCommand {
    type Input;
    type Fields: Serialize;
    const LABEL: &'static str;
    const LOG: &'static str;
    fn advice(&self, _document: &DocumentMut) -> Option<&'static str> {
        None
    }
    fn profile(&self) -> &str;
    fn validate(&self) -> Result<Self::Input, Failure>;
    fn edit(&self, input: Self::Input, start: &Start) -> Result<Edit<Self::Fields>, Failure>;
    // By default keep the policy writer's formatting.
    fn file_text(_raw: &str, rendered: String) -> String {
        rendered
    }
    fn signed(_fields: &mut Self::Fields, _owner: String, _previous_sequence: Option<i64>) {}
}

/// The body is absent for an edit that would change nothing.
pub(super) struct Edit<T> {
    pub(super) body: Option<String>,
    pub(super) confirmation: String,
    pub(super) preview: (&'static str, Value),
    pub(super) fields: T,
    pub(super) updated_rules: Vec<usize>,
    pub(super) destination_note: Option<&'static str>,
    pub(super) warnings: Vec<String>,
}

impl<T> Edit<T> {
    fn show_confirmation(&mut self, stderr: &mut dyn Write) -> Result<(), Failure> {
        self.confirmation.push_str(&render::preview_lines(
            &self.warnings,
            render::escape_for_terminal,
        ));
        write_preview_text(stderr, &self.confirmation)
    }
}

#[derive(Serialize)]
struct Answer<T> {
    profile: String,
    #[serde(flatten)]
    fields: T,
    changed: bool,
    signed: bool,
    policy_path: String,
    updated_rules: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spending_summary: Option<SpendingSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination_note: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_steps: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sequence: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    warnings: Vec<String>,
}

/// The inputs that the command read at its start.
///
/// Every later comparison is made against these values.
pub(super) struct Start {
    pub(super) retry: &'static str,
    pub(super) advice: Option<&'static str>,
    pub(super) profile: Profile,
    pub(super) profile_name: String,
    pub(super) policy_path: PathBuf,
    pub(super) window_path: PathBuf,
    pub(super) raw: String,
    pub(super) document: DocumentMut,
}

pub(super) async fn run(args: &impl EditCommand) -> i32 {
    let mut stderr = io::stderr();
    Dependencies {
        load_profile: injected_profile_load,
        init_keyring: stellar_agent_network::keyring::init_platform_keyring_store,
        is_terminal: stdin_and_stderr_are_terminals,
        read_policy: |path: &Path| std::fs::read_to_string(path),
        read_seed: read_hidden_line,
        sign: sign_with_seed_text,
        write_policy: atomic_write_string,
        stderr: &mut stderr,
    }
    .execute(args)
    .await
}

pub(super) fn refuse(code: &str, message: impl Into<String>, shown: Option<&Value>) -> i32 {
    render_refusal(Envelope::<()>::err_raw(code, message), shown)
}

/// Renders the refusal and returns `1`. Attaches the shown preview when stderr
/// is not a terminal.
pub(super) fn render_refusal(refusal: Envelope<()>, shown: Option<&Value>) -> i32 {
    render::render_json(&with_shown_preview(refusal, shown));
    1
}

pub(super) fn raw_refusal((code, message): Failure) -> Envelope<()> {
    Envelope::<()>::err_raw(code, message)
}

pub(super) fn changed(detail: &str) -> Envelope<()> {
    Envelope::<()>::err_raw(
        CHANGED_DURING_EDIT,
        format!("{detail}: changed during edit"),
    )
}

/// Refuses when the profile changed since the start.
///
/// The comparison covers every serialized field, so it includes every profile
/// value that the preview and the signature depend on.
fn recheck_profile(
    load_profile: &impl Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    start: &Start,
) -> Result<(), Envelope<()>> {
    let resolved = ResolvedProfileName::from_flag(&start.profile_name);
    let fresh = reconcile_loaded_profile(load_profile(&resolved.name), &resolved).map_err(|e| {
        tracing::debug!(error = %e, "profile access refused");
        profile_access_envelope(&e)
    })?;
    match (
        serde_json::to_value(&fresh),
        serde_json::to_value(&start.profile),
    ) {
        (Ok(fresh), Ok(captured)) if fresh == captured => Ok(()),
        _ => Err(changed("profile")),
    }
}

/// Whether a rule holds a total budget. The use of such a budget is counted per
/// policy digest, so an edit starts it again at zero.
pub(super) fn has_total_budget(document: &DocumentMut) -> bool {
    document
        .get("rules")
        .and_then(toml_edit::Item::as_array_of_tables)
        .into_iter()
        .flat_map(toml_edit::ArrayOfTables::iter)
        .filter_map(|rule| rule.get("criteria").and_then(toml_edit::Item::as_array))
        .flat_map(toml_edit::Array::iter)
        .filter_map(toml_edit::Value::as_inline_table)
        .any(|criterion| {
            criterion.get("kind").and_then(toml_edit::Value::as_str) == Some("total_budget")
        })
}

/// Refuses a body that is older than the pin, or that has its sequence with
/// other content.
///
/// The owner signature of such a body is valid. Signing it again would bring
/// back limits or recipients that the owner has replaced.
fn sequence_failure(
    state: &PinState,
    sequence: i64,
    body_digest: [u8; 32],
    path: &Path,
) -> Option<Failure> {
    let PinState::Present(pin) = state else {
        return None;
    };
    let path = path.display();
    if sequence < pin.sequence() {
        return Some((
            PolicyError::SequenceRollback.wire_code(),
            format!(
                "the sequence of policy file {path} is below the installation's policy pin, so \
                 it is an older body. Re-signing it would revive limits or recipients the owner \
                 replaced. The policy file is unchanged."
            ),
        ));
    }
    if sequence == pin.sequence() && body_digest != pin.digest() {
        return Some((
            PolicyError::SequenceFork.wire_code(),
            format!(
                "policy file {path} has the pinned sequence with another body. Re-signing it \
                 would revive limits or recipients the owner replaced. The policy file is unchanged."
            ),
        ));
    }
    None
}

/// Refuses while an owner rotation is incomplete.
///
/// The rotation statement covers the digest of the body. Only the previous
/// owner can sign a new statement, and this command never asks for that seed.
pub(super) fn rotation_failure(
    state: &PinState,
    enrolled: &[u8; 32],
    profile_name: &str,
) -> Option<Failure> {
    match state {
        PinState::Present(pin) if pin.owner() != *enrolled => Some((
            "profile.policy_owner_rotation_pending",
            format!(
                "the installation's policy pin names another owner than the enrolled owner key. \
                 The rotation statement signs the body digest, and only the previous owner can \
                 sign a new one. Complete the rotation with `{} --previous-owner-secret-env \
                 PREVIOUS_OWNER_KEY`. The policy file is unchanged.",
                sign_policy_command(profile_name)
            ),
        )),
        _ => None,
    }
}

fn body_position(document: &DocumentMut, raw: &str) -> Result<(i64, [u8; 32]), Failure> {
    let failure = |e: PolicyError| (e.wire_code(), e.to_string());
    let sequence = stellar_agent_core::policy::v1::verified::sequence(document).map_err(failure)?;
    let canonical = canonical_bytes(raw).map_err(failure)?;
    Ok((sequence, digest(&canonical)))
}

impl<LoadProfile, InitKeyring, IsTerminal, ReadPolicy, ReadSeed, Sign, WritePolicy>
    Dependencies<'_, LoadProfile, InitKeyring, IsTerminal, ReadPolicy, ReadSeed, Sign, WritePolicy>
where
    LoadProfile: Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
    IsTerminal: Fn() -> bool,
    ReadPolicy: FnMut(&Path) -> io::Result<String>,
    ReadSeed: FnMut(&str, &mut dyn Write) -> HiddenLine,
    Sign: AsyncFnOnce(
        Zeroizing<String>,
        &'static str,
        MlockRequired,
        u32,
        &[u8; 32],
        &str,
    ) -> Result<Signed, PromptSignError>,
    WritePolicy: FnOnce(&Path, &str) -> io::Result<()>,
{
    async fn execute<C: EditCommand>(mut self, args: &C) -> i32 {
        let input = match args.validate() {
            Ok(input) => input,
            Err((code, message)) => return refuse(code, message, None),
        };
        let start = match self.start(args) {
            Ok(start) => start,
            Err(refusal) => return render_refusal(refusal, None),
        };
        let enrolled = if start.document.contains_key("signature") {
            match self.verify(&start) {
                Ok(key) => Some(key),
                Err(refusal) => return render_refusal(refusal, None),
            }
        } else {
            None
        };
        let mut edit = match args.edit(input, &start) {
            Ok(edit) => edit,
            Err((code, message)) => return refuse(code, message, None),
        };
        // A no-op needs neither a pin comparison nor a signing sequence.
        let Some(body) = edit.body.take() else {
            let status = if enrolled.is_some() {
                AuthorityStatus::Verified
            } else {
                AuthorityStatus::Draft
            };
            let summary = summarize_for_profile(&start.document, &start.profile, status);
            return finish(self.stderr, &start, edit, Some(summary), None);
        };
        match enrolled {
            Some(owner) => self.signed::<C>(start, owner, body, edit).await,
            None => self.draft(&start, &C::file_text(&start.raw, body), edit, C::LOG),
        }
    }

    fn start(&mut self, args: &impl EditCommand) -> Result<Start, Envelope<()>> {
        let resolved = ResolvedProfileName::from_flag(args.profile());
        let profile_name = resolved.name.clone();
        let profile = reconcile_loaded_profile((self.load_profile)(&profile_name), &resolved)
            .map_err(|e| {
                tracing::debug!(error = %e, "profile access refused");
                profile_access_envelope(&e)
            })?;
        stellar_agent_core::profile::owner_key::refuse_installation_key_coordinate(
            &profile.policy_window_state_key_id,
            stellar_agent_network::policy_state::POLICY_STATE_KEY_FIELD,
        )
        .map_err(|e| Envelope::<()>::err(&e))?;
        let policy_path = installed_path(&profile_name)?;
        let window_path = default_policy_window_state_path_for(&profile_name);
        let raw = read_file(&mut self.read_policy, &policy_path).map_err(raw_refusal)?;
        let document = raw.parse::<DocumentMut>().map_err(|error| {
            let refusal = RecipientRefusal::Body(error.span().map_or(0, |span| span.start));
            Envelope::<()>::err_raw(refusal.code(), refusal.to_string())
        })?;
        Ok(Start {
            retry: super::sign_policy::SIGN_AGAIN,
            advice: args.advice(&document),
            profile,
            profile_name,
            policy_path,
            window_path,
            raw,
            document,
        })
    }

    /// Edits a signed policy and signs the result again.
    async fn signed<C: EditCommand>(
        self,
        start: Start,
        enrolled: [u8; 32],
        body: String,
        mut edited: Edit<C::Fields>,
    ) -> i32 {
        let pin = match signed_checks(&start, &enrolled) {
            Ok(pin) => pin,
            Err(refusal) => return render_refusal(refusal, None),
        };
        let Self {
            load_profile,
            is_terminal,
            mut read_policy,
            mut read_seed,
            sign,
            write_policy,
            stderr,
            ..
        } = self;
        let path = start.policy_path.as_path();
        let mut first = match prepare(&start, &body) {
            Ok(prepared) => prepared,
            Err((code, message)) => return refuse(code, message, None),
        };
        if !is_terminal() {
            return refuse(
                PROMPT_REQUIRED,
                format!(
                    "a signed policy change needs the owner key from a terminal prompt, and \
                     stdin or stderr is not a terminal. Run the command in a terminal, or sign \
                     the edited body with `{}`. The policy file is unchanged.",
                    sign_policy_command(&start.profile_name)
                ),
                None,
            );
        }
        let document = &first.document;
        let summary =
            summarize_for_profile(document, &start.profile, AuthorityStatus::RequiresSignature);
        let shown = match preview(stderr, &summary, &edited.preview) {
            Ok(shown) => shown,
            Err((code, message)) => return refuse(code, message, None),
        };
        let shown = Some(&shown);
        let guard = match acquire(path) {
            Ok(guard) => guard,
            Err((code, message)) => return refuse(code, message, shown),
        };
        let recheck = Recheck {
            start: &start,
            body: &body,
            pin: &pin,
            enrolled: &enrolled,
            previewed: &first.raw,
        };
        if let Err(refusal) = recheck.revalidate(&load_profile, &mut read_policy) {
            return render_refusal(refusal, shown);
        }
        edited.warnings.append(&mut first.warnings);
        if has_total_budget(document) {
            edited.warnings.push(TOTAL_RESTART.to_owned());
        }
        if let Err((code, message)) = edited.show_confirmation(stderr) {
            return refuse(code, message, shown);
        }
        let unread = |cause: &str| {
            refuse(
                PROMPT_REQUIRED,
                format!(
                    "the owner key could not be read from the terminal: {cause}. The policy file \
                     is unchanged."
                ),
                shown,
            )
        };
        let seed = match read_seed(SEED_PROMPT, stderr) {
            Ok(Some(seed)) => seed,
            Ok(None) => return unread("the input ended"),
            Err(error) => return unread(&error.to_string()),
        };
        // The prompt can wait for minutes, so the state is compared again
        // before the seed is used.
        if let Err(refusal) = recheck.revalidate(&load_profile, &mut read_policy) {
            return render_refusal(refusal, shown);
        }
        let signed = sign(
            seed,
            C::LABEL,
            start.profile.wallet.mlock_required,
            start.profile.wallet.unlock_ttl_seconds,
            &enrolled,
            &first.raw,
        )
        .await;
        let (body, derived, signature, body_digest) = match signed {
            Ok(signed) => signed,
            Err(error) => {
                let (code, message) = sign_failure(error, &enrolled);
                return refuse(code, message, shown);
            }
        };
        let owner_address = stellar_strkey::ed25519::PublicKey(derived)
            .to_string()
            .to_string();
        let rendered = match verified_rendering::<C>(
            &start,
            &first,
            &body,
            &owner_address,
            &signature,
            &enrolled,
        ) {
            Ok(rendered) => rendered,
            Err((code, message)) => return refuse(code, message, shown),
        };
        let pin_advanced =
            match recheck.publish(&load_profile, &mut read_policy, write_policy, &rendered) {
                Ok(advanced) => advanced,
                Err(refusal) => return render_refusal(refusal, shown),
            };
        drop(guard);
        tracing::info!(
            "{} the signed policy of profile '{}'",
            C::LOG,
            start.profile_name
        );
        C::signed(&mut edited.fields, owner_address, first.previous_sequence);
        finish(
            stderr,
            &start,
            edited,
            None,
            Some(Publication {
                pin_advanced,
                sequence: first.sequence,
                digest: stellar_agent_core::hex::encode(&body_digest),
            }),
        )
    }

    fn verify(&self, start: &Start) -> Result<[u8; 32], Envelope<()>> {
        (self.init_keyring)().map_err(|e| Envelope::<()>::err(&e))?;
        let enrolled = read_owner_pubkey(&start.profile_name).map_err(OwnerReadError::refusal)?;
        let passphrase = &start.profile.network_passphrase;
        load_signed_policy_text(&start.raw, &start.profile_name, &enrolled, passphrase).map_err(
            |e| {
                Envelope::<()>::err_raw(
                    e.wire_code(),
                    format!(
                        "the signature of policy file {} does not verify against the enrolled \
                         owner key ({e}). The body changed since the owner signed it, or another \
                         owner signed it, and re-signing would adopt that change unseen. Review \
                         the body, then sign it with `{}`. The policy file is unchanged.",
                        start.policy_path.display(),
                        sign_policy_command(&start.profile_name)
                    ),
                )
            },
        )?;
        Ok(enrolled)
    }

    /// Edits a policy that nobody has signed.
    ///
    /// The draft keeps its `sequence` and gets no `signature`, because
    /// `sign-policy` assigns both.
    fn draft(self, start: &Start, body: &str, mut edited: Edit<impl Serialize>, log: &str) -> i32 {
        let Self {
            load_profile,
            mut read_policy,
            write_policy,
            stderr,
            ..
        } = self;
        let passphrase = &start.profile.network_passphrase;
        let path = start.policy_path.as_path();
        let document = match validate_unsigned_policy_document(
            body,
            &start.profile_name,
            passphrase,
        ) {
            Ok(document) => document,
            Err(e) => {
                let advice = start
                    .advice
                    .filter(|_| {
                        validate_unsigned_policy(&start.raw, &start.profile_name, passphrase)
                            .is_ok()
                    })
                    .unwrap_or("correct the draft, then run the command again");
                return refuse(
                    POLICY_BODY_INVALID,
                    format!(
                        "the V1 policy loader refuses the edited draft of policy file {} ({e}); \
                         {advice}. The policy file is unchanged.",
                        path.display(),
                    ),
                    None,
                );
            }
        };
        let summary = summarize_for_profile(&document, &start.profile, AuthorityStatus::Draft);
        let shown = match preview(stderr, &summary, &edited.preview) {
            Ok(shown) => shown,
            Err((code, message)) => return refuse(code, message, None),
        };
        let shown = Some(&shown);
        if let Err((code, message)) = edited.show_confirmation(stderr) {
            return refuse(code, message, shown);
        }
        if let Err(refusal) = replace_unsigned(
            start,
            &load_profile,
            &mut read_policy,
            || Ok((body, ())),
            write_policy,
        ) {
            return render_refusal(refusal, shown);
        }
        tracing::info!(
            "{} the draft policy of profile '{}'",
            log,
            start.profile_name
        );
        finish(stderr, start, edited, summary_after_preview(summary), None)
    }
}

/// Only version 2 carries a signing sequence and supports a total budget.
pub(super) fn is_v2(document: &DocumentMut) -> bool {
    document
        .get("version")
        .and_then(toml_edit::Item::as_integer)
        == Some(2)
}

/// The rules file that both policy engines load for this profile.
pub(super) fn installed_path(profile_name: &str) -> Result<PathBuf, Envelope<()>> {
    Ok(default_policy_dir()
        .map_err(|e| {
            Envelope::<()>::err_raw(
                "sign_policy.policy_dir_unavailable",
                format!("the OS policy state directory is unavailable ({e})"),
            )
        })?
        .join(format!("{profile_name}.toml")))
}

/// Hold the same lock from the second read through the atomic replacement,
/// including when enrollment leaves a stale signature for the owner to replace.
fn replace_unsigned<T, B: AsRef<str>>(
    start: &Start,
    load_profile: &impl Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    read_policy: &mut impl FnMut(&Path) -> io::Result<String>,
    prepare: impl FnOnce() -> Result<(B, T), Envelope<()>>,
    write_policy: impl FnOnce(&Path, &str) -> io::Result<()>,
) -> Result<T, Envelope<()>> {
    let path = &start.policy_path;
    let _guard = acquire(path).map_err(raw_refusal)?;
    reread(read_policy, path, &start.raw).map_err(raw_refusal)?;
    recheck_profile(load_profile, start)?;
    let (body, result) = prepare()?;
    write_policy(path, body.as_ref()).map_err(|e| {
        Envelope::err_raw(
            "sign_policy.policy_file_write_failed",
            format!("could not write policy file {}: {e}", path.display()),
        )
    })?;
    Ok(result)
}

/// Restore the original newline convention after TOML rendering.
pub(super) fn preserve_lines(raw: &str, mut rendered: String) -> String {
    if !raw.ends_with('\n') && rendered.ends_with('\n') {
        rendered.pop();
    }
    stellar_agent_core::profile::loader::restore_line_endings(raw, rendered)
}

/// The rules and profile seen before the browser opens.
pub(in crate::commands) struct EnrollmentPolicy {
    start: Start,
    /// The same guidance appears before the ceremony and in its answer.
    pub(in crate::commands) next_steps: Vec<String>,
}

/// Public changes made by a confirmed enrollment.
#[derive(Serialize)]
pub(in crate::commands) struct EnrollmentChanges {
    policy_path: String,
    credential_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    classic_max_fee_per_op_stroops: Option<u32>,
    signature_voided: bool,
    next_steps: Vec<String>,
}

impl EnrollmentPolicy {
    // The TOML is valid, but rendering it would also change unrelated bytes.
    const FORMAT_CODE: &str = "approve.credential_enroll_format";
    const FORMAT_MESSAGE: &str = "Adding a passkey would change other lines of the rules file. \
        Save the file with one kind of line ending, without a byte order mark, and with the \
        dotted keys of each table together. Then run the command again.";

    /// Recovery after confirmation when the rules cannot accept the passkey.
    pub(in crate::commands) const NOT_RECORDED: &str = "The device keeps the passkey. Nothing was \
        written to the rules, so they do not name the new passkey. You can run the enrollment \
        command again.";

    /// Check the exact file that will receive the passkey before registration.
    pub(in crate::commands) fn prepare(
        name: &str,
        profile: &Profile,
        file: Option<&Path>,
    ) -> Result<(Self, BootstrapPolicy), Envelope<()>> {
        let installed = installed_path(name)?;
        let policy_path = file.unwrap_or(&installed).to_owned();
        let raw = read_file(&mut |path| std::fs::read_to_string(path), &policy_path).map_err(
            |(code, detail)| {
                Envelope::err_raw(
                    code,
                    format!(
                        "{detail}. Check the path and permissions. Create rules with profile init \
                         and a preset."
                    ),
                )
            },
        )?;
        let document = raw.parse::<DocumentMut>().map_err(|error| {
            let error = PolicyError::toml_syntax(&raw, &error);
            Envelope::err_raw(error.wire_code(), error.to_string())
        })?;
        if preserve_lines(&raw, document.to_string()) != raw {
            return Err(Envelope::err_raw(Self::FORMAT_CODE, Self::FORMAT_MESSAGE));
        }
        let is_installed = replaces_installed(&policy_path, &installed)?;
        let protected = profile.protection_requirements().is_protected();
        let next_step = if is_installed {
            let sign = installed_signing_command(name, protected, &document);
            format!("Payments that need these rules are refused until you run `{sign}`.")
        } else {
            let path = shell_word(&policy_path.to_string_lossy());
            if needs_installation_binding(protected, &document) {
                let enable = enable_protections_command(name);
                format!("Replace the installed rules with `{path}`, then run `{enable}`.")
            } else {
                let sign = sign_policy_command(name);
                format!(
                    "Run `{sign} --file {path}`, then replace the installed rules with this file."
                )
            }
        };
        let start = Start {
            retry: super::sign_policy::SIGN_AGAIN,
            advice: None,
            profile: profile.clone(),
            profile_name: name.to_owned(),
            policy_path,
            window_path: default_policy_window_state_path_for(name),
            raw,
            document,
        };
        let policy = Self {
            start,
            next_steps: vec![next_step],
        };
        let (_, checked, ..) = policy.edited(None)?;
        Ok((policy, checked))
    }

    /// The exact path to show before the browser opens.
    pub(in crate::commands) fn path(&self) -> &Path {
        &self.start.policy_path
    }

    fn edited(
        &self,
        credential: Option<&PresenceApprovalCredential>,
    ) -> Result<(String, BootstrapPolicy, usize, Option<u32>), Envelope<()>> {
        let start = &self.start;
        let mut document = start.document.clone();
        let (count, fee) = append_approval_credential(
            &mut document,
            start.profile.protection_requirements().chain(),
            credential,
        )
        .map_err(|error| {
            let code = match &error {
                EnrollmentError::Full => "approve.credential_enroll_list_full",
                EnrollmentError::Duplicate => "approve.credential_enroll_duplicate",
                EnrollmentError::Policy(error) => error.wire_code(),
            };
            Envelope::err_raw(code, error.to_string())
        })?;
        let body = preserve_lines(&start.raw, document.to_string());
        let checked = validate_bootstrap_policy(&body, &start.profile_name, &start.profile, false)
            .map_err(|error| Envelope::err_raw(error.wire_code(), error.to_string()))?;
        Ok((body, checked, count, fee))
    }

    /// Recheck the session and publish only the confirmed credential.
    pub(in crate::commands) fn record(
        self,
        credential: &PresenceApprovalCredential,
    ) -> Result<EnrollmentChanges, Envelope<()>> {
        let (count, fee) = replace_unsigned(
            &self.start,
            &injected_profile_load,
            &mut |path| std::fs::read_to_string(path),
            || {
                let (body, _, count, fee) = self.edited(Some(credential))?;
                Ok((body, (count, fee)))
            },
            atomic_write_string,
        )
        .map_err(|mut refusal| {
            if let Some(error) = &mut refusal.error {
                render::push_sentence(&mut error.message, Self::NOT_RECORDED);
            }
            refusal
        })?;
        Ok(EnrollmentChanges {
            policy_path: self.start.policy_path.display().to_string(),
            credential_count: count,
            classic_max_fee_per_op_stroops: fee,
            signature_voided: self.start.document.contains_key("signature"),
            next_steps: self.next_steps,
        })
    }
}

fn signed_checks(start: &Start, enrolled: &[u8; 32]) -> Result<PinState, Envelope<()>> {
    let state = read_pin_checked(&start.profile_name, &start.profile, &start.window_path)
        .map_err(raw_refusal)?;
    if let Some(failure) = rotation_failure(&state, enrolled, &start.profile_name) {
        return Err(raw_refusal(failure));
    }
    if !is_v2(&start.document) {
        return Err(Envelope::<()>::err_raw(
            POLICY_VERSION_REQUIRED,
            format!(
                "policy file {} is a version 1 body, which carries no sequence, so an older \
                     version 1 signature could be restored after this change. Raise the body to \
                     version 2, then sign it with `{}`. The policy file is unchanged.",
                start.policy_path.display(),
                sign_policy_command(&start.profile_name)
            ),
        ));
    }
    let (sequence, body_digest) =
        body_position(&start.document, &start.raw).map_err(raw_refusal)?;
    if let Some(failure) = sequence_failure(&state, sequence, body_digest, &start.policy_path) {
        return Err(raw_refusal(failure));
    }
    Ok(state)
}

fn prepare(start: &Start, body: &str) -> Result<PreparedPolicy, Failure> {
    prepare_policy(
        body,
        &start.profile,
        &start.profile_name,
        &start.policy_path,
        &start.window_path,
        start.advice,
        start.retry,
    )
}

fn read_file(
    read_policy: &mut impl FnMut(&Path) -> io::Result<String>,
    path: &Path,
) -> Result<String, Failure> {
    read_policy(path).map_err(|e| {
        (
            "sign_policy.policy_file_unreadable",
            format!("could not read policy file {}: {e}", path.display()),
        )
    })
}

fn reread(
    read_policy: &mut impl FnMut(&Path) -> io::Result<String>,
    path: &Path,
    raw: &str,
) -> Result<(), Failure> {
    if read_file(read_policy, path)? == raw {
        Ok(())
    } else {
        Err((
            CHANGED_DURING_EDIT,
            "policy_file: changed during edit".into(),
        ))
    }
}

/// The state that a signed edit was previewed with.
pub(super) struct Recheck<'r> {
    pub(super) start: &'r Start,
    /// The edited body before a sequence is assigned.
    pub(super) body: &'r str,
    pub(super) pin: &'r PinState,
    pub(super) enrolled: &'r [u8; 32],
    /// The exact text that the preview describes and the owner signs.
    pub(super) previewed: &'r str,
}

impl Recheck<'_> {
    fn recheck_owner(
        &self,
        load_profile: &impl Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    ) -> Result<(), Envelope<()>> {
        recheck_profile(load_profile, self.start)?;
        let owner = read_owner_pubkey(&self.start.profile_name).map_err(OwnerReadError::refusal)?;
        if owner != *self.enrolled {
            return Err(changed("enrolled owner"));
        }
        Ok(())
    }

    /// Refuses when anything the preview depends on has changed.
    ///
    /// Preparing the body again also catches a changed enablement nonce, which
    /// decides whether the body is accepted. A failed read keeps its own code.
    pub(super) fn revalidate(
        &self,
        load_profile: &impl Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
        read_policy: &mut impl FnMut(&Path) -> io::Result<String>,
    ) -> Result<(), Envelope<()>> {
        let start = self.start;
        reread(read_policy, &start.policy_path, &start.raw).map_err(raw_refusal)?;
        self.recheck_owner(load_profile)?;
        let state = read_pin_checked(&start.profile_name, &start.profile, &start.window_path)
            .map_err(raw_refusal)?;
        if state != *self.pin {
            return Err(changed("policy_state"));
        }
        let prepared = prepare(start, self.body).map_err(raw_refusal)?;
        if prepared.pin != *self.pin || prepared.raw != self.previewed {
            return Err(changed("policy_state"));
        }
        Ok(())
    }

    /// Replaces the policy file with `rendered`, which `owner` signed.
    ///
    /// The last comparison of pin and file, the pin advance and the replacement
    /// all run under the policy-state lock. Every pin writer takes that lock,
    /// so no other command can advance the pin in between. The caller already
    /// holds the authoring lock.
    ///
    /// The pin advances before the file is replaced. If the replacement fails,
    /// the earlier file no longer loads, and the refusal says how to continue.
    /// [`acquire_publication_lock`] returns no lock when no pin can exist.
    fn publish(
        &self,
        load_profile: &impl Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
        read_policy: &mut impl FnMut(&Path) -> io::Result<String>,
        write_policy: impl FnOnce(&Path, &str) -> io::Result<()>,
        rendered: &str,
    ) -> Result<bool, Envelope<()>> {
        let start = self.start;
        self.recheck_owner(load_profile)?;
        let window = start.window_path.as_path();
        let lock = acquire_publication_lock(window, &start.profile)
            .map_err(|e| raw_refusal(pin_read_failure(&start.profile_name, e)))?;
        let state = match &lock {
            Some(lock) => {
                pin::read(lock, &PinScope::for_profile(window, &start.profile)).map_err(|e| {
                    raw_refusal(pin_read_failure(&start.profile_name, PolicyError::from(e)))
                })?
            }
            None => PinState::Absent,
        };
        if state != *self.pin {
            return Err(changed("policy_state"));
        }
        reread(read_policy, &start.policy_path, &start.raw).map_err(raw_refusal)?;
        let path = start.policy_path.as_path();
        let pin_advanced = match &lock {
            Some(lock) => advance_pin_to_signed(
                lock,
                &PolicyLoad {
                    path,
                    profile: &start.profile,
                    profile_name: &start.profile_name,
                    owner_pubkey: self.enrolled,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: window,
                },
                &state,
                rendered,
            )
            .map_err(|e| raw_refusal(pin_read_failure(&start.profile_name, e)))?,
            None => false,
        };
        write_policy(path, rendered).map_err(|e| {
            raw_refusal(write_failure(
                path,
                &e,
                pin_advanced,
                &format!(
                    "Once the file can be written, run `{}`, which signs the installed body at \
                     the next sequence, then this command again.",
                    sign_policy_command(&start.profile_name)
                ),
            ))
        })?;
        drop(lock);
        Ok(pin_advanced)
    }
}

/// Compare replacement locations without following the last link.
pub(super) fn replaces_installed(
    policy_path: &Path,
    installed: &Path,
) -> Result<bool, Envelope<()>> {
    let resolve = |path: &Path| {
        normalized_path(path).map_err(|error| {
            Envelope::err_raw(
                "sign_policy.policy_file_unreadable",
                format!(
                    "Cannot resolve {} ({error}). Check the rules path and its permissions.",
                    path.display()
                ),
            )
        })
    };
    Ok(same_path(policy_path, installed)
        || matches!(
            (resolve(policy_path)?, resolve(installed)?),
            (Some(selected), Some(default)) if same_path(&selected, &default)
        ))
}

fn preview(
    stderr: &mut dyn Write,
    summary: &SpendingSummary,
    extra: &(&'static str, Value),
) -> Result<Value, Failure> {
    let mut preview = SpendingPreview::new(stderr);
    preview.show_with(
        Some(summary),
        None,
        std::slice::from_ref(extra),
        OutputFormat::Table,
    )
}

/// A protected draft needs a passkey before it can be signed.
fn draft_next_steps(start: &Start) -> Vec<String> {
    let passkey_missing = start.profile.protection_requirements().is_protected()
        && protections_item(&start.document).is_ok_and(|table| {
            parse_approval_credentials(table.and_then(|table| table.get("approval_credentials")))
                .is_err()
        });
    passkey_missing
        .then(|| passkey_step(&start.profile_name))
        .into_iter()
        .chain([installed_signing_command(
            &start.profile_name,
            start.profile.protection_requirements().is_protected(),
            &start.document,
        )])
        .collect()
}

struct Publication {
    pin_advanced: bool,
    sequence: Option<i64>,
    digest: String,
}

/// Writes the notes to stderr and the result to stdout.
///
/// A failed note does not fail the command, because the result repeats it.
fn finish(
    stderr: &mut dyn Write,
    start: &Start,
    edit: Edit<impl Serialize>,
    summary: Option<SpendingSummary>,
    publication: Option<Publication>,
) -> i32 {
    let draft = !start.document.contains_key("signature");
    let data = Answer {
        profile: start.profile_name.clone(),
        fields: edit.fields,
        changed: !edit.updated_rules.is_empty(),
        signed: publication.is_some(),
        policy_path: start.policy_path.display().to_string(),
        updated_rules: edit.updated_rules,
        spending_summary: summary,
        destination_note: edit.destination_note,
        sequence: publication.as_ref().and_then(|p| p.sequence),
        digest: publication.as_ref().map(|p| p.digest.clone()),
        next_steps: if draft {
            Some(draft_next_steps(start))
        } else {
            publication.map(|p| {
                publication_steps(
                    p.pin_advanced && start.profile.protection_requirements().is_protected(),
                    true,
                )
                .collect()
            })
        },
        warnings: edit.warnings,
    };
    if let Some(sequence) = data.sequence {
        write_note(
            stderr,
            format_args!(
                "Signed: the rules of profile {}, sequence {sequence}.",
                render::escape_for_terminal(&data.profile)
            ),
        );
    }
    write_notes(
        stderr,
        data.destination_note.map(|note| ("Note", note)),
        data.next_steps.as_deref().unwrap_or_default(),
    );
    render::render_json(&Envelope::ok(data));
    0
}

/// After publication, a failed note cannot undo the write. The answer repeats it.
pub(super) fn write_notes(stderr: &mut dyn Write, first: Option<(&str, &str)>, steps: &[String]) {
    for (label, text) in first
        .into_iter()
        .chain(steps.iter().map(|step| ("Next", step.as_str())))
    {
        write_note(
            stderr,
            format_args!("{label}: {}", render::escape_for_terminal(text)),
        );
    }
}

/// The envelope carries the same message if the terminal stops accepting output.
pub(super) fn write_note(stderr: &mut dyn Write, note: std::fmt::Arguments<'_>) {
    if let Err(error) = writeln!(stderr, "{note}").and_then(|()| stderr.flush()) {
        tracing::debug!(%error, "a note could not be written to stderr; the envelope carries it");
    }
}

/// Adds the signature to the previewed body and verifies the result.
///
/// The verification runs before the file is replaced, so a faulty signature
/// never replaces a policy that loads.
fn verified_rendering<C: EditCommand>(
    start: &Start,
    previewed: &PreparedPolicy,
    body: &str,
    owner_address: &str,
    signature: &[u8; 64],
    enrolled: &[u8; 32],
) -> Result<String, Failure> {
    let invalid = |detail: &dyn std::fmt::Display| {
        (
            POLICY_BODY_INVALID,
            format!(
                "the signed text of policy file {} does not match the previewed body ({detail}). \
                 The policy file is unchanged.",
                start.policy_path.display()
            ),
        )
    };
    if body != previewed.raw {
        return Err(invalid(&"the signer returned another body"));
    }
    let (rendered, _, _) = render_with_signature(
        previewed.document.clone(),
        owner_address,
        &stellar_agent_core::hex::encode(signature),
    );
    let rendered = C::file_text(&start.raw, rendered);
    load_signed_policy_text(
        &rendered,
        &start.profile_name,
        enrolled,
        &start.profile.network_passphrase,
    )
    .map_err(|e| invalid(&e))?;
    Ok(rendered)
}

fn sign_failure(error: PromptSignError, enrolled: &[u8; 32]) -> Failure {
    match error {
        PromptSignError::Policy(e) => (e.wire_code(), e.to_string()),
        PromptSignError::Env(message) => (INVALID_OWNER_SEED, message),
        PromptSignError::Unlock(message) => (OWNER_SEED_UNLOCK_FAILED, message),
        PromptSignError::Mismatch { derived } => {
            let derived_address = stellar_strkey::ed25519::PublicKey(derived)
                .to_string()
                .to_string();
            (
                "sign_policy.owner_key_mismatch",
                format!(
                    "the entered key belongs to owner {derived_address} (fingerprint {}), \
                     but the enrolled owner has fingerprint {}. Enter the key of the enrolled \
                     owner. The policy file is unchanged. {}",
                    owner_key_fingerprint(&derived),
                    owner_key_fingerprint(enrolled),
                    change_owner_hint()
                ),
            )
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    use serial_test::serial;
    use stellar_agent_core::approval::protected_fixtures::{
        ProtectedConsentFixture, SIGNED_CERT_SPKI_SHA256,
    };
    use stellar_agent_core::hex::encode as to_hex;
    use stellar_agent_core::policy::pin::{self, Pin, PinScope};
    use stellar_agent_core::policy::state_lock::WindowStoreLock;
    use stellar_agent_core::policy::v1::signature::sign;
    use stellar_agent_core::profile::schema::{KeyringEntryRef, policy_pin_entry_ref};
    use stellar_agent_test_support::command_text::NAME_TO_QUOTE as NAME;
    use stellar_agent_test_support::webauthn::fixture_authenticator;
    use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};

    use super::super::add_counterparty::{
        AddCounterpartyArgs, HINT_WITH_TOOLS, HINT_WITHOUT_TOOLS,
    };
    use super::super::sign_policy::tests::{
        enroll_owner_pubkey, nonce_state, profile_for, protected_testnet_profile,
        provisioning_body, provisioning_profile, seed_material,
    };
    use super::*;
    use stellar_agent_core::policy::v1::presets::add_payment_recipient;
    use stellar_agent_core::policy::v1::presets::summarize;
    use stellar_agent_core::policy::v1::protected_minimum::PROTECTED_VALUE_OUT_TOOLS;

    /// The commands that sign the policy of [`NAME`].
    const ENABLE_COMMAND: &str = r#"stellar-agent profile enable-protections --profile 'it'"'"'s mine' --secret-env OWNER_KEY"#;
    const SIGN_COMMAND: &str =
        r#"stellar-agent profile sign-policy --profile 'it'"'"'s mine' --secret-env OWNER_KEY"#;
    const OWNER: [u8; 32] = [0x61; 32];
    pub(in crate::commands::profile) const BOTH_KINDS: &str = "\"G_ACCOUNT\", \"C_ACCOUNT\"";
    const TOTAL_BUDGET: &str =
        "{ kind = \"total_budget\", asset = \"native\", max_stroops = \"200000000\" }";

    fn account(seed: u8) -> String {
        stellar_strkey::ed25519::PublicKey([seed; 32])
            .to_string()
            .to_string()
    }

    pub(in crate::commands::profile) fn contract(seed: u8) -> String {
        format!("{}", stellar_strkey::Contract([seed; 32]))
    }

    fn w_address(seed: u8, id: u64) -> String {
        format!(
            "{}",
            stellar_strkey::MuxedContract {
                contract_id: [seed; 32],
                id
            }
        )
    }

    pub(in crate::commands::profile) fn owner_seed() -> String {
        seed_material(OWNER).0
    }

    pub(in crate::commands::profile) fn owner_public() -> [u8; 32] {
        seed_material(OWNER).1
    }

    /// A version 2 body of `name` with `rules`, each from [`rule`].
    pub(in crate::commands::profile) fn body_of(name: &str, rules: &[String]) -> String {
        format!(
            "version = 2\nscope = \"profile:{name}\"\nsequence = 1\n{}",
            rules.concat()
        )
    }

    /// One rule of a version 2 body with `criteria`.
    pub(in crate::commands::profile) fn rule(tool: &str, decision: &str, criteria: &str) -> String {
        format!(
            "\n[[rules]]\nmatch = {{ tool = \"{tool}\", chain = \"*\" }}\ncriteria = \
             [{criteria}]\ndecision = \"{decision}\"\n"
        )
    }

    pub(in crate::commands::profile) fn allowlist(kinds: &str, entries: &[String]) -> String {
        format!(
            "{{ kind = \"counterparty_allowlist\", kinds = [{kinds}], allowlist = {entries:?} }}"
        )
    }

    /// A version 2 body of `name` with one rule for `tool` and one list.
    fn rule_body(name: &str, tool: &str, kinds: &str, entries: &[String]) -> String {
        body_of(name, &[rule(tool, "allow", &allowlist(kinds, entries))])
    }

    /// The standard body with a total budget in its rule.
    fn body_with_total_budget() -> String {
        let criteria = format!("{}, {TOTAL_BUDGET}", allowlist(BOTH_KINDS, &[]));
        body_of(NAME, &[rule("stellar_pay", "allow", &criteria)])
    }

    /// The standard body: a `stellar_pay` rule with an empty G and C list.
    fn body() -> String {
        rule_body(NAME, "stellar_pay", BOTH_KINDS, &[])
    }

    /// The standard body with `entries` listed.
    fn body_listing(entries: &[String]) -> String {
        rule_body(NAME, "stellar_pay", BOTH_KINDS, entries)
    }

    /// `raw` with a `[signature]` of the owner key.
    fn signed(raw: &str) -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&OWNER);
        let body_digest = digest(&canonical_bytes(raw).unwrap());
        let (_, _, address) = seed_material(OWNER);
        let document: DocumentMut = raw.parse().unwrap();
        render_with_signature(
            document,
            &address,
            &stellar_agent_core::hex::encode(&sign(&body_digest, &key)),
        )
        .0
    }

    fn write_pin(profile: &Profile, window: &Path, sequence: i64, at: [u8; 32], owner: [u8; 32]) {
        std::fs::create_dir_all(window.parent().unwrap()).unwrap();
        let lock =
            WindowStoreLock::acquire_for(window, &profile.policy_window_state_key_id).unwrap();
        pin::write_for_test(
            &lock,
            &PinScope::for_profile(window, profile),
            &Pin::new(sequence, at, owner).unwrap(),
        )
        .unwrap();
    }

    fn put_entry(coordinate: &KeyringEntryRef, value: &str) {
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(value)
            .unwrap();
    }

    pub(in crate::commands::profile) struct Fixture {
        _home: StellarAgentHomeGuard,
        dir: stellar_agent_test_support::sandbox::StateSandbox,
        pub(in crate::commands::profile) profile: Profile,
        pub(in crate::commands::profile) path: PathBuf,
        pub(in crate::commands::profile) window: PathBuf,
    }

    impl Fixture {
        pub(in crate::commands::profile) fn with(
            profile: impl FnOnce() -> Profile,
            raw: &str,
            enroll: bool,
        ) -> Self {
            keyring_mock::install().unwrap();
            let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                dir.path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let home = StellarAgentHomeGuard::new(dir.path());
            let mut profile = profile();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let name =
                stellar_agent_core::profile::name::derive_profile_name_from_owner_key(&profile)
                    .unwrap()
                    .to_owned();
            if enroll {
                enroll_owner_pubkey(&name, &owner_public());
            }
            let policies = default_policy_dir().unwrap();
            std::fs::create_dir_all(&policies).unwrap();
            let path = policies.join(format!("{name}.toml"));
            std::fs::write(&path, raw).unwrap();
            let window = default_policy_window_state_path_for(&name);
            Self {
                dir,
                _home: home,
                profile,
                path,
                window,
            }
        }

        fn draft(raw: &str) -> Self {
            Self::with(|| profile_for(NAME), raw, false)
        }

        fn signed(raw: &str) -> Self {
            Self::with(|| profile_for(NAME), &signed(raw), true)
        }

        pub(in crate::commands::profile) fn contents(&self) -> String {
            std::fs::read_to_string(&self.path).unwrap()
        }

        fn written_summary(&self, authority: AuthorityStatus) -> SpendingSummary {
            let written = self.contents().parse::<DocumentMut>().unwrap();
            summarize(&written, &self.profile.network_passphrase, authority)
        }

        pub(in crate::commands::profile) fn digest(&self) -> [u8; 32] {
            digest(&canonical_bytes(&self.contents()).unwrap())
        }

        pub(in crate::commands::profile) fn pin(
            &self,
            sequence: i64,
            at: [u8; 32],
            owner: [u8; 32],
        ) {
            write_pin(&self.profile, &self.window, sequence, at, owner);
        }

        fn lock_path(&self) -> PathBuf {
            let mut path = self.path.as_os_str().to_owned();
            path.push(".authoring.lock");
            PathBuf::from(path)
        }
    }

    /// Bytes shared between the stderr seam and the other seams.
    #[derive(Clone, Default)]
    pub(in crate::commands::profile) struct Buffer(Rc<RefCell<Vec<u8>>>);

    impl Buffer {
        pub(in crate::commands::profile) fn text(&self) -> String {
            String::from_utf8(self.0.borrow().clone()).unwrap()
        }

        fn has_preview(&self) -> bool {
            self.text()
                .starts_with("phase: before_write\nSpending summary\n")
        }
    }

    /// A stderr seam: records into a [`Buffer`], fails from its n-th write or
    /// flush, and runs `hook` on its first write.
    #[derive(Default)]
    pub(in crate::commands::profile) struct TestStderr {
        pub(in crate::commands::profile) buffer: Buffer,
        pub(in crate::commands::profile) writes: usize,
        flushes: usize,
        pub(in crate::commands::profile) fail_from: Option<usize>,
        fail_flush_from: Option<usize>,
        hook: Option<Box<dyn FnOnce()>>,
    }

    impl Write for TestStderr {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            if self.fail_from.is_some_and(|n| self.writes >= n) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "stderr refused"));
            }
            if let Some(hook) = self.hook.take() {
                hook();
            }
            self.buffer.0.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            if self.fail_flush_from.is_some_and(|n| self.flushes >= n) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush refused"));
            }
            Ok(())
        }
    }

    type SignResult = Result<Signed, PromptSignError>;
    type LoadSeam = Box<dyn Fn(&str) -> Result<Profile, loader::ProfileLoadError>>;
    type ReadSeam = Box<dyn FnMut(&Path) -> io::Result<String>>;
    type WriteSeam = Box<dyn FnOnce(&Path, &str) -> io::Result<()>>;

    struct Seams {
        load: LoadSeam,
        terminal: bool,
        stdout_terminal: Option<bool>,
        read_policy: ReadSeam,
        read_seed: Box<dyn FnMut() -> io::Result<Zeroizing<String>>>,
        before_sign: Box<dyn FnOnce()>,
        after_sign: Box<dyn FnOnce(SignResult) -> SignResult>,
        write_policy: WriteSeam,
        stderr: Option<Box<dyn Write>>,
        fail_from: Option<usize>,
        fail_flush_from: Option<usize>,
        hook: Option<Box<dyn FnOnce()>>,
        buffer: Buffer,
    }

    impl Seams {
        fn new(fixture: &Fixture) -> Self {
            let profile = fixture.profile.clone();
            Self {
                load: Box::new(move |_| Ok(profile.clone())),
                terminal: true,
                stdout_terminal: None,
                read_policy: Box::new(|path| std::fs::read_to_string(path)),
                read_seed: Box::new(|| Ok(Zeroizing::new(owner_seed()))),
                before_sign: Box::new(|| {}),
                after_sign: Box::new(|result| result),
                write_policy: Box::new(atomic_write_string),
                stderr: None,
                fail_from: None,
                fail_flush_from: None,
                hook: None,
                buffer: Buffer::default(),
            }
        }

        /// `read_policy` serves the file, and its call `n` (from 1) runs
        /// `action` first.
        fn on_read(mut self, n: usize, action: impl FnOnce() + 'static) -> Self {
            let calls = Cell::new(0);
            let mut action = Some(action);
            self.read_policy = Box::new(move |path| {
                calls.set(calls.get() + 1);
                if calls.get() == n
                    && let Some(action) = action.take()
                {
                    action();
                }
                std::fs::read_to_string(path)
            });
            self
        }

        fn seed_panics(mut self) -> Self {
            self.read_seed = Box::new(|| panic!("the seed must not be read"));
            self
        }

        fn write_panics(mut self) -> Self {
            self.write_policy = Box::new(|_, _| panic!("the policy must not be written"));
            self
        }
    }

    struct Outcome {
        status: i32,
        envelope: Value,
        stderr: String,
    }

    impl Outcome {
        fn code(&self) -> &str {
            self.envelope["error"]["code"].as_str().unwrap_or_default()
        }

        fn message(&self) -> &str {
            self.envelope["error"]["message"]
                .as_str()
                .unwrap_or_default()
        }

        fn data(&self) -> &Value {
            &self.envelope["data"]
        }

        fn assert_pay_scope(scope: &Value) {
            assert_eq!(
                scope,
                &serde_json::json!([{"rule": 0, "tools": ["stellar_pay"], "wildcard": false}])
            );
        }

        fn assert_terminal_refusal(&self) {
            assert!(self.envelope["error"]["details"].get("preview").is_none());
            assert!(
                self.stderr
                    .starts_with("phase: before_write\nSpending summary\n")
            );
        }

        fn addition(&self) -> &str {
            &self.stderr[self.stderr.find("You add ").unwrap()..]
        }

        fn refused(&self, code: &str) {
            assert_eq!(self.status, 1, "{}", self.envelope);
            assert_eq!(self.code(), code, "{}", self.envelope);
        }

        fn succeeded(&self) {
            assert_eq!(self.status, 0, "{}", self.envelope);
            assert_eq!(self.envelope["ok"], true, "{}", self.envelope);
        }
    }

    fn args_for(profile: &str, recipient: &str, tools: &[&str]) -> AddCounterpartyArgs {
        AddCounterpartyArgs {
            profile: profile.to_owned(),
            recipient: recipient.to_owned(),
            tools: tools.iter().map(|tool| (*tool).to_owned()).collect(),
        }
    }

    fn args(recipient: &str) -> AddCounterpartyArgs {
        args_for(NAME, recipient, &[])
    }

    async fn drive(args: &impl EditCommand, seams: Seams) -> Outcome {
        let Seams {
            load,
            terminal,
            stdout_terminal,
            read_policy,
            mut read_seed,
            before_sign,
            after_sign,
            write_policy,
            stderr,
            fail_from,
            fail_flush_from,
            hook,
            buffer,
        } = seams;
        let _tty = crate::common::tty::tests::test_tty_streams(
            terminal,
            stdout_terminal.unwrap_or(terminal),
            terminal,
        );
        let mut stderr = stderr.unwrap_or_else(|| {
            Box::new(TestStderr {
                buffer: buffer.clone(),
                writes: 0,
                flushes: 0,
                fail_from,
                fail_flush_from,
                hook,
            })
        });
        render::take_rendered_for_test();
        let status = Dependencies {
            load_profile: load,
            init_keyring: || Ok::<(), WalletError>(()),
            is_terminal: stdin_and_stderr_are_terminals,
            read_policy,
            read_seed: move |prompt: &str, out: &mut dyn Write| {
                crate::common::tty::read_hidden_line_with(prompt, out, || {
                    read_seed().map(|seed| seed.to_string())
                })
            },
            sign: async move |seed: Zeroizing<String>,
                              label: &'static str,
                              mlock: MlockRequired,
                              ttl: u32,
                              enrolled: &[u8; 32],
                              raw: &str| {
                before_sign();
                after_sign(sign_with_seed_text(seed, label, mlock, ttl, enrolled, raw).await)
            },
            write_policy,
            stderr: &mut *stderr,
        }
        .execute(args)
        .await;
        let mut rendered = render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        Outcome {
            status,
            envelope: rendered.remove(0),
            stderr: buffer.text(),
        }
    }

    use super::super::init::tests::usdc_body;
    use super::super::set_limit::SetLimitArgs;
    use stellar_agent_core::profile::caip2::Caip2;

    fn limit_args(profile: &str, limit: &str, amount: &str) -> Result<SetLimitArgs, clap::Error> {
        use super::super::{PolicySubcommand, ProfileSubcommand};
        use clap::Parser as _;
        let cli = crate::Cli::try_parse_from([
            "stellar-agent",
            "profile",
            "policy",
            "set-limit",
            limit,
            amount,
            "--profile",
            profile,
        ])?;
        let crate::Commands::Profile(args) = cli.command else {
            panic!("expected profile")
        };
        let ProfileSubcommand::Policy(policy) = args.subcommand else {
            panic!("expected policy")
        };
        let PolicySubcommand::SetLimit(args) = policy.subcommand else {
            panic!("expected set-limit")
        };
        Ok(args)
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_checks_arguments_before_profile_io_without_echo() {
        let fixture = Fixture::draft(&body_with_total_budget());
        let seed = owner_seed();
        assert!(limit_args(NAME, "per-hour", "3").is_err());
        for amount in [
            "0",
            "-1",
            "1.00000001",
            "oops",
            "922337203685.4775808",
            &seed,
        ] {
            let args = limit_args(NAME, "total", amount).unwrap();
            assert!(!format!("{args:?}").contains(&seed));
            let mut seams = Seams::new(&fixture);
            seams.load = Box::new(|_| panic!("the profile must not load"));
            let outcome = drive(&args, seams).await;
            outcome.refused("profile.policy_invalid_amount");
            assert!(!outcome.envelope.to_string().contains(&seed));
            assert!(!outcome.stderr.contains(&seed));
        }
        let max = limit_args(NAME, "total", "922337203685.4775807").unwrap();
        assert_eq!(max.validate().unwrap(), i64::MAX);
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_edits_practice_rules_as_shipped_and_signed() {
        let practice =
            include_str!("../../../../../skills/stellar-agent-wallet-setup/assets/practice.toml");
        let expected = practice.replace("max_stroops = 2000000000", "max_stroops = 3000000001");
        for enroll in [false, true] {
            let raw = if enroll {
                signed(practice)
            } else {
                practice.to_owned()
            };
            let fixture = Fixture::with(|| profile_for("practice"), &raw, enroll);
            let args = limit_args("practice", "per-day", "300.0000001").unwrap();
            let outcome = drive(&args, Seams::new(&fixture)).await;
            outcome.succeeded();
            let data = outcome.data();
            assert_eq!(data["updated_rules"], serde_json::json!([0, 1]));
            assert_eq!(data["previous"], "200");
            assert_eq!(data["amount"], "300.0000001");
            assert_eq!(data["asset"], "native");
            assert_eq!(data["signed"], enroll);
            assert!(
                outcome
                    .stderr
                    .starts_with("phase: before_write\nSpending summary\n")
            );
            assert!(
                outcome
                    .stderr
                    .contains("limits[native].approval_above: 10 XLM\n")
            );
            assert!(
                outcome
                    .stderr
                    .contains("You change per-day of profile practice from 200 to 300.0000001 XLM")
            );
            if enroll {
                assert_eq!(
                    fixture.contents(),
                    signed(&expected.replace("sequence = 1", "sequence = 2"))
                );
            } else {
                assert_eq!(fixture.contents(), expected);
                assert!(
                    data["next_steps"][0]
                        .as_str()
                        .unwrap()
                        .contains("sign-policy")
                );
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_keeps_the_recipient_and_confirmation_on_one_screen() {
        use crate::common::spending_preview::tests::derived;
        use stellar_agent_core::policy::v1::presets::PresetAsset;

        // Leave the confirmation visible in a 45-line terminal.
        const MAX_LINES_BEFORE_PROMPT: usize = 45;
        let (preset, _) = derived("compute-day", PresetAsset::Native, false, false);
        let mut body = provisioning_body(false).parse::<DocumentMut>().unwrap();
        body["rules"] = preset["rules"].clone();
        let fixture = Fixture::with(provisioning_profile, &signed(&body.to_string()), true);
        let recipient = contract(7);
        let add = args_for(
            "operator",
            &recipient,
            &["stellar_pay", "stellar_pay_commit"],
        );
        drive(&add, Seams::new(&fixture)).await.succeeded();
        let args = limit_args("operator", "per-payment", "0.4").unwrap();
        let outcome = drive(&args, Seams::new(&fixture)).await;
        outcome.succeeded();
        let (before, _) = outcome.stderr.split_once(SEED_PROMPT).unwrap();
        assert!(
            before.lines().count() <= MAX_LINES_BEFORE_PROMPT,
            "{before}"
        );
        assert!(before.contains(&format!(
            "limits[native] for stellar_pay, stellar_pay_commit:\n  recipient {recipient}: allowed\n\
             limits[native] for stellar_x402_create_payment, stellar_x402_authenticated_payment:\n  recipient {recipient}: denied\n"
        )), "{before}");
        assert!(
            before.ends_with(
                "You change per-payment of profile operator from 5 to 0.4 XLM in 4 payment rules.\n"
            ),
            "{before}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_preserves_crlf_and_the_last_line() {
        let original = body_with_total_budget();
        let crlf = |text: &str| text.trim_end_matches('\n').replace('\n', "\r\n");
        let raw = crlf(&signed(&original));
        let fixture = Fixture::with(|| profile_for(NAME), &raw, true);
        let args = limit_args(NAME, "total", "25").unwrap();
        drive(&args, Seams::new(&fixture)).await.succeeded();
        let changed = original
            .replace("sequence = 1", "sequence = 2")
            .replace("200000000", "250000000");
        assert_eq!(fixture.contents(), crlf(&signed(&changed)));
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_refuses_to_reformat_unrelated_lines() {
        let raw = body_with_total_budget().replacen('\n', "\r\n", 1);
        let fixture = Fixture::draft(&raw);
        let args = limit_args(NAME, "total", "25").unwrap();
        let outcome = drive(&args, Seams::new(&fixture).write_panics()).await;
        outcome.refused("profile.policy_limit_ambiguous");
        assert!(outcome.message().contains("payment rules [0]"));
        assert!(outcome.message().contains("formatting"));
        assert_eq!(fixture.contents(), raw);
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_previews_the_issuer_signs_and_advances_the_pin() {
        let raw = usdc_body(Caip2::Testnet, NAME, "api-day", false, true);
        let fixture = Fixture::signed(&raw);
        fixture.pin(1, fixture.digest(), owner_public());
        let args = limit_args(NAME, "per-day", "3").unwrap();
        let outcome = drive(&args, Seams::new(&fixture)).await;
        outcome.succeeded();
        let asset = format!(
            "USDC:{}",
            stellar_agent_stablecoin::pins::USDC_TESTNET_ISSUER
        );
        let data = outcome.data();
        assert_eq!(data["asset"], asset);
        assert_eq!(data["limit"], "per-day");
        assert_eq!(data["changed"], true);
        assert_eq!(data["signed"], true);
        assert_eq!(data["sequence"], 2);
        assert_eq!(data["digest"], to_hex(&fixture.digest()));
        assert_eq!(
            data["next_steps"],
            serde_json::json!(["Restart the agent program and, if used, the approval page."])
        );
        assert!(
            data["warnings"]
                .as_array()
                .unwrap()
                .contains(&Value::from(TOTAL_RESTART))
        );
        assert!(
            outcome
                .stderr
                .starts_with("phase: before_write\nSpending summary\n")
        );
        assert!(
            outcome
                .stderr
                .contains(&format!("limits[{asset}].per_tx_cap: 0.2 USDC\n"))
        );
        assert!(outcome.stderr.contains(".approval_above: none\n"));
        assert!(outcome.stderr.contains(&format!("\nYou change per-day of profile {NAME} from 2 to 3 {asset} in 4 payment rules.\nper-day has no effect because of per-week.\nper-day has no effect because of total.\n{TOTAL_RESTART}\n{SEED_PROMPT}")), "{}", outcome.stderr);
        load_signed_policy_text(
            &fixture.contents(),
            NAME,
            &owner_public(),
            &fixture.profile.network_passphrase,
        )
        .unwrap();
        let PinState::Present(pin) =
            read_pin_without_creating(&fixture.window, &fixture.profile).unwrap()
        else {
            panic!("missing pin")
        };
        assert_eq!(pin.sequence(), 2);
        assert_eq!(pin.digest(), fixture.digest());
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_compares_numbers_before_reading_the_pin() {
        let raw = body_with_total_budget().replace("\"200000000\"", "\"0200000000\"");
        let fixture = Fixture::signed(&raw);
        let before = fixture.contents();
        put_entry(
            &policy_pin_entry_ref(&fixture.profile.policy_window_state_key_id),
            "pin entry",
        );
        let args = limit_args(NAME, "total", "20.0000000").unwrap();
        let outcome = drive(&args, Seams::new(&fixture).seed_panics().write_panics()).await;
        outcome.succeeded();
        assert_eq!(outcome.data()["changed"], false);
        assert_eq!(outcome.data()["signed"], false);
        assert_eq!(outcome.data()["updated_rules"], serde_json::json!([]));
        assert_eq!(fixture.contents(), before);
        load_signed_policy_text(
            &before,
            NAME,
            &owner_public(),
            &fixture.profile.network_passphrase,
        )
        .unwrap();
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_names_ambiguous_rules_and_preserves_the_file() {
        let pay = rule("stellar_pay", "allow", TOTAL_BUDGET);
        let commit = rule("stellar_pay_commit", "allow", TOTAL_BUDGET);
        for (rules, limit, detail) in [
            (
                vec![rule("stellar_balances", "allow", "")],
                "total",
                "no editable payment rules",
            ),
            (vec![rule("*", "allow", TOTAL_BUDGET)], "total", "rule 0"),
            (
                vec![rule("stellar_pay", "deny", ""), pay.clone()],
                "total",
                "rule 0 shadows rule 1",
            ),
            (
                vec![pay.clone(), commit.replace("200000000", "200000001")],
                "total",
                "[0, 1]",
            ),
            (
                vec![pay.clone(), rule("stellar_pay_commit", "allow", "")],
                "total",
                "[0, 1]",
            ),
            (
                vec![
                    pay.clone(),
                    commit.replace("native", &format!("USDC:{}", account(4))),
                ],
                "total",
                "[0, 1]",
            ),
            (
                vec![
                    pay.clone(),
                    rule(
                        "stellar_pay_commit",
                        "allow",
                        r#"{kind="asset_allowlist", assets=["native","other"]}"#,
                    ),
                ],
                "total",
                "[0, 1]",
            ),
            (
                vec![pay.replace("native", "USDC")],
                "total",
                "the asset with its issuer, for example `USDC:G...`",
            ),
            (vec![pay.clone()], "per-payment", "per-payment is missing"),
            (vec![pay.clone()], "per-day", "per-day is missing"),
            (vec![pay], "per-week", "per-week is missing"),
        ] {
            let raw = body_of(NAME, &rules);
            let fixture = Fixture::draft(&raw);
            let args = limit_args(NAME, limit, "3").unwrap();
            let outcome = drive(&args, Seams::new(&fixture).write_panics()).await;
            outcome.refused("profile.policy_limit_ambiguous");
            assert!(outcome.message().contains(detail), "{}", outcome.message());
            assert_eq!(fixture.contents(), raw);
        }
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_explains_when_the_rules_prevent_the_change() {
        let cap = TOTAL_BUDGET.replace("total_budget", "per_tx_cap");
        let rules = [
            rule("stellar_pay", "allow", &cap),
            rule("stellar_pay_commit", "require_approval", &cap),
            rule("stellar_x402_create_payment", "require_approval", &cap),
        ];
        for (payment, targets, asking) in [
            (&rules[..2], "[0, 1]", "rule 1 already asks"),
            (&rules[..], "[0, 1, 2]", "rules 1, 2 already ask"),
        ] {
            let raw = body_of(NAME, payment);
            for limit in ["total", "approval-above"] {
                let fixture = Fixture::draft(&raw);
                let args = limit_args(NAME, limit, "3").unwrap();
                let outcome = drive(&args, Seams::new(&fixture).write_panics()).await;
                outcome.refused("profile.policy_limit_ambiguous");
                assert_eq!(
                    outcome.message(),
                    format!(
                        "payment rules {targets}: {asking} the owner before every payment, so \
                         {limit} does not apply there. Review the payment rules and edit them by hand."
                    )
                );
                assert_eq!(fixture.contents(), raw);
            }
        }

        let draft = body_of(NAME, &rules[..1]);
        for (raw, cause) in [
            (
                draft.replace("sequence = 1\n", ""),
                "policy v2 requires `sequence`",
            ),
            (
                version_1(&draft),
                "rule[0].criteria[1]: total_budget requires policy version 2",
            ),
        ] {
            let fixture = Fixture::draft(&raw);
            let args = limit_args(NAME, "total", "3").unwrap();
            let outcome = drive(&args, Seams::new(&fixture).write_panics()).await;
            outcome.refused(POLICY_BODY_INVALID);
            assert_eq!(
                outcome.message(),
                format!(
                    "the V1 policy loader refuses the edited draft of policy file {} \
                     (policy file parse failed: {cause}); correct the draft, then run the command again. \
                     The policy file is unchanged.",
                    fixture.path.display()
                )
            );
            assert_eq!(fixture.contents(), raw);
        }
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_keeps_loader_reasons_and_gives_amount_advice() {
        let threshold = "rule[0].criteria[3]: `approval_above` threshold must be less than the `per_tx_cap` bound";
        for (preset, unlisted, limit, amount, cause) in [
            ("shop-day", false, "approval-above", "50", threshold),
            ("shop-day", false, "per-payment", "25", threshold),
            (
                "api-day",
                true,
                "per-day",
                "0.5",
                "rule[0].criteria[1].unlisted: `per_period_stroops` must be less than the `per_period_cap` bound of the same window",
            ),
        ] {
            let raw = usdc_body(Caip2::Testnet, NAME, preset, unlisted, true);
            for enroll in [false, true] {
                let fixture = if enroll {
                    Fixture::signed(&raw)
                } else {
                    Fixture::draft(&raw)
                };
                let before = fixture.contents();
                let args = limit_args(NAME, limit, amount).unwrap();
                let outcome = drive(&args, Seams::new(&fixture).seed_panics().write_panics()).await;
                outcome.refused(POLICY_BODY_INVALID);
                let (body, result) = if enroll {
                    ("body", "No file was written.")
                } else {
                    ("edited draft", "The policy file is unchanged.")
                };
                assert_eq!(
                    outcome.message(),
                    format!(
                        "the V1 policy loader refuses the {body} of policy file {} \
                         (policy file parse failed: {cause}); choose another amount, or first change \
                         approval-above or the limits for unlisted recipients by hand. {result}",
                        fixture.path.display()
                    )
                );
                assert_eq!(fixture.contents(), before);
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn set_limit_warns_for_each_ineffective_limit_and_account_tool() {
        let caps = r#"{kind="per_tx_cap", asset="native", max_stroops=50},
            {kind="approval_above", asset="native", max_stroops=40},
            {kind="per_period_cap", asset="native", window="1d", max_stroops=40},
            {kind="per_period_cap", asset="native", window="1w", max_stroops=30}"#;
        let raw = body_of(
            NAME,
            &[
                rule("stellar_pay", "allow", caps),
                rule("stellar_create_account", "allow", TOTAL_BUDGET),
                rule("stellar_create_account_commit", "allow", TOTAL_BUDGET),
            ],
        );
        let fixture = Fixture::draft(&raw);
        let args = limit_args(NAME, "total", "0.000002").unwrap();
        let outcome = drive(&args, Seams::new(&fixture).seed_panics()).await;
        outcome.succeeded();
        let data = outcome.data();
        assert!(data["previous"].is_null());
        let warnings = data["warnings"].as_array().unwrap();
        for (limit, bounds) in [
            ("per-payment", &["per-day", "per-week", "total"][..]),
            ("approval-above", &["per-day", "per-week", "total"]),
            ("per-day", &["per-week", "total"]),
            ("per-week", &["total"]),
        ] {
            for bound in bounds {
                let expected = if limit == "approval-above" {
                    format!(
                        "approval-above has no effect because of {bound}: {bound} stops a payment before it is large enough to need your approval."
                    )
                } else {
                    format!("{limit} has no effect because of {bound}.")
                };
                assert!(
                    warnings.iter().any(|warning| warning == &expected),
                    "{expected}: {warnings:?}"
                );
            }
        }
        for tool in ["stellar_create_account", "stellar_create_account_commit"] {
            assert!(warnings.iter().any(|w| {
                w.as_str()
                    .unwrap()
                    .contains(&format!("{tool} did not change"))
            }));
        }
        for warning in warnings {
            assert!(
                outcome
                    .stderr
                    .lines()
                    .any(|line| line == warning.as_str().unwrap())
            );
        }
        assert_eq!(fixture.contents().matches(TOTAL_BUDGET).count(), 2);
        drop(fixture);
        let fixture = Fixture::signed(&raw);
        let outcome = drive(&args, Seams::new(&fixture)).await;
        outcome.succeeded();
        let (before, _) = outcome.stderr.split_once(SEED_PROMPT).unwrap();
        let signed = outcome.data()["warnings"].as_array().unwrap();
        for warning in warnings.iter().chain([&Value::from(TOTAL_RESTART)]) {
            assert_eq!(signed.iter().filter(|w| *w == warning).count(), 1);
            assert_eq!(
                before
                    .lines()
                    .filter(|line| *line == warning.as_str().unwrap())
                    .count(),
                1
            );
        }
    }

    // ── Common start ─────────────────────────────────────────────────────────

    #[tokio::test]
    #[serial]
    async fn invalid_recipient_precedes_profile_io() {
        let fixture = Fixture::draft(&body());
        let mut seams = Seams::new(&fixture);
        seams.load = Box::new(|_| panic!("the profile must not load"));
        seams.read_policy = Box::new(|_| panic!("the policy must not be read"));
        let outcome = drive(&args("invalid"), seams).await;
        outcome.refused("profile.policy_recipient_invalid");
        assert_eq!(
            outcome.message(),
            "the recipient must be a G, M, C, or W payment address"
        );
    }

    #[tokio::test]
    #[serial]
    async fn mistyped_seed_as_recipient_is_not_echoed() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&owner_seed()), Seams::new(&fixture)).await;
        outcome.refused("profile.policy_recipient_invalid");
        assert!(!outcome.envelope.to_string().contains(&owner_seed()));
        assert!(!outcome.stderr.contains(&owner_seed()));
    }

    #[test]
    fn tool_flag_accepts_payment_tools_only() {
        use clap::Parser as _;
        let parse = |tool: &str| {
            crate::Cli::try_parse_from([
                "stellar-agent",
                "profile",
                "policy",
                "add-counterparty",
                "--profile",
                NAME,
                "--recipient",
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
                "--tool",
                tool,
            ])
        };
        for tool in PROTECTED_VALUE_OUT_TOOLS {
            assert!(parse(tool).is_ok(), "{tool}");
        }
        for tool in ["stellar_balances", "stellar_trustline", "*", ""] {
            let error = parse(tool).err().unwrap();
            assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue, "{tool}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn add_counterparty_unparsable_body_refuses() {
        let fixture = Fixture::draft("version = 2\n[");
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).write_panics()).await;
        outcome.refused("profile.policy_body_invalid");
        assert_eq!(
            outcome.message(),
            "the policy body does not parse at byte 13"
        );
        assert_eq!(fixture.contents(), "version = 2\n[");
    }

    /// `body()` with `signature` set to `value` as a root key.
    fn with_root_signature(value: &str) -> String {
        body().replacen(
            "sequence = 1\n",
            &format!("sequence = 1\nsignature = {value}\n"),
            1,
        )
    }

    async fn takes_signed_path(value: &str) {
        let raw = with_root_signature(value);
        let fixture = Fixture::with(|| profile_for(NAME), &raw, true);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).write_panics()).await;
        assert_eq!(outcome.status, 1, "{}", outcome.envelope);
        assert!(
            outcome.code().starts_with("policy."),
            "{}",
            outcome.envelope
        );
        assert_eq!(fixture.contents(), raw);
    }

    #[tokio::test]
    #[serial]
    async fn scalar_signature_takes_signed_path() {
        takes_signed_path("\"x\"").await;
    }

    #[tokio::test]
    #[serial]
    async fn inline_signature_takes_signed_path() {
        takes_signed_path("{ owner_id = \"G\", sig = \"00\" }").await;
    }

    #[tokio::test]
    #[serial]
    async fn array_signature_takes_signed_path() {
        takes_signed_path("[\"x\"]").await;
    }

    #[tokio::test]
    #[serial]
    async fn failed_signature_refuses_with_reason() {
        let mut document = signed(&body()).parse::<DocumentMut>().unwrap();
        document["signature"]["sig"] = toml_edit::value("00".repeat(64));
        let raw = document.to_string();
        let fixture = Fixture::with(|| profile_for(NAME), &raw, true);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).write_panics()).await;
        outcome.refused("policy.owner_signature_invalid");
        let message = outcome.message();
        assert!(
            message.contains("The body changed since the owner signed it, or another owner"),
            "{message}"
        );
        assert!(
            message.contains(&format!(
                "Review the body, then sign it with `{SIGN_COMMAND}`. The policy file"
            )),
            "{message}"
        );
        assert_eq!(fixture.contents(), raw);
    }

    #[tokio::test]
    #[serial]
    async fn tampered_body_refuses() {
        let raw =
            signed(&body()).replace("decision = \"allow\"", "decision = \"require_approval\"");
        let fixture = Fixture::with(|| profile_for(NAME), &raw, true);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).write_panics()).await;
        outcome.refused("policy.owner_signature_invalid");
        assert_eq!(fixture.contents(), raw);
    }

    #[tokio::test]
    #[serial]
    async fn core_refusal_keeps_its_code() {
        let raw = rule_body(NAME, "stellar_pay", "\"G_ACCOUNT\"", &[contract(8)]);
        let fixture = Fixture::draft(&raw);
        let outcome = drive(&args(&contract(9)), Seams::new(&fixture).write_panics()).await;
        outcome.refused("profile.policy_recipient_kind_conflict");
        let expected =
            add_payment_recipient(&raw, &fixture.profile.network_passphrase, &contract(9), &[])
                .unwrap_err();
        assert_eq!(outcome.message(), expected.to_string());
        assert_eq!(fixture.contents(), raw);
    }

    #[tokio::test]
    #[serial]
    async fn ambiguous_refusal_adds_the_tool_hint() {
        let wildcard = rule_body(NAME, "*", BOTH_KINDS, &[]);
        let fixture = Fixture::draft(&wildcard);
        let outcome = drive(
            &args_for(NAME, &account(7), &["stellar_pay"]),
            Seams::new(&fixture).write_panics(),
        )
        .await;
        outcome.refused("profile.policy_counterparty_ambiguous");
        let core = add_payment_recipient(
            &wildcard,
            &fixture.profile.network_passphrase,
            &account(7),
            &["stellar_pay"],
        )
        .unwrap_err();
        assert_eq!(outcome.message(), format!("{core} {HINT_WITH_TOOLS}"));
        drop(fixture);

        let differing = format!(
            "{}{}",
            body_listing(&[account(5)]),
            rule("stellar_pay_commit", "allow", &allowlist(BOTH_KINDS, &[]))
        );
        let fixture = Fixture::draft(&differing);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).write_panics()).await;
        outcome.refused("profile.policy_counterparty_ambiguous");
        let core = add_payment_recipient(
            &differing,
            &fixture.profile.network_passphrase,
            &account(7),
            &[],
        )
        .unwrap_err();
        assert!(
            core.to_string()
                .ends_with("Supply a selection whose target lists hold the same entries.")
        );
        assert_eq!(outcome.message(), format!("{core} {HINT_WITHOUT_TOOLS}"));
    }

    // ── Signed success ───────────────────────────────────────────────────────

    #[tokio::test]
    #[serial]
    async fn signed_success_fields_are_exact() {
        let fixture = Fixture::signed(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        let data = outcome.data();
        let mut keys: Vec<&str> = data
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "changed",
                "denied_tools",
                "digest",
                "edit_scope",
                "kind",
                "kinds_added",
                "next_steps",
                "owner_address",
                "policy_path",
                "previous_sequence",
                "profile",
                "recipient",
                "sequence",
                "signed",
                "split_rules",
                "ungated_tools",
                "updated_rules",
                "warnings",
            ]
        );
        assert_eq!(data["profile"], NAME);
        assert_eq!(data["recipient"], account(7));
        assert_eq!(data["kind"], "G_ACCOUNT");
        assert_eq!(data["changed"], true);
        assert_eq!(data["signed"], true);
        assert_eq!(data["policy_path"], fixture.path.display().to_string());
        assert_eq!(data["updated_rules"], serde_json::json!([0]));
        assert_eq!(data["kinds_added"], serde_json::json!([]));
        assert_eq!(data["split_rules"], serde_json::json!([]));
        Outcome::assert_pay_scope(&data["edit_scope"]);
        assert_eq!(data["ungated_tools"], serde_json::json!([]));
        assert_eq!(
            data["denied_tools"],
            serde_json::json!(&PROTECTED_VALUE_OUT_TOOLS[1..])
        );
        assert_eq!(data["owner_address"], seed_material(OWNER).2);
        assert_eq!(data["previous_sequence"], 1);
        assert_eq!(data["sequence"], 2);
        assert_eq!(data["digest"], to_hex(&fixture.digest()));
        assert_eq!(data["warnings"], serde_json::json!([]));
        load_signed_policy_text(
            &fixture.contents(),
            NAME,
            &owner_public(),
            &fixture.profile.network_passphrase,
        )
        .unwrap();
    }

    #[tokio::test]
    #[serial]
    async fn success_carries_no_seed_derived_text() {
        let fixture = Fixture::signed(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        let text = outcome.envelope.to_string();
        let address = seed_material(OWNER).2;
        assert_eq!(text.matches(&address).count(), 1, "{text}");
        assert!(!text.contains(&to_hex(&owner_public())), "{text}");
        assert!(
            !text.contains(&owner_key_fingerprint(&owner_public())),
            "{text}"
        );
        assert!(!text.contains(&owner_seed()), "{text}");
    }

    // ── Preview ──────────────────────────────────────────────────────────────

    #[tokio::test]
    #[serial]
    async fn preview_precedes_guard() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture);
        let path = fixture.path.clone();
        seams.hook = Some(Box::new(move || {
            assert!(
                acquire(&path).is_ok(),
                "the guard is taken after the preview"
            );
        }));
        drive(&args(&account(7)), seams).await.succeeded();
    }

    #[tokio::test]
    #[serial]
    async fn preview_precedes_prompt() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture);
        let buffer = seams.buffer.clone();
        seams.read_seed = Box::new(move || {
            assert!(buffer.has_preview(), "{}", buffer.text());
            Ok(Zeroizing::new(owner_seed()))
        });
        drive(&args(&account(7)), seams).await.succeeded();
    }

    #[tokio::test]
    #[serial]
    async fn preview_precedes_write() {
        let fixture = Fixture::draft(&body());
        let mut seams = Seams::new(&fixture);
        let buffer = seams.buffer.clone();
        seams.write_policy = Box::new(move |path, text| {
            assert!(buffer.has_preview(), "{}", buffer.text());
            atomic_write_string(path, text)
        });
        drive(&args(&account(7)), seams).await.succeeded();
    }

    fn assert_preview(stderr: &str, expected: &SpendingSummary) {
        let (text, _) =
            crate::common::spending_preview::tests::shown(OutputFormat::Table, expected, None);
        assert!(stderr.starts_with(&text), "{stderr}");
    }

    #[tokio::test]
    #[serial]
    async fn preview_matches_the_signed_body() {
        let fixture = Fixture::signed(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        let expected = fixture.written_summary(AuthorityStatus::RequiresSignature);
        assert_eq!(expected.sequence, Some(2));
        assert_preview(&outcome.stderr, &expected);
    }

    #[tokio::test]
    #[serial]
    async fn preview_states_wildcard_scope() {
        let fixture = Fixture::signed(&rule_body(NAME, "*", BOTH_KINDS, &[]));
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        let scope = &outcome.data()["edit_scope"];
        assert_eq!(scope[0]["rule"], 0);
        assert_eq!(scope[0]["wildcard"], true);
        let tools: Vec<&str> = scope[0]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool.as_str().unwrap())
            .collect();
        for tool in [
            "stellar_balances",
            "stellar_pay",
            "stellar_trustline",
            "stellar_claim",
        ] {
            assert!(tools.contains(&tool), "{tool}: {tools:?}");
        }
        assert!(
            outcome
                .addition()
                .contains("rule 0: every tool that reaches this rule")
        );
    }

    #[tokio::test]
    #[serial]
    async fn signed_counterparty_preview_shows_the_configured_fee() {
        let fixture = Fixture::signed(&format!(
            "contract_transfer_max_fee_stroops = 500000\n{}",
            body()
        ));
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert!(
            outcome
                .stderr
                .contains("contract_transfer_fee_cap.status: requires_signature\n")
        );
        assert!(
            outcome
                .stderr
                .contains("contract_transfer_fee_cap.effective_stroops: none\n")
        );
        assert!(
            outcome
                .stderr
                .contains("contract_transfer_fee_cap.configured_stroops: 500000\n")
        );
    }

    #[tokio::test]
    #[serial]
    async fn protected_counterparty_previews_use_profile_requirements() {
        let recipient = account(7);
        for (signed_body, pinned) in [(false, false), (true, false), (true, true)] {
            for listed in [false, true] {
                let raw = rule_body(NAME, "stellar_pay", BOTH_KINDS, if listed { std::slice::from_ref(&recipient) } else { &[] })
                    .replace("chain = \"*\"", "chain = \"stellar:testnet\"")
                    .replace(" }]", ", unlisted = { mode = \"budget\", per_tx_stroops = 10, per_period_stroops = 20, window = \"1d\" } }]")
                    .replace("criteria = [", "criteria = [{ kind = \"asset_allowlist\", assets = [\"native\"] }, ");
                let raw = raw.replace("criteria = [", "criteria = [{ kind = \"per_tx_cap\", asset = \"native\", max_stroops = 100 }, { kind = \"per_period_cap\", asset = \"native\", window = \"1d\", max_stroops = 200 }, { kind = \"rate_limit\", window = \"1d\", max_calls = 10 }, ");
                let mut document = raw.parse::<DocumentMut>().unwrap();
                let mut base = super::super::sign_policy::tests::provisioning_body(false)
                    .parse::<DocumentMut>()
                    .unwrap();
                let mut protections = base.remove("mainnet").unwrap();
                protections["chain"] = toml_edit::value("stellar:testnet");
                document.insert("protections", protections);
                let raw = document.to_string();
                let raw = if signed_body { signed(&raw) } else { raw };
                let fixture = Fixture::with(|| protected_testnet_profile(NAME), &raw, signed_body);
                if pinned {
                    fixture.pin(1, fixture.digest(), owner_public());
                }
                let mut seams = Seams::new(&fixture);
                seams.terminal = signed_body;
                let outcome = drive(&args(&recipient), seams).await;
                outcome.succeeded();
                if !signed_body || listed {
                    let summary = &outcome.data()["spending_summary"];
                    assert_eq!(summary["unlisted_exhaustion"]["uniform"], "approval");
                    assert_eq!(
                        summary["authority_status"],
                        if signed_body { "verified" } else { "draft" }
                    );
                }
                // This table holds a passkey, so a draft needs the signature only.
                assert_eq!(
                    outcome.data().get("next_steps"),
                    if !signed_body {
                        Some(serde_json::json!([ENABLE_COMMAND]))
                    } else if listed {
                        None
                    } else if pinned {
                        Some(serde_json::json!([APPROVALS_ENDED, RESTART]))
                    } else {
                        Some(serde_json::json!([RESTART]))
                    }
                    .as_ref()
                );
                assert_eq!(
                    outcome
                        .stderr
                        .contains(&format!("Next: {APPROVALS_ENDED}\n")),
                    pinned && !listed
                );
                if !listed {
                    assert!(outcome.stderr.contains("unlisted_exhaustion: approval\n"));
                    assert!(outcome.stderr.contains(".per_tx_cap: 0.00001 XLM\n"));
                }
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn signer_body_must_equal_preview() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture);
        seams.after_sign = Box::new(|result| {
            let (body, derived, _, _) = result?;
            let altered = body.replace("decision = \"allow\"", "decision = \"require_approval\"");
            let key = ed25519_dalek::SigningKey::from_bytes(&OWNER);
            let altered_digest = digest(&canonical_bytes(&altered).unwrap());
            Ok((
                altered,
                derived,
                sign(&altered_digest, &key),
                altered_digest,
            ))
        });
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("sign_policy.policy_body_invalid");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn rendered_text_is_verified_before_replace() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture);
        seams.after_sign = Box::new(|result| {
            let (body, derived, mut signature, body_digest) = result?;
            signature[0] ^= 1;
            Ok((body, derived, signature, body_digest))
        });
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("sign_policy.policy_body_invalid");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn preview_failure_writes_nothing() {
        let fixture = Fixture::draft(&body());
        let mut seams = Seams::new(&fixture).write_panics();
        seams.stderr = Some(Box::new(render::FailingWriter::Write));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("profile.spending_preview_unwritable");
        assert_eq!(fixture.contents(), body());
        assert!(!fixture.lock_path().exists());
    }

    #[tokio::test]
    #[serial]
    async fn terminal_refusal_does_not_repeat_the_preview() {
        let fixture = Fixture::signed(&body());
        let _guard = acquire(&fixture.path).unwrap();
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.refused("sign_policy.authoring_lock_busy");
        outcome.assert_terminal_refusal();
    }

    // ── Listed recipients ────────────────────────────────────────────────────

    fn listed_fixture() -> Fixture {
        Fixture::signed(&body_listing(&[account(7)]))
    }

    #[tokio::test]
    #[serial]
    async fn listed_signed_recipient_exits_zero() {
        let fixture = listed_fixture();
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        let data = outcome.data();
        assert_eq!(data["changed"], false);
        assert_eq!(data["signed"], false);
        assert_eq!(data["covered_by"], account(7));
        assert_eq!(data["updated_rules"], serde_json::json!([]));
        assert_eq!(data["spending_summary"]["authority_status"], "verified");
        assert!(data.get("next_steps").is_none());
        assert_eq!(outcome.stderr, "");
    }

    #[tokio::test]
    #[serial]
    async fn listed_signed_recipient_needs_no_seed() {
        let fixture = listed_fixture();
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.succeeded();
    }

    #[tokio::test]
    #[serial]
    async fn listed_signed_recipient_reads_no_pin() {
        let fixture = listed_fixture();
        put_entry(
            &policy_pin_entry_ref(&fixture.profile.policy_window_state_key_id),
            "pin entry",
        );
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
    }

    #[tokio::test]
    #[serial]
    async fn listed_signed_recipient_writes_nothing() {
        let fixture = listed_fixture();
        let before = fixture.contents();
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).write_panics()).await;
        outcome.succeeded();
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn listed_signed_recipient_takes_no_guard() {
        let fixture = listed_fixture();
        let _guard = acquire(&fixture.path).unwrap();
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
    }

    #[tokio::test]
    #[serial]
    async fn listed_precedes_rotation_refusal() {
        let fixture = listed_fixture();
        fixture.pin(1, fixture.digest(), seed_material([0x62; 32]).1);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
    }

    fn version_1(raw: &str) -> String {
        raw.replace("version = 2\n", "version = 1\n")
            .replace("sequence = 1\n", "")
    }

    #[tokio::test]
    #[serial]
    async fn listed_precedes_version_refusal() {
        let fixture = Fixture::signed(&version_1(&body_listing(&[account(7)])));
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert_eq!(outcome.data()["changed"], false);
    }

    // ── W notes ──────────────────────────────────────────────────────────────

    #[tokio::test]
    #[serial]
    async fn w_recipient_note_is_exact() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&w_address(8, 9)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert!(
            outcome.stderr.contains(
                "\nNote: the wallet does not pay W destinations yet; this entry takes effect \
                 when it does.\n"
            ),
            "{}",
            outcome.stderr
        );
    }

    #[tokio::test]
    #[serial]
    async fn w_recipient_field_is_exact() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&w_address(8, 9)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert_eq!(
            outcome.data()["destination_note"],
            "the wallet does not pay W destinations yet; this entry takes effect when it does."
        );
        assert_eq!(outcome.data()["kind"], "C_ACCOUNT");
    }

    #[tokio::test]
    #[serial]
    async fn w_note_absent_for_contract() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&contract(8)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert!(outcome.data().get("destination_note").is_none());
        assert!(!outcome.stderr.contains("Note:"), "{}", outcome.stderr);
    }

    #[tokio::test]
    #[serial]
    async fn note_failure_keeps_exit_zero() {
        let fixture = Fixture::draft(&body());
        let mut seams = Seams::new(&fixture);
        seams.fail_from = Some(3);
        let outcome = drive(&args(&w_address(8, 9)), seams).await;
        outcome.succeeded();
        assert!(fixture.contents().contains(&w_address(8, 9)));
        assert!(!outcome.stderr.contains("Note:"));
        drop(fixture);

        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture);
        seams.fail_from = Some(4);
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.succeeded();
        assert!(fixture.contents().contains(&account(7)));
        assert_eq!(outcome.data()["next_steps"], serde_json::json!([RESTART]));
        assert!(!outcome.stderr.contains("Next:"));
    }

    // ── Draft path ───────────────────────────────────────────────────────────

    #[tokio::test]
    #[serial]
    async fn unsigned_draft_needs_no_seed() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.succeeded();
        assert!(!outcome.stderr.contains(SEED_PROMPT));
    }

    #[tokio::test]
    #[serial]
    async fn unsigned_draft_reads_no_keyring() {
        let fixture = Fixture::draft(&body());
        let mut seams = Seams::new(&fixture);
        seams.before_sign = Box::new(|| panic!("a draft is not signed"));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.succeeded();
        assert!(read_owner_pubkey(NAME).is_err(), "no owner is enrolled");
    }

    #[tokio::test]
    #[serial]
    async fn unsigned_draft_needs_no_terminal() {
        let fixture = Fixture::draft(&body());
        let mut seams = Seams::new(&fixture);
        seams.terminal = false;
        drive(&args(&account(7)), seams).await.succeeded();
    }

    #[tokio::test]
    #[serial]
    async fn unsigned_draft_stays_unsigned() {
        let fixture = Fixture::draft(&body());
        drive(&args(&account(7)), Seams::new(&fixture))
            .await
            .succeeded();
        let written = fixture.contents().parse::<DocumentMut>().unwrap();
        assert!(!written.contains_key("signature"));
        assert!(fixture.contents().contains(&account(7)));
    }

    #[tokio::test]
    #[serial]
    async fn unsigned_draft_keeps_its_sequence() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        let written = fixture.contents().parse::<DocumentMut>().unwrap();
        assert_eq!(written["sequence"].as_integer(), Some(1));
        assert!(outcome.data().get("sequence").is_none());
    }

    #[tokio::test]
    #[serial]
    async fn draft_preview_is_labeled_draft() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert!(outcome.stderr.contains("authority_status: draft\n"));
        assert!(outcome.addition().contains("rule 0: stellar_pay"));
        assert!(!outcome.stderr.contains(RESTART));
    }

    async fn drive_policy_edit(set_limit: bool, seams: Seams) -> Outcome {
        if set_limit {
            drive(&limit_args(NAME, "total", "25").unwrap(), seams).await
        } else {
            drive(&args(&account(7)), seams).await
        }
    }

    #[tokio::test]
    #[serial]
    async fn draft_answers_repeat_the_preview_only_for_redirected_output() {
        for set_limit in [false, true] {
            let raw = body_with_total_budget();
            let fixture = Fixture::draft(&raw);
            let terminal = drive_policy_edit(set_limit, Seams::new(&fixture)).await;
            terminal.succeeded();
            assert!(terminal.data().get("spending_summary").is_none());
            let expected = fixture.written_summary(AuthorityStatus::Draft);
            assert_preview(&terminal.stderr, &expected);
            let mut full = terminal.data().clone();
            full["spending_summary"] = serde_json::json!(expected);

            for stderr in [false, true] {
                std::fs::write(&fixture.path, &raw).unwrap();
                let mut seams = Seams::new(&fixture);
                seams.terminal = stderr;
                seams.stdout_terminal = Some(false);
                let outcome = drive_policy_edit(set_limit, seams).await;
                outcome.succeeded();
                assert_preview(&outcome.stderr, &expected);
                assert_eq!(outcome.data(), &full);
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn draft_envelope_is_labeled_draft() {
        let fixture = Fixture::draft(&body());
        let mut seams = Seams::new(&fixture);
        seams.terminal = false;
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.succeeded();
        assert_eq!(
            outcome.data()["spending_summary"]["authority_status"],
            "draft"
        );
        assert_eq!(outcome.data()["signed"], false);
        assert_eq!(outcome.data()["changed"], true);
    }

    /// `body()` with a second rule that no call can meet.
    fn body_with_session_rule() -> String {
        format!(
            "{}\n[[rules]]\nmatch = {{ tool = \"stellar_balances\", chain = \"*\" }}\n\
             criteria = [{{ kind = \"sep10_session_active\" }}]\ndecision = \"allow\"\n",
            body()
        )
    }

    #[tokio::test]
    #[serial]
    async fn a_session_criterion_refuses_a_signed_edit_before_the_prompt() {
        let fixture = Fixture::signed(&body_with_session_rule());
        let before = fixture.contents();
        let outcome = drive(
            &args(&account(7)),
            Seams::new(&fixture).seed_panics().write_panics(),
        )
        .await;
        outcome.refused("sign_policy.policy_body_invalid");
        assert_eq!(
            outcome.message(),
            format!(
                "policy file {} cannot be signed: rule[1].criteria[0]: sep10_session_active can \
                 never be met, because this wallet keeps no login session; remove the criterion, \
                 then sign again. No file was written.",
                fixture.path.display()
            )
        );
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn a_draft_with_a_session_criterion_takes_a_recipient_and_stays_unsigned() {
        let fixture = Fixture::draft(&body_with_session_rule());
        drive(&args(&account(7)), Seams::new(&fixture))
            .await
            .succeeded();
        let written = fixture.contents();
        assert!(
            !written
                .parse::<DocumentMut>()
                .unwrap()
                .contains_key("signature")
        );
        assert!(written.contains(&account(7)));
        assert!(written.contains("sep10_session_active"));
    }

    #[tokio::test]
    #[serial]
    async fn draft_names_sign_policy_next_in_envelope() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert_eq!(
            outcome.data()["next_steps"],
            serde_json::json!([SIGN_COMMAND])
        );
    }

    /// The table that `profile init` writes for a protected testnet profile
    /// holds no passkey, so the passkey comes before the signature.
    #[tokio::test]
    #[serial]
    async fn protected_draft_without_a_passkey_names_it_before_the_signature() {
        const PASSKEY_STEP: &str = "Enroll a real passkey with `stellar-agent approve credential \
             enroll --profile 'it'\"'\"'s mine'` (add --origin-from ORIGIN_FILE for a signed \
             origin). The wallet adds it to the rules. Check all passkey fingerprints before signing.";
        for listed in [false, true] {
            let entries = if listed { vec![account(7)] } else { Vec::new() };
            let raw = format!(
                "{}\n[protections]\nchain = \"stellar:testnet\"\n",
                body_listing(&entries)
            );
            let fixture = Fixture::with(|| protected_testnet_profile(NAME), &raw, false);
            let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
            outcome.succeeded();
            assert_eq!(outcome.data()["changed"], !listed);
            assert_eq!(
                outcome.data()["next_steps"],
                serde_json::json!([PASSKEY_STEP, ENABLE_COMMAND])
            );
            assert!(
                outcome
                    .stderr
                    .ends_with(&format!("Next: {PASSKEY_STEP}\nNext: {ENABLE_COMMAND}\n")),
                "{}",
                outcome.stderr
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn draft_names_sign_policy_next_on_stderr() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert!(
            outcome
                .stderr
                .ends_with(&format!("\nNext: {}\n", SIGN_COMMAND)),
            "{}",
            outcome.stderr
        );
    }

    #[tokio::test]
    #[serial]
    async fn unchanged_draft_names_next_step() {
        let raw = body_listing(&[account(7)]);
        let fixture = Fixture::draft(&raw);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).write_panics()).await;
        outcome.succeeded();
        assert_eq!(outcome.data()["changed"], false);
        assert_eq!(
            outcome.data()["spending_summary"]["authority_status"],
            "draft"
        );
        assert_eq!(
            outcome.data()["next_steps"],
            serde_json::json!([SIGN_COMMAND])
        );
        assert_eq!(outcome.stderr, format!("Next: {}\n", SIGN_COMMAND));
        assert_eq!(fixture.contents(), raw);
    }

    #[tokio::test]
    #[serial]
    async fn draft_edit_takes_the_guard() {
        let fixture = Fixture::draft(&body());
        let _guard = acquire(&fixture.path).unwrap();
        let mut seams = Seams::new(&fixture).write_panics();
        seams.terminal = false;
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("sign_policy.authoring_lock_busy");
        let preview = &outcome.envelope["error"]["details"]["preview"];
        assert_eq!(preview["phase"], "before_write");
        Outcome::assert_pay_scope(&preview["edit_scope"]);
        assert_eq!(preview["spending_summary"]["authority_status"], "draft");
        assert_eq!(fixture.contents(), body());
    }

    #[tokio::test]
    #[serial]
    async fn changed_draft_reread_refuses() {
        let fixture = Fixture::draft(&body());
        let calls = Cell::new(0);
        let mut seams = Seams::new(&fixture).write_panics();
        seams.read_policy = Box::new(move |path| {
            calls.set(calls.get() + 1);
            let text = std::fs::read_to_string(path)?;
            Ok(if calls.get() == 2 {
                format!("{text}\n")
            } else {
                text
            })
        });
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "policy_file: changed during edit");
        assert_eq!(fixture.contents(), body());
    }

    #[tokio::test]
    #[serial]
    async fn draft_that_does_not_load_refuses() {
        let raw = rule_body("another-profile", "stellar_pay", BOTH_KINDS, &[]);
        let fixture = Fixture::draft(&raw);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).write_panics()).await;
        outcome.refused("sign_policy.policy_body_invalid");
        assert!(
            outcome
                .message()
                .contains("policy scope does not match the selected profile"),
            "{}",
            outcome.message()
        );
        assert_eq!(fixture.contents(), raw);
    }

    #[test]
    fn confirmation_escapes_warnings() {
        let warning = "first\u{1b}[2Jsecond".to_owned();
        let mut edit = Edit {
            body: None,
            fields: (),
            preview: ("edit_scope", Value::Null),
            updated_rules: Vec::new(),
            destination_note: None,
            confirmation: "Confirm\n".into(),
            warnings: vec![warning.clone()],
        };
        let mut output = Vec::new();
        edit.show_confirmation(&mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "Confirm\nfirst\\u{1b}[2Jsecond\n"
        );
        assert_eq!(edit.warnings, [warning]);
    }

    #[tokio::test]
    #[serial]
    async fn warnings_present_when_empty() {
        let fixture = Fixture::draft(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert_eq!(outcome.data()["warnings"], serde_json::json!([]));
    }

    // ── Revalidation ─────────────────────────────────────────────────────────

    fn failing_reread(seams: &mut Seams) {
        let calls = Cell::new(0);
        seams.read_policy = Box::new(move |path| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"));
            }
            std::fs::read_to_string(path)
        });
    }

    #[tokio::test]
    #[serial]
    async fn reread_failure_refuses() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).seed_panics().write_panics();
        failing_reread(&mut seams);
        let outcome = drive(&args(&account(7)), seams).await;
        assert_eq!(outcome.status, 1);
        assert!(!outcome.stderr.contains(SEED_PROMPT));
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn reread_failure_keeps_its_code() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture).seed_panics();
        failing_reread(&mut seams);
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("sign_policy.policy_file_unreadable");
        assert_eq!(
            outcome.message(),
            format!(
                "could not read policy file {}: denied",
                fixture.path.display()
            )
        );
    }

    #[tokio::test]
    #[serial]
    async fn pending_rotation_refuses_before_prompt() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        fixture.pin(1, fixture.digest(), seed_material([0x62; 32]).1);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.refused("profile.policy_owner_rotation_pending");
        assert!(
            outcome.message().contains(&format!(
                "Complete the rotation with `{SIGN_COMMAND} --previous-owner-secret-env \
                     PREVIOUS_OWNER_KEY`."
            )),
            "{}",
            outcome.message()
        );
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn version_1_body_refuses() {
        let fixture = Fixture::signed(&version_1(&body()));
        let before = fixture.contents();
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.refused("profile.policy_version_required");
        assert!(
            outcome.message().contains(&format!(
                "version 2, then sign it with `{SIGN_COMMAND}`. The policy file"
            )),
            "{}",
            outcome.message()
        );
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn body_below_pin_refuses_rollback() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        fixture.pin(5, [3; 32], owner_public());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.refused("policy.sequence_rollback");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn body_forking_pin_refuses() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        fixture.pin(1, [3; 32], owner_public());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.refused("policy.sequence_fork");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn missing_lock_with_pin_refuses() {
        let fixture = Fixture::signed(&body());
        put_entry(
            &policy_pin_entry_ref(&fixture.profile.policy_window_state_key_id),
            "pin entry",
        );
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.refused("policy.pin_absent");
        assert_eq!(outcome.message(), missing_pin_lock_detail(NAME));
    }

    #[tokio::test]
    #[serial]
    async fn unusable_pin_names_its_recovery() {
        let fixture = Fixture::signed(&body());
        fixture.pin(1, fixture.digest(), owner_public());
        put_entry(
            &policy_pin_entry_ref(&fixture.profile.policy_window_state_key_id),
            "invalid pin",
        );
        let error = read_pin_without_creating(&fixture.window, &fixture.profile).unwrap_err();
        let expected = pin_read_failure(NAME, error);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.refused(expected.0);
        assert_eq!(outcome.message(), expected.1);
    }

    /// A pin above the body, and a pin at the body's sequence with another
    /// digest, that appear under the guard refuse before the prompt.
    #[tokio::test]
    #[serial]
    async fn pin_change_under_guard_refuses() {
        for sequence in [5, 1] {
            let fixture = Fixture::signed(&body());
            let before = fixture.contents();
            let (profile, window) = (fixture.profile.clone(), fixture.window.clone());
            let seams = Seams::new(&fixture).seed_panics().on_read(2, move || {
                write_pin(&profile, &window, sequence, [3; 32], owner_public());
            });
            let outcome = drive(&args(&account(7)), seams).await;
            outcome.refused(CHANGED_DURING_EDIT);
            assert_eq!(outcome.message(), "policy_state: changed during edit");
            outcome.assert_terminal_refusal();
            assert_eq!(fixture.contents(), before);
        }
    }

    #[tokio::test]
    #[serial]
    async fn nonce_change_under_guard_is_revalidated() {
        let fixture = Fixture::with(
            provisioning_profile,
            &signed(&provisioning_body(false)),
            true,
        );
        let before = fixture.contents();
        let profile = fixture.profile.clone();
        let seams = Seams::new(&fixture)
            .seed_panics()
            .on_read(2, move || nonce_state(&profile, "present"));
        let outcome = drive(&args_for("operator", &account(7), &[]), seams).await;
        outcome.refused("policy.protections_unbound");
        assert!(
            outcome
                .message()
                .contains(stellar_agent_test_support::rejected_value::PROTECTIONS_UNBOUND),
            "{}",
            outcome.message()
        );
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn rotation_under_guard_refuses() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let (profile, window, at) = (
            fixture.profile.clone(),
            fixture.window.clone(),
            fixture.digest(),
        );
        let seams = Seams::new(&fixture).seed_panics().on_read(2, move || {
            write_pin(&profile, &window, 1, at, seed_material([0x62; 32]).1);
        });
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "policy_state: changed during edit");
        assert_eq!(fixture.contents(), before);
    }

    /// Saves `profile` as the fixture profile file and loads through the real
    /// loader from then on.
    fn real_profile(seams: &mut Seams, profile: &Profile) {
        stellar_agent_core::profile::loader::save(NAME, profile).unwrap();
        seams.load = Box::new(injected_profile_load);
    }

    /// `profile` with another unlock lifetime, a value the signing uses.
    fn changed_profile(profile: &Profile) -> Profile {
        let mut changed = profile.clone();
        changed.wallet.unlock_ttl_seconds += 1;
        changed
    }

    #[tokio::test]
    #[serial]
    async fn enrollment_voids_the_signature_until_the_owner_signs_again() {
        use stellar_agent_test_support::webauthn::TestAuthenticator;
        let mut fixture = ProtectedConsentFixture::new("main");
        let first = TestAuthenticator::from_seed([7; 32], vec![7; 16]);
        fixture.sign_policy(&[&first]);
        fixture.pin_policy();
        let path = fixture.policy_path();
        let before = std::fs::read_to_string(&path).unwrap();
        let mut profile = fixture.profile().clone();
        let answer = crate::commands::approve::credential::tests::enroll_profile(
            "main",
            &mut profile,
            false,
        )
        .await;
        assert_eq!(answer["signature_voided"], true);
        assert_eq!(answer["credential_count"], 2);
        assert!(answer.get("classic_max_fee_per_op_stroops").is_none());
        assert!(
            answer["next_steps"][0]
                .as_str()
                .unwrap()
                .contains("Payments")
        );
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains(answer["policy_entry_toml"].as_str().unwrap()));
        assert_eq!(
            saved.split_once("[signature]").unwrap().1,
            before.split_once("[signature]").unwrap().1
        );
        assert!(fixture.authority().load_current().is_err());
        let (status, signed) =
            super::super::sign_policy::tests::native_sign(&profile, &path, false).await;
        assert_eq!(status, 0, "{signed}");
        let policy = fixture.current_policy();
        let credentials = &policy.protections().unwrap().approval_credentials;
        assert_eq!(credentials.len(), 2);
        assert!(
            credentials
                .iter()
                .any(|entry| entry.credential_id() == first.credential_id())
        );
        assert!(
            credentials
                .iter()
                .any(|entry| entry.fingerprint() == answer["credential_fingerprint"])
        );
    }

    fn enrollment_credential() -> PresenceApprovalCredential {
        let auth = fixture_authenticator();
        PresenceApprovalCredential::from_raw(auth.credential_id(), &auth.public_key_sec1()).unwrap()
    }

    #[test]
    #[serial]
    fn enrollment_preserves_crlf_and_the_last_line() {
        let fixture = ProtectedConsentFixture::new("main");
        let path = fixture.policy_path();
        let raw = fixture
            .policy_body(2, &[])
            .trim_end_matches('\n')
            .replace('\n', "\r\n");
        std::fs::write(&path, &raw).unwrap();
        let (policy, _) = EnrollmentPolicy::prepare("main", fixture.profile(), None).unwrap();
        let credential = enrollment_credential();
        policy.record(&credential).unwrap();
        let expected = raw.replace(
            "approval_credentials = [\r\n]",
            &format!(
                "approval_credentials = [{}\r\n]",
                credential.policy_entry_toml()
            ),
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), expected);
    }

    #[test]
    #[serial]
    fn enrollment_refuses_to_reformat_unrelated_lines() {
        let fixture = ProtectedConsentFixture::new("main");
        let path = fixture.policy_path();
        let body = fixture.policy_body(2, &[]);
        let separated_keys = r#"version = 2
scope = "profile:main"
sequence = 2

[[rules]]
match.tool = "stellar_balances"
decision = "allow"
match.chain = "*"
criteria = []
"#;
        for raw in [
            body.replacen('\n', "\r\n", 1),
            format!("\u{feff}{body}"),
            separated_keys.to_owned(),
        ] {
            std::fs::write(&path, &raw).unwrap();
            let error = EnrollmentPolicy::prepare("main", fixture.profile(), None)
                .err()
                .unwrap()
                .error
                .unwrap();
            assert_eq!(error.code, "approve.credential_enroll_format");
            assert_eq!(
                error.message,
                "Adding a passkey would change other lines of the rules file. \
                Save the file with one kind of line ending, without a byte order mark, and with the \
                dotted keys of each table together. Then run the command again."
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
        }
    }

    #[test]
    #[serial]
    fn enrollment_origin_from_recognizes_the_installed_file() {
        let mut fixture = ProtectedConsentFixture::new("main");
        fixture.sign_signed_origin_policy(&[&fixture_authenticator()], &SIGNED_CERT_SPKI_SHA256);
        let installed = fixture.policy_path();
        let alternate = installed.with_file_name("../policies/main.toml");
        let copy = installed.with_file_name("other.toml");
        std::fs::copy(&installed, &copy).unwrap();
        let steps = |path: &Path| {
            let (policy, checked) =
                EnrollmentPolicy::prepare("main", fixture.profile(), Some(path)).unwrap();
            assert!(checked.origin.is_some());
            policy.next_steps
        };
        let sign = sign_policy_command("main");
        for path in [&installed, &alternate] {
            assert_eq!(
                steps(path),
                [format!(
                    "Payments that need these rules are refused until you run `{sign}`."
                )]
            );
        }
        let file = shell_word(copy.to_str().unwrap());
        assert_eq!(
            steps(&copy),
            [format!(
                "Run `{sign} --file {file}`, then replace the installed rules with this file."
            )]
        );
    }

    #[test]
    #[serial]
    fn enrollment_separates_the_lock_error_from_the_recovery_message() {
        let fixture = ProtectedConsentFixture::new("main");
        let path = fixture.policy_path();
        let (policy, _) = EnrollmentPolicy::prepare("main", fixture.profile(), None).unwrap();
        std::fs::create_dir(path.with_added_extension("authoring.lock")).unwrap();
        let error = policy
            .record(&enrollment_credential())
            .err()
            .unwrap()
            .error
            .unwrap();
        assert_eq!(error.code, "sign_policy.authoring_lock_io");
        assert_eq!(
            error.message,
            "the policy authoring lock cannot be opened or acquired. \
            The device keeps the passkey. Nothing was written to the rules, so they do not name \
            the new passkey. You can run the enrollment command again."
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[serial]
    fn enrollment_serializes_a_non_utf8_policy_path() {
        use std::os::unix::ffi::OsStrExt;
        use stellar_agent_core::approval::protected_fixtures::{
            ENDPOINT_HOST, SIGNED_ORIGIN, policy_body_with_origin,
        };
        let fixture = ProtectedConsentFixture::new("main");
        let path = fixture
            .policy_path()
            .with_file_name(std::ffi::OsStr::from_bytes(b"rules-\xff.toml"));
        let body = policy_body_with_origin(
            "main",
            ENDPOINT_HOST,
            2,
            &[],
            Some((SIGNED_ORIGIN, &SIGNED_CERT_SPKI_SHA256)),
        );
        std::fs::write(&path, body).unwrap();
        let (policy, _) =
            EnrollmentPolicy::prepare("main", fixture.profile(), Some(&path)).unwrap();
        let credential = enrollment_credential();
        let changes = policy.record(&credential).unwrap();
        let answer = serde_json::to_value(changes).unwrap();
        assert_eq!(answer["policy_path"], path.display().to_string());
        assert!(
            std::fs::read_to_string(path)
                .unwrap()
                .contains(&credential.policy_entry_toml())
        );
    }

    #[test]
    #[serial]
    fn enrollment_refuses_changes_lock_duplicate_and_failed_replacement() {
        let fixture = ProtectedConsentFixture::new("main");
        let path = fixture.policy_path();
        let credential = enrollment_credential();
        let prepare = || {
            EnrollmentPolicy::prepare("main", fixture.profile(), None)
                .unwrap()
                .0
        };
        let refused = |policy: EnrollmentPolicy, code: &str| {
            let before = std::fs::read(&path).unwrap();
            let error = policy.record(&credential).err().unwrap().error.unwrap();
            assert_eq!(error.code, code, "{}", error.message);
            assert!(
                error.message.contains("device keeps the passkey")
                    && error.message.contains("again")
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
        };
        refused(prepare(), "approve.credential_enroll_duplicate");
        std::fs::write(&path, fixture.policy_body(2, &[])).unwrap();
        let guard = acquire(&path).unwrap();
        refused(prepare(), "sign_policy.authoring_lock_busy");
        drop(guard);
        super::super::sign_policy::tests::FAIL_REPLACE.set(true);
        refused(prepare(), "sign_policy.policy_file_write_failed");
        let policy = prepare();
        std::fs::write(
            &path,
            format!("# concurrent edit\n{}", fixture.policy_body(2, &[])),
        )
        .unwrap();
        refused(policy, CHANGED_DURING_EDIT);
        let policy = prepare();
        loader::save("main", &changed_profile(fixture.profile())).unwrap();
        refused(policy, CHANGED_DURING_EDIT);
    }

    #[tokio::test]
    #[serial]
    async fn profile_change_after_preview_refuses() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).seed_panics().write_panics();
        real_profile(&mut seams, &fixture.profile);
        let (buffer, changed) = (seams.buffer.clone(), changed_profile(&fixture.profile));
        let seams = seams.on_read(2, move || {
            assert!(buffer.has_preview(), "{}", buffer.text());
            stellar_agent_core::profile::loader::save(NAME, &changed).unwrap();
        });
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "profile: changed during edit");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn profile_change_during_prompt_refuses() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).write_panics();
        real_profile(&mut seams, &fixture.profile);
        let changed = changed_profile(&fixture.profile);
        seams.read_seed = Box::new(move || {
            stellar_agent_core::profile::loader::save(NAME, &changed).unwrap();
            Ok(Zeroizing::new(owner_seed()))
        });
        seams.before_sign = Box::new(|| panic!("a changed profile must not reach the signer"));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "profile: changed during edit");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn owner_change_during_prompt_refuses_both_edits() {
        for set_limit in [false, true] {
            let fixture = Fixture::signed(&body_with_total_budget());
            fixture.pin(1, fixture.digest(), owner_public());
            let before = fixture.contents();
            let pin = || read_pin_without_creating(&fixture.window, &fixture.profile).unwrap();
            let pinned = pin();
            let mut seams = Seams::new(&fixture).write_panics();
            seams.read_seed = Box::new(|| {
                enroll_owner_pubkey(NAME, &seed_material([0x62; 32]).1);
                Ok(Zeroizing::new(owner_seed()))
            });
            seams.before_sign = Box::new(|| panic!("a changed owner must not reach the signer"));
            let outcome = drive_policy_edit(set_limit, seams).await;
            outcome.refused(CHANGED_DURING_EDIT);
            assert_eq!(outcome.message(), "enrolled owner: changed during edit");
            assert_eq!(fixture.contents(), before);
            assert_eq!(pin(), pinned);
        }
    }

    /// A profile saved while the signer runs refuses at the reload that
    /// precedes the replacement.
    #[tokio::test]
    #[serial]
    async fn profile_change_before_replacement_refuses() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).write_panics();
        real_profile(&mut seams, &fixture.profile);
        let changed = changed_profile(&fixture.profile);
        seams.after_sign = Box::new(move |result| {
            stellar_agent_core::profile::loader::save(NAME, &changed).unwrap();
            result
        });
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "profile: changed during edit");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn draft_profile_change_after_preview_refuses() {
        let fixture = Fixture::draft(&body());
        let mut seams = Seams::new(&fixture).write_panics();
        real_profile(&mut seams, &fixture.profile);
        let changed = changed_profile(&fixture.profile);
        let seams = seams.on_read(2, move || {
            stellar_agent_core::profile::loader::save(NAME, &changed).unwrap();
        });
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "profile: changed during edit");
        assert_eq!(fixture.contents(), body());
    }

    #[tokio::test]
    #[serial]
    async fn profile_load_error_under_guard_keeps_its_code() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).seed_panics().write_panics();
        real_profile(&mut seams, &fixture.profile);
        let file = stellar_agent_core::profile::schema::default_profile_dir()
            .unwrap()
            .join(format!("{NAME}.toml"));
        let seams = seams.on_read(2, move || std::fs::write(&file, "[").unwrap());
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("validation.config_invalid");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn real_profile_load_signs_an_unchanged_edit() {
        let fixture = Fixture::signed(&body());
        fixture.pin(1, fixture.digest(), owner_public());
        let mut seams = Seams::new(&fixture);
        real_profile(&mut seams, &fixture.profile);
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.succeeded();
        assert_eq!(outcome.data()["sequence"], 2);
    }

    #[tokio::test]
    #[serial]
    async fn pin_change_during_prompt_refuses() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).write_panics();
        let (profile, window) = (fixture.profile.clone(), fixture.window.clone());
        seams.read_seed = Box::new(move || {
            write_pin(&profile, &window, 5, [3; 32], owner_public());
            Ok(Zeroizing::new(owner_seed()))
        });
        seams.before_sign = Box::new(|| panic!("a changed pin must not reach the signer"));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "policy_state: changed during edit");
        assert_eq!(fixture.contents(), before);
    }

    /// A pin written after the post-prompt checks, while the signer runs,
    /// refuses at the comparison that precedes the replacement.
    #[tokio::test]
    #[serial]
    async fn pin_change_before_replacement_refuses() {
        let fixture = Fixture::signed(&body());
        fixture.pin(1, fixture.digest(), owner_public());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).write_panics();
        let (profile, window, at) = (
            fixture.profile.clone(),
            fixture.window.clone(),
            fixture.digest(),
        );
        seams.after_sign = Box::new(move |result| {
            write_pin(&profile, &window, 1, at, seed_material([0x62; 32]).1);
            result
        });
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "policy_state: changed during edit");
        assert_eq!(fixture.contents(), before);
    }

    /// A signed edit advances the pin to the signed body before the
    /// replacement, so the earlier signed file, restored by another process,
    /// refuses as a rollback.
    #[tokio::test]
    #[serial]
    async fn a_signed_edit_advances_the_pin_and_the_earlier_file_refuses() {
        use stellar_agent_core::policy::v1::{
            PolicyStateStore,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };
        let fixture = Fixture::signed(&body());
        fixture.pin(1, fixture.digest(), owner_public());
        let earlier = fixture.contents();
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        let read = || {
            stellar_agent_core::policy::v1::verified::read_pin_without_creating(
                &fixture.window,
                &fixture.profile,
            )
            .unwrap()
        };
        let PinState::Present(pin) = read() else {
            panic!("missing pin");
        };
        assert_eq!(pin.sequence(), 2);
        assert_eq!(
            to_hex(&pin.digest()),
            outcome.data()["digest"].as_str().unwrap()
        );
        std::fs::write(&fixture.path, earlier).unwrap();
        let load = PolicyLoad {
            path: &fixture.path,
            profile: &fixture.profile,
            profile_name: NAME,
            owner_pubkey: &owner_public(),
            owner_source: OwnerKeySource::Keyring,
            window_path: &fixture.window,
        };
        for mode in [PinMode::CompareOnly, PinMode::Advance] {
            assert!(
                matches!(
                    load_verified_policy(&load, PolicyStateStore::new(), mode),
                    Err(PolicyError::SequenceRollback)
                ),
                "{mode:?}"
            );
        }
        assert_eq!(read(), PinState::Present(pin));
    }

    /// The pin lives in the keyring, so a window-state directory moved away
    /// while the owner signs does not hide it from the publication. The edit
    /// advances the pin, and once the directory and the earlier signed file
    /// are restored, every load refuses.
    #[tokio::test]
    #[serial]
    async fn a_signed_edit_with_the_state_directory_moved_still_advances_the_pin() {
        use stellar_agent_core::policy::v1::{
            PolicyStateStore,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };
        let fixture = Fixture::signed(&body());
        fixture.pin(1, fixture.digest(), owner_public());
        let earlier = fixture.contents();
        let state = fixture.window.parent().unwrap().to_path_buf();
        let moved = state.with_file_name("moved-policy-state");
        let mut seams = Seams::new(&fixture);
        let (from, to) = (state.clone(), moved.clone());
        seams.before_sign = Box::new(move || std::fs::rename(from, to).unwrap());
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.succeeded();
        let PinState::Present(pin) =
            stellar_agent_core::policy::v1::verified::read_pin_without_creating(
                &fixture.window,
                &fixture.profile,
            )
            .unwrap()
        else {
            panic!("missing pin");
        };
        assert_eq!(pin.sequence(), 2);
        std::fs::remove_dir_all(&state).unwrap();
        std::fs::rename(&moved, &state).unwrap();
        std::fs::write(&fixture.path, earlier).unwrap();
        let load = PolicyLoad {
            path: &fixture.path,
            profile: &fixture.profile,
            profile_name: NAME,
            owner_pubkey: &owner_public(),
            owner_source: OwnerKeySource::Keyring,
            window_path: &fixture.window,
        };
        for mode in [PinMode::CompareOnly, PinMode::Advance] {
            assert!(
                matches!(
                    load_verified_policy(&load, PolicyStateStore::new(), mode),
                    Err(PolicyError::SequenceRollback)
                ),
                "{mode:?}"
            );
        }
    }

    /// The replacement runs under the policy-state lock, so no pin writer
    /// changes the pin between the last comparison and the replacement.
    #[tokio::test]
    #[serial]
    async fn replacement_holds_the_state_lock() {
        let fixture = Fixture::signed(&body());
        fixture.pin(1, fixture.digest(), owner_public());
        let mut seams = Seams::new(&fixture);
        let (window, key) = (
            fixture.window.clone(),
            fixture.profile.policy_window_state_key_id.clone(),
        );
        seams.write_policy = Box::new(move |path, text| {
            assert!(matches!(
                WindowStoreLock::acquire_for(&window, &key),
                Err(stellar_agent_core::policy::state_lock::StateLockError::WriterLocked)
            ));
            atomic_write_string(path, text)
        });
        drive(&args(&account(7)), seams).await.succeeded();
        assert!(
            WindowStoreLock::acquire_for(
                &fixture.window,
                &fixture.profile.policy_window_state_key_id
            )
            .is_ok()
        );
    }

    /// The signed writer receives the body whose summary the preview states.
    #[tokio::test]
    #[serial]
    async fn signed_writer_receives_the_previewed_body() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture);
        let (buffer, passphrase) = (
            seams.buffer.clone(),
            fixture.profile.network_passphrase.clone(),
        );
        seams.write_policy = Box::new(move |path, text| {
            let line = buffer.text();
            let written = summarize(
                &text.parse::<DocumentMut>().unwrap(),
                &passphrase,
                AuthorityStatus::RequiresSignature,
            );
            assert_preview(&line, &written);
            atomic_write_string(path, text)
        });
        drive(&args(&account(7)), seams).await.succeeded();
    }

    #[tokio::test]
    #[serial]
    async fn hand_edit_during_prompt_refuses() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture).write_panics();
        let path = fixture.path.clone();
        seams.read_seed = Box::new(move || {
            std::fs::write(&path, "hand edit").unwrap();
            Ok(Zeroizing::new(owner_seed()))
        });
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "policy_file: changed during edit");
        assert_eq!(fixture.contents(), "hand edit");
    }

    #[tokio::test]
    #[serial]
    async fn changed_body_after_preview_refuses() {
        let fixture = Fixture::signed(&body());
        let other = signed(&body_listing(&[account(5)]));
        let mut seams = Seams::new(&fixture).seed_panics().write_panics();
        let (path, replacement) = (fixture.path.clone(), other.clone());
        seams.hook = Some(Box::new(move || {
            atomic_write_string(&path, &replacement).unwrap();
        }));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(CHANGED_DURING_EDIT);
        assert_eq!(outcome.message(), "policy_file: changed during edit");
        assert!(!outcome.stderr.contains("You add "), "{}", outcome.stderr);
        assert_eq!(fixture.contents(), other);
    }

    #[tokio::test]
    #[serial]
    async fn add_counterparty_holds_the_guard_through_replace() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture);
        seams.write_policy = Box::new(|path, text| {
            assert_eq!(
                acquire(path).err().map(|failure| failure.0),
                Some("sign_policy.authoring_lock_busy")
            );
            atomic_write_string(path, text)
        });
        drive(&args(&account(7)), seams).await.succeeded();
        assert!(acquire(&fixture.path).is_ok());
    }

    // ── Seed prompt ──────────────────────────────────────────────────────────

    #[tokio::test]
    #[serial]
    async fn seed_prompt_requires_terminal() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).seed_panics().write_panics();
        seams.terminal = false;
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(PROMPT_REQUIRED);
        assert!(
            outcome.message().contains(&format!(
                "sign the edited body with `{SIGN_COMMAND}`. The policy file"
            )),
            "{}",
            outcome.message()
        );
        assert_eq!(outcome.stderr, "");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn seed_prompt_text_is_exact() {
        let fixture = Fixture::signed(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert_eq!(
            outcome.addition(),
            format!(
                "You add {} as a recipient to the rules of profile {NAME}:\n  \
                 rule 0: stellar_pay\n  \
                 stellar_pay_commit: the rules deny this tool\n  \
                 stellar_create_account: the rules deny this tool\n  \
                 stellar_create_account_commit: the rules deny this tool\n  \
                 stellar_x402_create_payment: the rules deny this tool\n  \
                 stellar_x402_authenticated_payment: the rules deny this tool\n\
                 Owner key (hidden): Signed: the rules of profile {NAME}, sequence 2.\nNext: {RESTART}\n",
                account(7)
            )
        );
    }

    /// The lines name each changed rule under its own number, also one whose
    /// address and domain list the change splits in two. A target rule without
    /// an address list is left out. The tools that no address list covers and
    /// those that the rules deny have their own lines.
    #[tokio::test]
    #[serial]
    async fn addition_text_names_changed_rules_open_tools_and_the_total_budget() {
        let with_domains = allowlist(&format!("{BOTH_KINDS}, \"HOME_DOMAIN\""), &[]);
        let raw = body_of(
            NAME,
            &[
                rule("stellar_create_account", "allow", TOTAL_BUDGET),
                rule("stellar_x402_create_payment", "deny", ""),
                rule("stellar_pay", "allow", &with_domains),
                rule("*", "allow", &allowlist(BOTH_KINDS, &[])),
            ],
        );
        let fixture = Fixture::signed(&raw);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert_eq!(outcome.data()["edit_scope"][0]["rule"], 0);
        assert_eq!(outcome.data()["updated_rules"], serde_json::json!([2, 3]));
        assert_eq!(outcome.data()["split_rules"], serde_json::json!([2]));
        let signed: toml::Table = toml::from_str(&fixture.contents()).unwrap();
        let expected: toml::Table = toml::from_str(&format!(
            "criteria = [{}, {}]",
            allowlist("\"HOME_DOMAIN\"", &[]),
            allowlist(BOTH_KINDS, &[account(7)])
        ))
        .unwrap();
        assert_eq!(signed["rules"][2]["criteria"], expected["criteria"]);
        assert_eq!(
            outcome.addition(),
            format!(
                "You add {} as a recipient to the rules of profile {NAME}:\n  \
                 rule 2: stellar_pay\n  \
                 rule 3: every tool that reaches this rule\n  \
                 stellar_create_account: its first matching rule has no address allowlist\n  \
                 stellar_x402_create_payment: the rules deny this tool\n\
                 The total budget of these rules starts again at zero.\n{SEED_PROMPT}Signed: the rules of profile {NAME}, sequence 2.\nNext: {RESTART}\n",
                account(7)
            )
        );
    }

    /// Without an open or denied tool, a wildcard, and a total budget, only
    /// the recipient and the rules stand there.
    #[tokio::test]
    #[serial]
    async fn addition_text_leaves_out_what_does_not_apply() {
        let rules: Vec<String> = PROTECTED_VALUE_OUT_TOOLS
            .iter()
            .map(|tool| rule(tool, "allow", &allowlist(BOTH_KINDS, &[])))
            .collect();
        let fixture = Fixture::signed(&body_of(NAME, &rules));
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        let changed: String = PROTECTED_VALUE_OUT_TOOLS
            .iter()
            .enumerate()
            .map(|(index, tool)| format!("  rule {index}: {tool}\n"))
            .collect();
        assert_eq!(
            outcome.addition(),
            format!(
                "You add {} as a recipient to the rules of profile {NAME}:\n{changed}{SEED_PROMPT}Signed: the rules of profile {NAME}, sequence 2.\nNext: {RESTART}\n",
                account(7)
            )
        );
    }

    /// Lines that the owner may not have seen stop the command before the prompt.
    #[tokio::test]
    #[serial]
    async fn unwritable_addition_text_refuses_before_the_prompt() {
        for (fail_from, fail_flush_from, cause) in [
            (Some(2), None, "stderr refused"),
            (None, Some(2), "flush refused"),
        ] {
            let fixture = Fixture::signed(&body());
            let before = fixture.contents();
            let mut seams = Seams::new(&fixture).seed_panics().write_panics();
            seams.fail_from = fail_from;
            seams.fail_flush_from = fail_flush_from;
            let outcome = drive(&args(&account(7)), seams).await;
            outcome.refused("profile.spending_preview_unwritable");
            assert!(outcome.message().contains(cause), "{}", outcome.message());
            outcome.assert_terminal_refusal();
            assert!(!outcome.stderr.contains(SEED_PROMPT));
            assert_eq!(fixture.contents(), before);
        }
    }

    #[tokio::test]
    #[serial]
    async fn seed_prompt_goes_to_stderr() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture);
        let buffer = seams.buffer.clone();
        seams.read_seed = Box::new(move || {
            assert!(
                buffer.text().ends_with("\nOwner key (hidden): "),
                "{}",
                buffer.text()
            );
            Ok(Zeroizing::new(owner_seed()))
        });
        drive(&args(&account(7)), seams).await.succeeded();
    }

    #[tokio::test]
    #[serial]
    async fn prompt_write_failure_reads_nothing() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture).seed_panics().write_panics();
        seams.fail_from = Some(3);
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(PROMPT_REQUIRED);
        assert!(outcome.stderr.contains("You add "), "{}", outcome.stderr);
    }

    #[tokio::test]
    #[serial]
    async fn seed_read_failure_refuses() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).write_panics();
        seams.read_seed = Box::new(|| Err(io::Error::other("no terminal")));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused(PROMPT_REQUIRED);
        assert_eq!(
            outcome.message(),
            "the owner key could not be read from the terminal: no terminal. The policy file is \
             unchanged."
        );
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn invalid_seed_uses_prompt_wording() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture).write_panics();
        seams.read_seed = Box::new(|| Ok(Zeroizing::new("not a seed".to_owned())));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("sign_policy.invalid_owner_seed");
        assert_eq!(
            outcome.message(),
            "the entered text is not a valid secret key (S...)"
        );
    }

    #[tokio::test]
    #[serial]
    async fn seed_mismatch_names_the_prompt() {
        let fixture = Fixture::signed(&body());
        let (other_seed, other_public, other_address) = seed_material([0x62; 32]);
        let mut seams = Seams::new(&fixture).write_panics();
        seams.read_seed = Box::new(move || Ok(Zeroizing::new(other_seed.clone())));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("sign_policy.owner_key_mismatch");
        outcome.assert_terminal_refusal();
        let message = outcome.message();
        assert!(
            message.starts_with("the entered key belongs to owner "),
            "{message}"
        );
        assert!(message.contains(&other_address), "{message}");
        assert!(
            message.contains(&owner_key_fingerprint(&other_public)),
            "{message}"
        );
        assert!(
            message.contains(&owner_key_fingerprint(&owner_public())),
            "{message}"
        );
        assert!(
            message.ends_with(
                "Enter the key of the enrolled owner. The policy file is unchanged. To change the \
                 owner, see \"stellar-agent profile enroll-owner-key --help\"."
            ),
            "{message}"
        );
        assert!(!message.contains("--force"), "{message}");
        assert!(!message.contains(&seed_material([0x62; 32]).0), "{message}");
    }

    #[tokio::test]
    #[serial]
    async fn seed_sentinel_absent_from_outputs() {
        let fixture = Fixture::signed(&body());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert!(!outcome.envelope.to_string().contains(&owner_seed()));
        assert!(!outcome.stderr.contains(&owner_seed()));
        assert!(!fixture.contents().contains(&owner_seed()));
    }

    #[test]
    #[serial]
    fn seed_sentinel_absent_from_logs() {
        let fixture = Fixture::signed(&body());
        let outcome = RefCell::new(None);
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            *outcome.borrow_mut() =
                Some(runtime.block_on(drive(&args(&account(7)), Seams::new(&fixture))));
        });
        outcome.into_inner().unwrap().succeeded();
        assert!(logs.contains("adds a payment recipient to"), "{logs}");
        assert!(!logs.contains(&owner_seed()), "{logs}");
    }

    #[tokio::test]
    #[serial]
    async fn seed_absent_from_environment_during_signing() {
        let fixture = Fixture::signed(&body());
        let mut seams = Seams::new(&fixture);
        let scan = || {
            assert!(
                std::env::vars_os()
                    .all(|(_, value)| !value.to_string_lossy().contains(&owner_seed())),
                "the seed is in the environment"
            );
        };
        let signed_once = Rc::new(Cell::new(false));
        let seen = signed_once.clone();
        seams.before_sign = Box::new(scan);
        seams.after_sign = Box::new(move |result| {
            scan();
            seen.set(true);
            result
        });
        drive(&args(&account(7)), seams).await.succeeded();
        assert!(signed_once.get());
    }

    /// The text before the test module, so test-only shims count as
    /// production text too.
    fn before_tests(source: &str) -> &str {
        source.split("mod tests {").next().unwrap()
    }

    const EDIT_SOURCES: &[(&str, &str)] = &[
        ("add_counterparty.rs", include_str!("add_counterparty.rs")),
        ("set_limit.rs", include_str!("set_limit.rs")),
        ("policy_authoring.rs", include_str!("policy_authoring.rs")),
    ];

    #[test]
    fn production_source_sets_no_env() {
        for &(file, source) in EDIT_SOURCES.iter().chain(&[
            ("owner_seed.rs", include_str!("owner_seed.rs")),
            ("seed.rs", include_str!("../../common/seed.rs")),
        ]) {
            for text in [
                stellar_agent_test_support::source_order::production_half(source),
                before_tests(source),
            ] {
                assert!(!text.contains("set_var"), "{file}");
                assert!(!text.contains("remove_var"), "{file}");
            }
        }
    }

    #[test]
    fn production_source_spawns_no_process() {
        for &(file, source) in EDIT_SOURCES {
            let text = stellar_agent_test_support::source_order::production_half(source);
            assert!(!text.contains("Command::new"), "{file}");
            assert!(!text.contains("process::Command"), "{file}");
        }
    }

    // ── Failure boundary ─────────────────────────────────────────────────────

    #[tokio::test]
    #[serial]
    async fn owner_mismatch_preserves_policy() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture).write_panics();
        seams.read_seed = Box::new(|| Ok(Zeroizing::new(seed_material([0x62; 32]).0)));
        drive(&args(&account(7)), seams)
            .await
            .refused("sign_policy.owner_key_mismatch");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn sequence_exhaustion_preserves_policy() {
        let raw = body().replace("sequence = 1\n", &format!("sequence = {}\n", i64::MAX));
        let fixture = Fixture::signed(&raw);
        let before = fixture.contents();
        let outcome = drive(&args(&account(7)), Seams::new(&fixture).seed_panics()).await;
        outcome.refused("sign_policy.sequence_exhausted");
        assert_eq!(fixture.contents(), before);
    }

    #[tokio::test]
    #[serial]
    async fn persist_failure_preserves_original() {
        let fixture = Fixture::signed(&body());
        let before = fixture.contents();
        let mut seams = Seams::new(&fixture);
        seams.write_policy = Box::new(|_, _| Err(io::Error::other("disk full")));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("sign_policy.policy_file_write_failed");
        assert_eq!(fixture.contents(), before);
        assert!(acquire(&fixture.path).is_ok());
    }

    /// With a pin, a write that fails after the pin advanced leaves the pin
    /// on the signed edit over the earlier file: every load refuses, and so
    /// does the same edit again. The steps the refusal names complete it:
    /// `profile sign-policy` signs the installed body at the next sequence,
    /// and the edit then lists the recipient at the one after.
    #[tokio::test]
    #[serial]
    async fn a_failed_write_with_a_pin_completes_through_the_named_steps() {
        use super::super::sign_policy::tests::sign_with_seed;
        use stellar_agent_core::policy::v1::{
            PolicyStateStore,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };
        let fixture = Fixture::signed(&body());
        fixture.pin(1, fixture.digest(), owner_public());
        let before = fixture.contents();
        let pinned = || match read_pin_without_creating(&fixture.window, &fixture.profile).unwrap()
        {
            PinState::Present(pin) => pin.sequence(),
            PinState::Absent => panic!("missing pin"),
        };
        let load = |mode| {
            load_verified_policy(
                &PolicyLoad {
                    path: &fixture.path,
                    profile: &fixture.profile,
                    profile_name: NAME,
                    owner_pubkey: &owner_public(),
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &fixture.window,
                },
                PolicyStateStore::new(),
                mode,
            )
        };

        let mut seams = Seams::new(&fixture);
        seams.write_policy = Box::new(|_, _| Err(io::Error::other("disk full")));
        let outcome = drive(&args(&account(7)), seams).await;
        outcome.refused("sign_policy.policy_file_write_failed");
        assert!(
            outcome.message().contains(&format!(
                "every load refuses the earlier file until the policy is signed again. Once the \
                 file can be written, run `{SIGN_COMMAND}`, which signs the installed body at \
                 the next sequence, then this command again."
            )),
            "{}",
            outcome.message()
        );
        assert_eq!(fixture.contents(), before);
        assert_eq!(pinned(), 2);
        for mode in [PinMode::CompareOnly, PinMode::Advance] {
            assert!(
                matches!(load(mode), Err(PolicyError::SequenceRollback)),
                "{mode:?}"
            );
        }
        drive(&args(&account(7)), Seams::new(&fixture).write_panics())
            .await
            .refused("policy.sequence_rollback");

        let (status, signed) = sign_with_seed(&fixture.profile, &fixture.path, OWNER, false).await;
        assert_eq!(status, 0, "{signed}");
        assert_eq!(signed["data"]["sequence"], 3);
        assert_eq!(pinned(), 3);
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert_eq!(pinned(), 4);
        assert!(fixture.contents().contains(&account(7)));
        for mode in [PinMode::CompareOnly, PinMode::Advance] {
            assert_eq!(load(mode).unwrap().sequence(), 4, "{mode:?}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn resign_warns_new_allocation() {
        let fixture = Fixture::signed(&body_with_total_budget());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert_eq!(
            outcome.data()["warnings"],
            serde_json::json!([TOTAL_RESTART])
        );
        assert_eq!(outcome.data()["signed"], true);
        assert_eq!(outcome.data()["sequence"], 2);
        assert_eq!(outcome.data()["digest"], to_hex(&fixture.digest()));
    }

    /// A draft carries no signed digest, so it names no new allocation.
    #[tokio::test]
    #[serial]
    async fn draft_with_total_budget_warns_nothing() {
        let fixture = Fixture::draft(&body_with_total_budget());
        let outcome = drive(&args(&account(7)), Seams::new(&fixture)).await;
        outcome.succeeded();
        assert_eq!(outcome.data()["signed"], false);
        assert_eq!(outcome.data()["warnings"], serde_json::json!([]));
    }

    #[tokio::test]
    #[serial]
    async fn add_counterparty_writes_no_pin() {
        let fixture = Fixture::signed(&body());
        drive(&args(&account(7)), Seams::new(&fixture))
            .await
            .succeeded();
        assert_eq!(
            read_pin_without_creating(&fixture.window, &fixture.profile).unwrap(),
            PinState::Absent
        );
        assert!(!pin::entry_present(&fixture.profile.policy_window_state_key_id).unwrap());
    }

    #[tokio::test]
    #[serial]
    async fn add_counterparty_writes_no_window_counters() {
        let fixture = Fixture::signed(&body());
        drive(&args(&account(7)), Seams::new(&fixture))
            .await
            .succeeded();
        assert!(!fixture.window.parent().unwrap().exists());
    }

    #[tokio::test]
    #[serial]
    async fn add_counterparty_writes_no_keyring_entry() {
        let fixture = Fixture::signed(&body());
        let log = keyring_mock::record_mutations().unwrap();
        drive(&args(&account(7)), Seams::new(&fixture))
            .await
            .succeeded();
        assert!(log.mutations().is_empty(), "{:?}", log.mutations());
    }

    #[tokio::test]
    #[serial]
    async fn add_counterparty_writes_no_audit_row() {
        let fixture = Fixture::signed(&body());
        drive(&args(&account(7)), Seams::new(&fixture))
            .await
            .succeeded();
        assert!(!fixture.profile.audit_log_path.exists());
        assert!(!fixture.dir.path().join("audit").exists());
    }
    fn busy(path: &Path) -> Failure {
        acquire(path).err().unwrap()
    }

    #[test]
    fn guard_works_without_state_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let _guard = acquire(&path).unwrap();
        assert!(dir.path().join("policy.toml.authoring.lock").exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn guard_busy_after_all_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let _guard = acquire(&path).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(busy(&path).0, "sign_policy.authoring_lock_busy");
        assert!(start.elapsed() >= LOCK_RETRY_DELAY * (LOCK_ATTEMPTS - 1));
    }

    #[test]
    fn guard_lock_io_refuses() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("policy.toml.authoring.lock")).unwrap();
        assert_eq!(
            busy(&dir.path().join("policy.toml")).0,
            "sign_policy.authoring_lock_io"
        );
    }

    #[test]
    fn guard_open_does_not_truncate() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("policy.toml.authoring.lock");
        std::fs::write(&lock, "marker").unwrap();
        let guard = acquire(&dir.path().join("policy.toml")).unwrap();
        drop(guard);
        assert_eq!(std::fs::read_to_string(lock).unwrap(), "marker");
    }

    #[test]
    #[cfg(unix)]
    fn guard_lock_file_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let _guard = acquire(&dir.path().join("policy.toml")).unwrap();
        assert_eq!(
            std::fs::metadata(dir.path().join("policy.toml.authoring.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn guard_not_found_names_flag_only_for_explicit_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing-dir/policy.toml");
        let default_err = acquire(&missing).err().unwrap();
        assert_eq!(default_err.0, "sign_policy.policy_file_unreadable");
        assert!(
            default_err
                .1
                .starts_with("could not read the profile's policy file: "),
            "{}",
            default_err.1
        );
        assert!(!default_err.1.contains("--file"), "{}", default_err.1);

        let explicit_err = acquire_for(&missing, PolicyPathSource::ExplicitFile)
            .err()
            .unwrap();
        assert_eq!(explicit_err.0, "sign_policy.policy_file_unreadable");
        assert!(
            explicit_err
                .1
                .starts_with("could not read the policy file --file names: "),
            "{}",
            explicit_err.1
        );
    }
}
