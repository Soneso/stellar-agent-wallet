//! `stellar-agent profile rotate-audit-key <name>`: rotate the hash-chained
//! audit-log chain-root HMAC key.
//!
//! Generates 32 bytes from `OsRng`, encodes as URL-safe base64 (no padding),
//! and atomically replaces the keyring entry identified by
//! `profile.audit_log_hash_chain_key_id`.
//!
//! # Impact on the audit log
//!
//! The chain-root key signs the **first** entry per audit-log file (the chain
//! root); the entry-to-entry chain is key-independent.  Rotation therefore
//! re-signs every existing file's chain-root sidecar with the new key so that
//! `stellar-agent audit verify` under the new key stays green over the entire
//! log, pre-rotation entries and the new `KeyringKeyWritten` row alike.  The
//! old key is destroyed by the rotation; only the new key verifies afterward.
//!
//! Ordering is load-bearing.  The audit writer's exclusive sidecar lock is taken
//! FIRST and held throughout, so no other process can append or rotate while the
//! per-file sidecars are being rewritten; a live MCP server holding that lock
//! makes this verb refuse rather than race it.  The new key is then persisted to
//! the keyring, the audit row is appended, the tip anchor is reconciled and the
//! audit outbox drained, and the sidecars are re-signed LAST.  A row that
//! happens to open a new file, the verb's own or a drained consent row, has its
//! chain root brought onto the new key by the same pass.  The writer appends
//! nothing after it.  The re-sign pass reads the replacement key from the
//! keyring after persistence.  If that read or the re-sign fails, some or all
//! sidecars still carry the old key.  Both refuse with
//! `audit.resign_incomplete`, and re-running the command converges: the re-sign
//! step recomputes every sidecar deterministically.
//!
//! The lock acquisition also runs the audit log's tip-anchor check, before the
//! key is touched: a log that was rolled back or truncated is refused with
//! `audit.tip_anchor_mismatch` and the profile's key is left alone.
//!
//! Directly before the key write, under the same lock, the anchor must cover
//! the writer's last row, which carries a tag under the key being replaced.
//! Rows the open drained whose anchor write failed would otherwise lie past
//! the anchor with no key left to authenticate them. A keyring refusal of the
//! owed anchor write reports the keyring's `auth.*` code; any other failure
//! refuses with `audit.chain_key_unavailable` and the
//! `audit.tip_anchor_unavailable` detail. Either refusal writes nothing,
//! leaves the key as it is, and its message says that the key was not rotated
//! and names the command to rerun.
//!
//! The profile's audit binding is checked before the lock is taken. A binding
//! that names another log path or audit key refuses with
//! `audit.log_binding_changed`, and nothing is created or anchored at the path
//! the profile names. An absent binding is recorded once the writer has
//! opened. The key rotates in place at the same keyring coordinate, so the
//! binding is otherwise unchanged.
//!
//! A log with no tip anchor that shows it was anchored before refuses with
//! `audit.tip_anchor_missing`. A recorded binding is such evidence only while
//! the profile has a key: a profile minting its first key has had no keyed use
//! of its log, so its first rotation adopts a log written only by unkeyed
//! writers.
//!
//! See `docs/cli-reference/profile-and-governance.md#key-rotation-subcommands`
//! for the writer lock and the prerequisites of a rotation.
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
//!     "rotated": true,
//!     "key_kind": "hmac_32_bytes",
//!     "sidecars_resigned": 1
//!   },
//!   "request_id": "..."
//! }
//! ```
//!
//! # Errors
//!
//! Returns exit code `1` when the profile cannot be loaded or the keyring
//! operation fails.

use clap::{ArgGroup, Args};
use serde::Serialize;
use stellar_agent_core::audit_log::{
    AuditWriter, BindingCheck, BindingHistory, KeyPurpose, WriterError, audit_writer_refusal,
    resign_chain_root_sidecars, verify::VerifyError, verify_entry_tags,
};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{AuthError, InternalError, ValidationError, WalletError};
use stellar_agent_core::profile::ResolvedProfileName;
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::name::shell_word;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::keyring::{
    AUDIT_KEY_FIELD, KeyringTipAnchorStore, check_audit_binding, init_platform_keyring_store,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::common::help;
use crate::common::profile_access::{
    ProfileAccessError, injected_profile_load, profile_access_envelope,
};
use crate::common::render;

use super::audit_emit::{
    absent_key_as_none, emit_keyring_key_written_with_writer, load_audit_hmac_key,
};
use super::key_ops::{RotationPreludeError, prepare_key_rotation, rotate_hmac_like_key};
use super::profile_target;

/// Opens the profile's audit writer under its current chain-root key, as
/// [`existing_audit_key`] reads it, through
/// [`open_locked_audit_writer_with_key`].
#[cfg(test)]
fn open_locked_audit_writer(
    profile: &Profile,
    profile_name: &str,
    binding: BindingHistory,
) -> Result<AuditWriter, WalletError> {
    let hmac_key = existing_audit_key(profile, profile_name)?;
    open_locked_audit_writer_with_key(profile, profile_name, binding, hmac_key)
}

/// The profile's current chain-root key, or `None` when none is stored.
///
/// # Errors
///
/// Every key-read failure other than an absent entry, through
/// [`unusable_stored_key`]. The caller reads the key before any binding, key
/// or log write, so such a failure leaves all three unchanged.
pub(super) fn existing_audit_key(
    profile: &Profile,
    profile_name: &str,
) -> Result<Option<Zeroizing<[u8; 32]>>, WalletError> {
    absent_key_as_none(load_audit_hmac_key(profile, profile_name))
        .map_err(|error| unusable_stored_key(error, profile_name))
}

/// Opens the profile's audit writer under `hmac_key`, the chain-root key
/// [`existing_audit_key`] read, taking the exclusive sidecar lock and running
/// the tip-anchor check.
///
/// Opened directly rather than through `AuditWriterRegistry` because the
/// registry pins one `(path, key)` pair per profile name for the process
/// lifetime: rotation changes the key mid-process, and a cached registration
/// made under the old key would refuse every later acquisition.  The rotation
/// is therefore the first audit-writer user of its process; `profile init`
/// opens the registry's writer only after it, under the new key.
///
/// A missing chain-root key (`hmac_key` is `None`) opens unkeyed and passes
/// `NotRecorded` to the anchor check, allowing the first key to be minted. A
/// recorded binding alone does not prove that a key existed. `binding` is
/// passed to the anchor check when the key loads.
fn open_locked_audit_writer_with_key(
    profile: &Profile,
    profile_name: &str,
    binding: BindingHistory,
    hmac_key: Option<Zeroizing<[u8; 32]>>,
) -> Result<AuditWriter, WalletError> {
    let binding = if hmac_key.is_some() {
        binding
    } else {
        BindingHistory::NotRecorded
    };
    let tip_anchor = KeyringTipAnchorStore::shared(
        &profile.audit_log_hash_chain_key_id,
        &profile.audit_log_path,
    );
    AuditWriter::open_for_key_rotation(
        profile.audit_log_path.clone(),
        hmac_key,
        tip_anchor,
        binding,
    )
    .map_err(|e| {
        crate::commands::audit::audit_writer_error(&e, "audit.writer_unavailable", profile_name)
    })
}

/// The refusal for an anchor that does not cover the writer's last row when
/// the key is about to be replaced.
///
/// An owed anchor write the keyring refuses with a classified keyring error
/// reports that `auth.*` code. Every owed anchor write failure names its
/// recovery, [`key_not_rotated`]. Any other owed anchor write failure is
/// `audit.chain_key_unavailable` with the `audit.tip_anchor_unavailable`
/// detail. Every other refusal is the one the writer's other strict callers
/// report.
fn anchor_not_current(profile_name: &str, e: &WriterError) -> RotateRefusal {
    tracing::warn!(error = %e, "rotate-audit-key: the tip anchor is not current; key left as it is");
    match e {
        WriterError::TipAnchorStore(store_error) => {
            match crate::commands::audit::tip_anchor_keyring_refusal(store_error) {
                Some(error) => RotateRefusal::OwedAnchorRefused {
                    error,
                    profile_name: profile_name.to_owned(),
                },
                None => RotateRefusal::Wallet(WalletError::Validation(
                    ValidationError::AuditLogUnusable {
                        profile: profile_name.to_owned(),
                        detail: format!(
                            "audit.tip_anchor_unavailable: the tip anchor does not cover the \
                             audit log's last entry and could not be written ({store_error}); {}",
                            key_not_rotated(profile_name)
                        ),
                    },
                )),
            }
        }
        other => RotateRefusal::Wallet(audit_writer_refusal(profile_name, other)),
    }
}

/// The recovery an owed anchor write refusal names: the key is unchanged,
/// and the rotation is rerun.
fn key_not_rotated(profile_name: &str) -> String {
    format!(
        "the audit key was not rotated: retry `stellar-agent profile rotate-audit-key \
         {}`",
        shell_word(profile_name)
    )
}

/// Where a refusal points an operator who has no copy of the audit key: the
/// section moves the log aside and starts a new one.
pub(super) const LOST_AUDIT_KEY_RUNBOOK: &str =
    "see docs/maintainers/audit-log-recovery.md section 10";

/// The refusal for a stored audit key this verb cannot read or decode.
///
/// Rotation never writes over a key it cannot read: the entry may hold the key
/// the log's chain-root sidecars are signed under, and a read failure may be
/// the keyring itself failing, which a new write would hide. The wire code
/// stays the read failure's own. A keyring operation failure and an
/// undecodable value gain the remedy in their message: investigate, and only
/// for a corrupt key restore it from a copy, since a log under entry tags
/// takes rows only under its own key and a first mint applies only to a log
/// without them; the recovery runbook covers a tagged log without a copy.
/// The other refusals already name their own remedy: an
/// unavailable credential store, a required interactive session, or a key
/// refused as the owner key.
fn unusable_stored_key(error: WalletError, profile_name: &str) -> WalletError {
    let remedy = format!(
        "investigate; if the stored audit key is corrupt, restore it from a copy of its keyring \
         entry: a log under entry tags takes rows only under its own key, and \
         `stellar-agent profile rotate-audit-key {}` mints a key only for a log \
         without entry tags, once the entry is removed; without a copy, \
         {LOST_AUDIT_KEY_RUNBOOK}",
        shell_word(profile_name)
    );
    match error {
        WalletError::Internal(InternalError::UnexpectedState { detail }) => {
            WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("{detail}; {remedy}"),
            })
        }
        WalletError::Auth(AuthError::KeyringPlatformError { detail }) => {
            WalletError::Auth(AuthError::KeyringPlatformError {
                detail: format!("{detail}; {remedy}"),
            })
        }
        other => other,
    }
}

/// Arguments for `stellar-agent profile rotate-audit-key`.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct RotateAuditKeyArgs {
    #[arg(value_name = "NAME", help = help::PROFILE_NAME)]
    pub(crate) name: Option<String>,

    #[arg(long, value_name = "NAME", help = help::PROFILE_INSTEAD_OF_NAME)]
    pub(crate) profile: Option<String>,
}

impl RotateAuditKeyArgs {
    /// Constructs arguments targeting `name`.
    #[cfg(test)]
    pub(crate) fn for_profile(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            profile: None,
        }
    }

    /// Returns the resolved profile name.
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

/// Success payload for the `rotate-audit-key` envelope.
#[derive(Debug, Serialize)]
struct RotateAuditKeyData {
    /// Name of the profile whose audit key was rotated.
    profile: String,
    /// Always `true` on success.
    rotated: bool,
    /// Cryptographic primitive kind: `"hmac_32_bytes"` identifies the stored
    /// bytes as a 32-byte HMAC key (not an ed25519 seed).
    key_kind: &'static str,
    /// Number of per-file chain-root sidecars re-signed with the new key.
    sidecars_resigned: usize,
}

/// The refusal of a `step` that failed after the key write: the new key is
/// stored, the log does not yet verify under it, and a re-run converges.
fn resign_failure_error(step: &str, cause: &dyn std::fmt::Display) -> WalletError {
    WalletError::Internal(InternalError::UnexpectedState {
        detail: format!(
            "audit.resign_incomplete: audit key rotated but {step} failed ({cause}); \
             re-run rotate-audit-key to converge"
        ),
    })
}

/// Runs `stellar-agent profile rotate-audit-key <name>`.
///
/// Returns `0` on success, `1` on error.
///
/// # Panics
///
/// Never panics.
pub(crate) fn run(args: &RotateAuditKeyArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store)
}

/// Testable core of [`run`] with the profile loader and the platform-keyring
/// initializer injected.
///
/// Production callers use [`run`], which supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory profile
/// (backed by a temp-dir audit log) and a spy initializer so the rotate ->
/// emit/reconcile -> re-sign sequence can be exercised against a mock keyring
/// store without touching the OS keychain or a persisted profile file.
fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &RotateAuditKeyArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    match rotate(args, load_profile, init_keyring) {
        Ok(data) => {
            render::render_json(&Envelope::ok(data));
            0
        }
        Err(refusal) => {
            render::render_json(&refusal_envelope(&refusal));
            1
        }
    }
}

/// The envelope a command prints for `refusal`.
pub(super) fn refusal_envelope(refusal: &RotateRefusal) -> Envelope<()> {
    match refusal {
        RotateRefusal::ProfileAccess(e) => {
            tracing::debug!(error = %e, "profile access refused");
            profile_access_envelope(e)
        }
        RotateRefusal::Integrity(e) => Envelope::<()>::err_raw(e.wire_code(), e.to_string()),
        RotateRefusal::Wallet(e) => Envelope::<()>::err(e),
        RotateRefusal::OwedAnchorRefused {
            error,
            profile_name,
        } => {
            let mut envelope = Envelope::<()>::err(error);
            if let Some(refused) = envelope.error.as_mut() {
                refused.message.push_str("; ");
                refused.message.push_str(&key_not_rotated(profile_name));
            }
            envelope
        }
    }
}

/// What the rotation refused with, before it is rendered.
///
/// The profile-access refusal carries its own envelope shape, so the two cannot
/// be folded into one error type. Returning the refusal rather than an exit code
/// is what lets a test assert the code an operator would read.
pub(super) enum RotateRefusal {
    /// The profile could not be loaded or did not reconcile against the name.
    ProfileAccess(ProfileAccessError),
    /// The log's entry tags failed under the key being replaced. Rendered
    /// with the verifier's own wire code and message.
    Integrity(VerifyError),
    /// Every other refusal.
    Wallet(WalletError),
    /// A classified keyring refusal of the anchor write the writer owes
    /// before the key write. Rendered under the keyring's own code, with
    /// [`key_not_rotated`] appended to its message.
    OwedAnchorRefused {
        /// The keyring refusal.
        error: WalletError,
        /// The profile whose rotation the message names.
        profile_name: String,
    },
}

impl From<WalletError> for RotateRefusal {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

/// Loads the profile, replaces its audit key and returns what the verb
/// renders.
fn rotate<LoadProfile, InitKeyring>(
    args: &RotateAuditKeyArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> Result<RotateAuditKeyData, RotateRefusal>
where
    LoadProfile: Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let resolved = ResolvedProfileName::from_flag(args.profile_name());
    let profile = prepare_key_rotation(
        &resolved,
        load_profile,
        init_keyring,
        |p| &p.audit_log_hash_chain_key_id,
        AUDIT_KEY_FIELD,
    )
    .map_err(|error| match error {
        RotationPreludeError::ProfileAccess(e) => RotateRefusal::ProfileAccess(e),
        RotationPreludeError::Wallet(e) => RotateRefusal::Wallet(e),
    })?;

    let sidecars_resigned =
        write_audit_key(&profile, args.profile_name(), "profile_rotate_audit_key")?;

    // Info-level log omits the keyring service name to avoid leaking it.
    tracing::info!("audit-log chain-root key rotated; chain-root sidecars re-signed under new key");
    Ok(RotateAuditKeyData {
        profile: args.profile_name().to_owned(),
        rotated: true,
        key_kind: "hmac_32_bytes",
        sidecars_resigned,
    })
}

/// Writes a new audit key at the coordinate of `profile`, brings its log onto
/// the key and records the write under `tool`. Returns the number of re-signed
/// chain-root sidecars.
///
/// The keyring store must be initialized, and no audit writer of the profile
/// may be open in this process.
///
/// # Errors
///
/// Every refusal before the key write leaves the stored key as it is, and
/// every [`WalletError::Auth`] is one of them. A failure after the key write is
/// [`resign_failure_error`].
pub(super) fn write_audit_key(
    profile: &Profile,
    profile_name: &str,
    tool: &str,
) -> Result<usize, RotateRefusal> {
    let entry_ref = &profile.audit_log_hash_chain_key_id;

    // ── Binding: checked before the writer opens, because opening creates the
    // directory, the lock sidecar, and the log file, and anchors the file it
    // finds. A binding that names another log or key refuses with
    // `audit.log_binding_changed` and nothing is created at the path the
    // profile names. An absent binding is recorded once the writer has opened,
    // so a refused open records none. The key rotates in place at the same
    // coordinate, so an equal binding stays as it is.
    let binding = check_audit_binding(profile, profile_name, BindingCheck::CheckOnly)?;

    // ── Step 0: take the audit writer's sidecar lock and hold it for the whole
    // rotation.  Re-signing walks the file chain and rewrites every `.root_hmac`
    // sidecar; a writer running concurrently could append to a file, or rotate
    // and create a NEW file, between the walk and the rewrite, leaving that
    // file's sidecar signed with the destroyed key.  The lock is exclusive
    // across processes, so a live MCP server holding it makes this verb refuse
    // rather than race it.
    //
    // Opening also runs the tip-anchor check, BEFORE the key is touched: a log
    // that was rolled back or truncated is refused here, leaving the profile's
    // key untouched and the operator free to investigate and run
    // `audit reanchor`.
    let old_key = existing_audit_key(profile, profile_name)?;
    let mut writer =
        open_locked_audit_writer_with_key(profile, profile_name, binding, old_key.clone())
            .map_err(|e| {
                tracing::warn!(error = %e, "rotate-audit-key: audit writer unavailable");
                e
            })?;
    check_audit_binding(profile, profile_name, BindingCheck::Enforce)?;

    // ── Step 1: under the held lock, check the log's entry tags under the key
    // being replaced, BEFORE any key write.  The rekey row written below
    // covers every entry before it under the new key, so an entry whose tag
    // fails under the old key refuses here, while that key can still judge it.
    // The sidecar and prune-marker checks are left out: an interrupted earlier
    // run may have re-signed some sidecars under a key it already replaced.
    if let Some(old_key) = &old_key {
        verify_entry_tags(&profile.audit_log_path, old_key).map_err(RotateRefusal::Integrity)?;
    }

    // ── Step 2: under the held lock, directly before the key write, require
    // the anchor to cover the writer's last row.  Every row up to there
    // carries a tag under the key being replaced; a row the open drained whose
    // anchor write failed would lie past the anchor once that key is gone, and
    // no key would be left to authenticate it.  The refusal writes nothing.
    writer
        .require_anchor_current()
        .map_err(|e| anchor_not_current(profile_name, &e))?;

    // ── Fence: before the key write, publish a generation line that no key
    // verifies in place of the drained queue.  Until step 4 publishes the
    // line under the new key, every keyed append refuses.  An appender that
    // holds the old key is never told a row is queued that the new key's
    // drain would refuse.  A refused fence leaves the key unchanged.
    writer.fence_outbox_for_key_change().map_err(|e| {
        crate::commands::audit::audit_writer_error(&e, "audit.writer_unavailable", profile_name)
    })?;

    // ── Step 3: persist the new chain-root key (destroys the old key).
    rotate_hmac_like_key(entry_ref, tool)?;

    // ── Step 4: switch the held writer to the new key.  Rotation does not
    // surface the generated bytes, so read the new key back from the keyring.
    // A failed read leaves the state of a failed re-sign and refuses like one.
    // With tags in force the writer appends `audit_entry_tags_rekeyed
    // { cause: rotation }`, tagged under the new key.  A failed append is
    // non-fatal: the key is switched either way. The next keyed open appends
    // `audit_entry_tags_rekeyed { cause: open_repair }` and refuses with
    // `audit.history_unverified` until a rerun of `rotate-audit-key` re-signs
    // every root.
    let new_key = load_audit_hmac_key(profile, profile_name).map_err(|e| {
        tracing::error!(
            error = %e,
            "audit key rotated but could not be reloaded to re-sign sidecars; \
             re-run rotate-audit-key to converge"
        );
        resign_failure_error("reading the new key back", &e)
    })?;
    let request_id = Uuid::new_v4().to_string();
    if let Err(e) = writer.switch_entry_tag_key(new_key.clone(), &request_id) {
        tracing::warn!(
            error = %e,
            "audit key rotated but the rekey row could not be appended; rerun rotate-audit-key"
        );
    }

    // ── Step 5: emit the KeyringKeyWritten row through the held writer
    // (non-fatal), BEFORE re-signing.  The row is tagged under the new key.
    // It may be the first entry of a file, in which case the writer signs that
    // file's chain root; running the re-sign afterwards brings every sidecar
    // onto the new key in one pass.
    emit_keyring_key_written_with_writer(
        &mut writer,
        profile_name,
        tool,
        KeyPurpose::AuditHashChainHmac,
        entry_ref,
        None,
        &request_id,
    );

    // ── Step 6: bring the tip anchor onto the file as it stands, BEFORE the
    // re-sign.  Its drain retries a generation line that step 4 could not
    // publish, under the new key.  No row can be queued while the rotation
    // holds the outbox lock, so the drain delivers none.  The re-sign below
    // rewrites every sidecar under the new key in one pass, and the writer
    // appends nothing after it.
    // Non-fatal: the key has rotated, and the next acquisition reconciles and
    // drains anyway.
    // Root and marker tags remain under the old key until the re-sign below.
    if let Err(e) = writer.verify_tip_anchor() {
        tracing::warn!(
            error = %e,
            "audit key rotated but the tip anchor could not be brought current"
        );
    }

    // ── Step 7: re-sign every existing per-file chain-root sidecar with the new
    // key so `audit verify` under the new key stays green.
    let sidecars_resigned =
        resign_chain_root_sidecars(&profile.audit_log_path, &new_key).map_err(|e| {
            tracing::error!(
                error = %e,
                "audit key rotated but chain-root re-sign failed; \
                 re-run rotate-audit-key to converge"
            );
            resign_failure_error("chain-root re-sign", &e)
        })?;
    Ok(sidecars_resigned)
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

    use clap::Parser;
    use clap::error::ErrorKind;
    use serial_test::serial;

    use super::*;

    /// Local flatten wrapper so the `RotateAuditKeyArgs` clap contract can be
    /// parsed in isolation from the full command tree.
    #[derive(Debug, Parser)]
    struct Wrap {
        #[command(flatten)]
        args: RotateAuditKeyArgs,
    }

    /// Accepts a positional profile name or `--profile`, and rejects both or neither.
    #[test]
    fn profile_selector_accepts_positional_or_flag_and_rejects_conflict_or_missing() {
        let cases: [(&str, &[&str], Result<&str, ErrorKind>); 4] = [
            ("positional_name", &["prog", "acme"], Ok("acme")),
            ("profile_flag", &["prog", "--profile", "acme"], Ok("acme")),
            (
                "both_positional_and_flag",
                &["prog", "acme", "--profile", "other"],
                Err(ErrorKind::ArgumentConflict),
            ),
            (
                "neither_positional_nor_flag",
                &["prog"],
                Err(ErrorKind::MissingRequiredArgument),
            ),
        ];

        for (name, argv, expected) in cases {
            let parsed = Wrap::try_parse_from(argv);
            match expected {
                Ok(want) => {
                    assert!(parsed.is_ok(), "case {name}: parse failed: {parsed:?}");
                    if let Ok(w) = parsed {
                        assert_eq!(w.args.profile_name(), want, "case {name}");
                    }
                }
                Err(want_kind) => {
                    assert!(
                        parsed.is_err(),
                        "case {name}: expected {want_kind:?}: {parsed:?}"
                    );
                    if let Err(err) = parsed {
                        assert_eq!(err.kind(), want_kind, "case {name}");
                    }
                }
            }
        }
    }

    // Defensive #[serial] (see enroll_signer.rs for full rationale): the
    // test binary observes a flaky race during parallel execution that
    // clobbers sibling #[serial] keyring tests' mock store.
    #[test]
    #[serial]
    fn rotate_audit_key_nonexistent_profile_returns_exit_1() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = RotateAuditKeyArgs::for_profile("__nonexistent_rotate_audit_key__");
        let code = run(&args);
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }

    /// Calls `run_with_dependencies` against an existing log. Checks that the
    /// complete log verifies with the persisted replacement key, that the old
    /// key fails verification, and that the rotation row is present.
    /// `a_rotation_row_that_opens_a_new_file_is_resigned_under_the_new_key`
    /// covers a rotation row that opens a new file.
    #[test]
    #[serial]
    fn rotate_audit_key_run_resign_keeps_verify_green_under_new_key_and_emits_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::io::BufRead as _;

        use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision, verify_log};
        use stellar_agent_test_support::keyring_mock;

        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        // Named so the profile's own keyring coordinates match the name it is
        // rotated under: `run_with_dependencies` reconciles the loaded profile
        // against the requested name before rotating anything.
        let mut profile = Profile::builder_testnet("rotate-run-e2e", "acct", "n-svc", "n-acct")
            .with_profile_name("rotate-run-e2e")
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let entry_ref = profile.audit_log_hash_chain_key_id.clone();

        // Seed the OLD chain-root key and write a pre-rotation chain under it,
        // through the anchored writer the verb itself opens.
        rotate_hmac_like_key(&entry_ref, "test_seed").expect("seed old key");
        let old_key = load_audit_hmac_key(&profile, "test-profile").expect("load old key");
        {
            let mut writer =
                open_locked_audit_writer(&profile, "rotate-run-e2e", BindingHistory::NotRecorded)
                    .expect("open under old key");
            for ledger in 0..2u32 {
                let entry = AuditEntry::new_value_action_submitted(
                    "stellar_pay",
                    "stellar:testnet",
                    Vec::new(),
                    "abcd1234…wxyz5678",
                    ledger,
                    PolicyDecision::Allow,
                    None,
                    None,
                    None,
                    "req-pre",
                    None,
                );
                writer.write_entry(entry).expect("write pre-rotation entry");
            }
        }
        assert!(
            verify_log(&profile.audit_log_path, Some(&old_key))
                .expect("verify old")
                .hmac_verified,
            "pre-rotation log must verify under the old key"
        );

        let args = RotateAuditKeyArgs::for_profile("rotate-run-e2e");
        let cloned_profile = profile.clone();
        let code = run_with_dependencies(&args, move |_name| Ok(cloned_profile.clone()), || Ok(()));
        assert_eq!(code, 0, "run_with_dependencies must succeed");

        let new_key =
            load_audit_hmac_key(&profile, "test-profile").expect("load new key after rotation");
        assert_ne!(
            *new_key, *old_key,
            "rotation must replace the chain-root key"
        );

        assert!(
            verify_log(&profile.audit_log_path, Some(&new_key))
                .expect("verify new")
                .hmac_verified,
            "the whole log must verify under the new key after run_with_dependencies"
        );
        assert!(
            verify_log(&profile.audit_log_path, Some(&old_key)).is_err(),
            "the old key must no longer verify after rotation"
        );

        let file = std::fs::File::open(&profile.audit_log_path).expect("log exists");
        let has_key_row = std::io::BufReader::new(file).lines().any(|line| {
            let value: serde_json::Value =
                serde_json::from_str(&line.expect("line")).expect("valid JSON row");
            value["kind"] == "keyring_key_written"
                && value["key_purpose"] == "audit_hash_chain_hmac"
        });
        assert!(
            has_key_row,
            "a keyring_key_written row must be present under the new key"
        );
    }

    /// A consent row in the shape of the contended consent sink: tagged under
    /// the key the profile holds when it is queued.
    fn consent_row(request_id: &str) -> stellar_agent_core::audit_log::AuditEntry {
        stellar_agent_core::audit_log::AuditEntry::new_approval_attested(
            "PaymentSimulated",
            "stellar_pay_commit",
            None,
            "ABCDEFGHIJKLMNOPQRSTUV",
            "cli",
            request_id,
        )
    }

    /// Queues `request_id` through a keyed outbox under the profile's current
    /// audit key.
    fn queue_keyed(
        profile: &Profile,
        name: &str,
        request_id: &str,
    ) -> Result<(), stellar_agent_core::audit_log::WriterError> {
        let key = load_audit_hmac_key(profile, name).expect("load the current key");
        stellar_agent_core::audit_log::AuditOutbox::for_log_keyed(
            &profile.audit_log_path,
            KeyringTipAnchorStore::shared(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
            key,
        )
        .append(&consent_row(request_id))
    }

    /// The outbox bytes of the profile's log, or `None` without an outbox.
    fn outbox_bytes(profile: &Profile) -> Option<Vec<u8>> {
        match std::fs::read(stellar_agent_core::audit_log::outbox_path(
            &profile.audit_log_path,
        )) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("read the outbox: {e}"),
        }
    }

    /// The `kind` of every row of the active file, in order.
    fn active_kinds(profile: &Profile) -> Vec<String> {
        std::fs::read_to_string(&profile.audit_log_path)
            .expect("read the log")
            .lines()
            .map(|line| {
                let row: serde_json::Value = serde_json::from_str(line).expect("JSON row");
                row["kind"].as_str().expect("kind").to_owned()
            })
            .collect()
    }

    /// Runs the verb for `name` and requires it to succeed.
    fn rotate_succeeds(profile: &Profile, name: &str) {
        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        match rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())) {
            Ok(_) => {}
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(e)) => panic!("the rotation must succeed: {e}"),
            Err(RotateRefusal::ProfileAccess(e)) => panic!("the rotation must succeed: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("the rotation must succeed: {error}")
            }
        }
    }

    /// A consent row queued before the verb starts is drained by the verb's
    /// own open, under the held outbox lock and before the key write. The
    /// rekey row tagged under the new key covers it, so the log verifies
    /// under the new key and fails under the old one.
    ///
    /// The rotation writer keeps the outbox lock from its open to its drop, so
    /// the open's drain is the last one that can deliver a row in the verb.
    #[test]
    #[serial]
    fn a_consent_row_queued_before_the_rotation_is_resigned_under_the_new_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{inspect_outbox, verify_log};

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-drain-resign";
        let profile = tagged_profile(name, dir.path());
        let old_key = load_audit_hmac_key(&profile, name).expect("load the old key");
        queue_keyed(&profile, name, "queued-before-the-verb").expect("queue a consent row");
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 1);

        rotate_succeeds(&profile, name);

        assert_eq!(
            active_kinds(&profile),
            [
                "audit_entry_tags_started",
                "tool_invocation",
                "approval_attested",
                "audit_entry_tags_rekeyed",
                "keyring_key_written"
            ],
            "the open drained the queued row before the rekey row"
        );
        let log = std::fs::read_to_string(&profile.audit_log_path).expect("read the log");
        assert_eq!(
            log.matches("\"queued-before-the-verb\"").count(),
            1,
            "{log}"
        );
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 0);

        let new_key = load_audit_hmac_key(&profile, name).expect("load the new key");
        assert_ne!(*new_key, *old_key, "the key rotated");
        let verified = verify_log(&profile.audit_log_path, Some(&new_key))
            .expect("the log verifies under the new key");
        assert!(verified.hmac_verified, "{verified:?}");
        assert!(verified.entry_tags_verified, "{verified:?}");
        let boundary = verified.entry_tags_boundary.expect("a boundary");
        assert_eq!(boundary.kind, "audit_entry_tags_rekeyed");
        assert_eq!(boundary.line, 4, "the rekey row covers the drained row");
        assert!(
            verify_log(&profile.audit_log_path, Some(&old_key)).is_err(),
            "the old key does not verify the rotated log"
        );
    }

    /// While the verb holds the outbox, an unkeyed and a keyed append both
    /// refuse `OutboxBusy`, the outbox bytes stay as they are, and the
    /// rotation completes without either row.
    ///
    /// A read hook at the tip-anchor coordinate runs once the verb's
    /// `keyring_key_written` row is in the log. That is after the key write,
    /// while the rotation writer still holds its outbox lock.
    #[test]
    #[serial]
    fn appends_during_the_rotation_refuse_busy_and_leave_the_outbox() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::{Arc, Mutex};

        use stellar_agent_core::audit_log::{
            AuditOutbox, WriterError, tip_anchor_account, verify_log,
        };
        use stellar_agent_test_support::keyring_mock::{ReadHook, install_with_read_hooks};

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-busy-outbox";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let entry_ref = profile.audit_log_hash_chain_key_id.clone();

        type Attempts = Option<(Option<Vec<u8>>, String, String, Option<Vec<u8>>)>;
        let attempts: Arc<Mutex<Attempts>> = Arc::new(Mutex::new(None));
        let hook = {
            let attempts = Arc::clone(&attempts);
            let profile = profile.clone();
            Arc::new(move || {
                if attempts.lock().unwrap().is_some() {
                    return;
                }
                let log = std::fs::read_to_string(&profile.audit_log_path).unwrap_or_default();
                if !log.contains(r#""kind":"keyring_key_written""#) {
                    return;
                }
                let before = outbox_bytes(&profile);
                let unkeyed = AuditOutbox::for_log(
                    &profile.audit_log_path,
                    KeyringTipAnchorStore::shared(
                        &profile.audit_log_hash_chain_key_id,
                        &profile.audit_log_path,
                    ),
                )
                .append(&consent_row("unkeyed-during-the-verb"));
                let keyed = queue_keyed(&profile, name, "keyed-during-the-verb");
                let after = outbox_bytes(&profile);
                *attempts.lock().unwrap() =
                    Some((before, format!("{unkeyed:?}"), format!("{keyed:?}"), after));
            }) as Arc<dyn Fn() + Send + Sync>
        };
        install_with_read_hooks(vec![ReadHook::new(
            &entry_ref.service,
            &tip_anchor_account(&entry_ref.account, &profile.audit_log_path),
            hook,
        )])
        .expect("mock keyring store");
        rotate_hmac_like_key(&entry_ref, "test_seed").expect("seed the old key");
        {
            let mut writer = open_locked_audit_writer(&profile, name, BindingHistory::NotRecorded)
                .expect("open the writer");
            writer
                .write_entry(consent_row("req-pre"))
                .expect("append a pre-rotation row");
        }
        queue_keyed(&profile, name, "queued-before-the-verb").expect("queue a consent row");

        rotate_succeeds(&profile, name);

        let (before, unkeyed, keyed, after) = attempts
            .lock()
            .unwrap()
            .take()
            .expect("the hook ran during the rotation");
        let busy = format!("{:?}", Err::<(), _>(WriterError::OutboxBusy));
        assert_eq!(unkeyed, busy, "the unkeyed append waits and refuses");
        assert_eq!(keyed, busy, "the keyed append waits and refuses");
        assert!(before.is_some(), "the open published the drained queue");
        assert_eq!(before, after, "the refused appends leave the outbox bytes");
        assert_eq!(
            outbox_bytes(&profile),
            before,
            "the rotation queued nothing"
        );
        let log = std::fs::read_to_string(&profile.audit_log_path).expect("read the log");
        assert!(!log.contains("during-the-verb"), "{log}");
        let new_key = load_audit_hmac_key(&profile, name).expect("load the new key");
        assert!(
            verify_log(&profile.audit_log_path, Some(&new_key))
                .expect("the log verifies under the new key")
                .hmac_verified
        );
    }

    /// A consent row queued after the verb returned queues under the new key
    /// behind the re-signed generation line and drains at the next open,
    /// tagged under the new key.
    #[test]
    #[serial]
    fn a_row_queued_after_the_rotation_drains_under_the_new_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{inspect_outbox, verify_log};

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-then-queue";
        let profile = tagged_profile(name, dir.path());
        let old_key = load_audit_hmac_key(&profile, name).expect("load the old key");
        queue_keyed(&profile, name, "queued-before-the-verb").expect("queue a consent row");

        rotate_succeeds(&profile, name);

        queue_keyed(&profile, name, "queued-after-the-verb")
            .expect("the re-signed queue takes a row under the new key");
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 1);
        {
            let _writer = open_locked_audit_writer(&profile, name, BindingHistory::NotRecorded)
                .expect("the next open drains the queue");
        }
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 0);
        let kinds = active_kinds(&profile);
        assert_eq!(kinds.last().map(String::as_str), Some("approval_attested"));
        let last: serde_json::Value = serde_json::from_str(
            std::fs::read_to_string(&profile.audit_log_path)
                .expect("read the log")
                .lines()
                .last()
                .expect("a row"),
        )
        .expect("JSON row");
        assert_eq!(last["request_id"], "queued-after-the-verb");

        let new_key = load_audit_hmac_key(&profile, name).expect("load the new key");
        let verified = verify_log(&profile.audit_log_path, Some(&new_key))
            .expect("the log verifies under the new key");
        assert!(verified.hmac_verified, "{verified:?}");
        assert!(verified.entry_tags_verified, "{verified:?}");
        assert!(
            verify_log(&profile.audit_log_path, Some(&old_key)).is_err(),
            "the old key does not verify the drained row"
        );
    }

    /// The outbox fence runs before the key write: a fence that fails refuses
    /// the verb with the key unchanged. A rerun completes the rotation. An
    /// appender that cached the old key before either run then queues under
    /// the reloaded new key, and the next open delivers its row.
    #[test]
    #[serial]
    fn the_outbox_fence_precedes_the_key_write_and_a_stale_appender_queues_under_the_new_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::outbox::test_seam;
        use stellar_agent_core::audit_log::{AuditOutbox, outbox_path, verify_log};

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-fence-first";
        let profile = tagged_profile(name, dir.path());
        let old_key = load_audit_hmac_key(&profile, name).expect("load the old key");
        let stale = AuditOutbox::for_log_keyed(
            &profile.audit_log_path,
            KeyringTipAnchorStore::shared(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
            old_key.clone(),
        );
        let mut replacement = outbox_path(&profile.audit_log_path).into_os_string();
        replacement.push(".next");
        test_seam::arm_sync_failure(
            std::path::Path::new(&replacement),
            test_seam::SyncStep::Create,
        );
        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        let refused = rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(()));
        assert!(
            matches!(refused, Err(RotateRefusal::Wallet(_))),
            "a failed fence refuses the verb"
        );
        assert_eq!(
            *load_audit_hmac_key(&profile, name).expect("load the key"),
            *old_key,
            "the key is unchanged"
        );

        rotate_succeeds(&profile, name);
        let new_key = load_audit_hmac_key(&profile, name).expect("load the new key");
        assert_ne!(*new_key, *old_key);
        stale
            .append(&consent_row("cached-old-key"))
            .expect("the appender reloads the new key and queues under it");
        {
            let _writer = open_locked_audit_writer(&profile, name, BindingHistory::NotRecorded)
                .expect("the next open drains the queue");
        }
        let last: serde_json::Value = serde_json::from_str(
            std::fs::read_to_string(&profile.audit_log_path)
                .expect("read the log")
                .lines()
                .last()
                .expect("a row"),
        )
        .expect("JSON row");
        assert_eq!(last["request_id"], "cached-old-key");
        let verified = verify_log(&profile.audit_log_path, Some(&new_key))
            .expect("the log verifies under the new key");
        assert!(verified.entry_tags_verified, "{verified:?}");
    }

    /// The verb's first row, its rekey row, opens a file before the re-sign
    /// pass, so both chain roots verify under the persisted replacement key.
    #[test]
    #[serial]
    fn a_rotation_row_that_opens_a_new_file_is_resigned_under_the_new_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::rotation::test_seam;
        use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision, verify_log};
        use stellar_agent_test_support::keyring_mock;

        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-own-row-resign";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let log_path = profile.audit_log_path.clone();
        let entry_ref = profile.audit_log_hash_chain_key_id.clone();

        rotate_hmac_like_key(&entry_ref, "test_seed").expect("seed the old key");
        let old_key = load_audit_hmac_key(&profile, name).expect("load the old key");
        {
            let mut writer = open_locked_audit_writer(&profile, name, BindingHistory::NotRecorded)
                .expect("open the writer");
            writer
                .write_entry(AuditEntry::new_value_action_submitted(
                    "stellar_pay",
                    "stellar:testnet",
                    Vec::new(),
                    "abcd1234…wxyz5678",
                    7,
                    PolicyDecision::Allow,
                    None,
                    None,
                    None,
                    "req-pre",
                    None,
                ))
                .expect("append a pre-rotation row");
        }
        let threshold = std::fs::metadata(&log_path).expect("log").len();
        let threshold_guard = test_seam::set_rotation_threshold(&log_path, threshold);
        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        let result = rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(()));
        drop(threshold_guard);
        match result {
            Ok(_) => {}
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(e)) => panic!("the rotation must succeed: {e}"),
            Err(RotateRefusal::ProfileAccess(e)) => panic!("the rotation must succeed: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("the rotation must succeed: {error}")
            }
        }

        let active: Vec<serde_json::Value> = std::fs::read_to_string(&log_path)
            .expect("read the active file")
            .lines()
            .map(|line| serde_json::from_str(line).expect("a JSON row"))
            .collect();
        assert_eq!(
            active[0]["kind"], "audit_entry_tags_rekeyed",
            "the verb's rekey row rotated the log and opened the new file"
        );
        assert_eq!(active[0]["cause"], "rotation", "{}", active[0]);
        assert_eq!(active[1]["kind"], "keyring_key_written", "{}", active[1]);
        assert_eq!(
            active[1]["key_purpose"], "audit_hash_chain_hmac",
            "{}",
            active[1]
        );
        let new_key = load_audit_hmac_key(&profile, name).expect("load the new key");
        assert_ne!(*new_key, *old_key, "the key rotated");
        let verified =
            verify_log(&log_path, Some(&new_key)).expect("every file verifies under the new key");
        assert!(verified.hmac_verified, "{verified:?}");
        assert_eq!(verified.files_walked, 2, "{verified:?}");
        assert!(
            verify_log(&log_path, Some(&old_key)).is_err(),
            "the old key no longer verifies"
        );
    }

    /// A rolled-back log refuses the rotation with `audit.tip_anchor_mismatch`
    /// and leaves the chain-root key exactly as it was.
    ///
    /// The verb takes the audit writer before it touches the key, and taking the
    /// writer runs the tip-anchor check. Rotating first would destroy the key the
    /// existing chain-root sidecars were signed under while the operator still
    /// has a rollback to investigate, and the re-sign pass would then bless the
    /// truncated log under the new key.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_a_rolled_back_log_and_rotates_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision};
        use stellar_agent_test_support::keyring_mock;

        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-anchor-rollback";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        rotate_hmac_like_key(&profile.audit_log_hash_chain_key_id, "test_seed")
            .expect("seed the chain-root key");
        let key_before =
            load_audit_hmac_key(&profile, "test-profile").expect("load the seeded key");

        let row = |request_id: &str| {
            AuditEntry::new_value_action_submitted(
                "stellar_pay",
                "stellar:testnet",
                Vec::new(),
                "abcd1234…wxyz5678",
                7,
                PolicyDecision::Allow,
                None,
                None,
                None,
                request_id,
                None,
            )
        };
        // Two anchored rows, with the file snapshotted between them, so the
        // snapshot is a log the anchor does not describe.
        let snapshot = {
            let mut writer = open_locked_audit_writer(&profile, name, BindingHistory::NotRecorded)
                .expect("open the anchored writer");
            writer.write_entry(row("req-anchor-1")).expect("append");
            let snapshot = std::fs::read(&profile.audit_log_path).expect("read the log");
            writer.write_entry(row("req-anchor-2")).expect("append");
            snapshot
        };
        std::fs::write(&profile.audit_log_path, &snapshot).expect("roll the log back");

        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        let error = match rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())) {
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(error)) => error,
            Err(RotateRefusal::ProfileAccess(e)) => {
                panic!("the refusal must come from the rotation, not from profile access: {e}")
            }
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("unexpected owed-anchor refusal: {error}")
            }
            Ok(_) => panic!("a rolled-back log must refuse the rotation"),
        };
        assert_eq!(
            error.code(),
            "audit.tip_anchor_mismatch",
            "the rendered refusal must name the tip-anchor check: {error}"
        );
        assert!(
            error.message().contains("file is shorter than the anchor"),
            "the rendered refusal must carry the reason the writer gave: {error}"
        );

        let key_after =
            load_audit_hmac_key(&profile, "test-profile").expect("load the key after the refusal");
        assert_eq!(
            *key_before, *key_after,
            "the refusal must leave the chain-root key untouched"
        );
    }

    fn binding_raw(name: &str) -> Option<String> {
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
            .load_raw()
            .expect("read binding")
    }

    /// Audit-key read failures other than NoEntry keep the mapped error's code,
    /// add the corrupt-key remedy to a keyring operation failure, and leave the
    /// binding, key, anchor, and log untouched.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_key_read_errors_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision, TipAnchorStore};
        use stellar_agent_network::keyring::{KeyringOperation, map_keyring_operation_error};
        use stellar_agent_test_support::keyring_mock;

        for injected in [
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            ))),
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                "credential store locked",
            ))),
            keyring_core::Error::NoDefaultStore,
            keyring_core::Error::BadEncoding(vec![0xff]),
        ] {
            keyring_mock::install().expect("mock keyring store");
            let dir = tempfile::tempdir().expect("tmp dir");
            let name = "rotate-key-read-error";
            let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
                .with_profile_name(name)
                .build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            {
                let mut writer = AuditWriter::open(profile.audit_log_path.clone(), None)
                    .expect("unkeyed writer");
                writer
                    .write_entry(AuditEntry::new_value_action_submitted(
                        "stellar_pay",
                        "stellar:testnet",
                        Vec::new(),
                        "abcd1234…wxyz5678",
                        7,
                        PolicyDecision::Allow,
                        None,
                        None,
                        None,
                        "req-before-read-error",
                        None,
                    ))
                    .expect("append");
            }
            let log_before = std::fs::read(&profile.audit_log_path).expect("read log");
            assert!(binding_raw(name).is_none(), "no binding before rotation");
            let entry_ref = &profile.audit_log_hash_chain_key_id;
            let names_its_own_remedy = matches!(injected, keyring_core::Error::NoDefaultStore);
            let expected =
                map_keyring_operation_error(&injected, KeyringOperation::Read, &entry_ref.service);
            keyring_mock::inject_error(&entry_ref.service, &entry_ref.account, injected)
                .expect("inject audit-key read failure");
            let args = RotateAuditKeyArgs::for_profile(name);
            let cloned_profile = profile.clone();
            let error = match rotate(&args, move |_| Ok(cloned_profile.clone()), || Ok(())) {
                Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
                Err(RotateRefusal::Wallet(error)) => error,
                Err(RotateRefusal::ProfileAccess(error)) => {
                    panic!("unexpected profile refusal: {error}")
                }
                Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                    panic!("unexpected owed-anchor refusal: {error}")
                }
                Ok(_) => panic!("an audit-key read failure must refuse rotation: {expected}"),
            };
            assert_eq!(error.code(), expected.code());
            if names_its_own_remedy {
                assert_eq!(error.message(), expected.message());
            } else {
                assert_eq!(
                    error.message(),
                    format!(
                        "{}; investigate; if the stored audit key is corrupt, restore it from \
                         a copy of its keyring entry: a log under entry tags takes rows only \
                         under its own key, and `stellar-agent profile rotate-audit-key {name}` \
                         mints a key only for a log without entry tags, once the entry is \
                         removed; without a copy, see docs/maintainers/audit-log-recovery.md \
                         section 10",
                        expected.message()
                    )
                );
            }
            assert!(binding_raw(name).is_none(), "no binding is recorded");
            assert!(
                matches!(
                    keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
                        .expect("audit-key entry")
                        .get_password(),
                    Err(keyring_core::Error::NoEntry)
                ),
                "no audit key is minted"
            );
            assert_eq!(
                std::fs::read(&profile.audit_log_path).expect("read log after refusal"),
                log_before,
                "the log is byte-identical"
            );
            assert_eq!(
                KeyringTipAnchorStore::new(entry_ref, &profile.audit_log_path)
                    .load_raw()
                    .expect("read anchor"),
                None,
                "no anchor is recorded"
            );
        }
    }

    /// A refused carrier write during writer open reports the typed `auth.*`
    /// keyring code (`auth.keyring_platform_error` for a platform refusal,
    /// `auth.keyring_interactive_session_required` for a non-interactive
    /// Windows session) and writes nothing.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_carrier_write_with_keyring_platform_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::tip_anchor::AuditKeyringEntries;
        use stellar_agent_core::audit_log::{
            AuditEntry, PolicyDecision, TipAnchorStore, log_path_sha256,
        };
        use stellar_agent_test_support::keyring_mock;

        for (injected, expected_code) in [
            (
                keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                    "credential store locked",
                ))),
                "auth.keyring_platform_error",
            ),
            (
                keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                ))),
                "auth.keyring_platform_error",
            ),
            (
                keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other(
                    "Windows ERROR_NO_SUCH_LOGON_SESSION",
                ))),
                "auth.keyring_interactive_session_required",
            ),
        ] {
            let dir = tempfile::tempdir().expect("tmp dir");
            let name = "rotate-carrier-write-error";
            let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
                .with_profile_name(name)
                .build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            {
                let mut writer = AuditWriter::open(profile.audit_log_path.clone(), None)
                    .expect("unkeyed writer");
                writer
                    .write_entry(AuditEntry::new_value_action_submitted(
                        "stellar_pay",
                        "stellar:testnet",
                        Vec::new(),
                        "abcd1234…wxyz5678",
                        7,
                        PolicyDecision::Allow,
                        None,
                        None,
                        None,
                        "req-before-carrier-write-error",
                        None,
                    ))
                    .expect("append");
            }
            let log_before = std::fs::read(&profile.audit_log_path).expect("read log");
            let entry_ref = &profile.audit_log_hash_chain_key_id;
            let carrier = AuditKeyringEntries::for_path_digest(
                entry_ref,
                &log_path_sha256(&profile.audit_log_path),
            )
            .carrier_record;
            keyring_mock::install_with_write_error(
                &carrier.service,
                &carrier.account,
                None,
                injected,
            )
            .expect("mock keyring store with carrier write refusal");

            let args = RotateAuditKeyArgs::for_profile(name);
            let cloned_profile = profile.clone();
            let error = match rotate(&args, move |_| Ok(cloned_profile.clone()), || Ok(())) {
                Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
                Err(RotateRefusal::Wallet(error)) => error,
                Err(RotateRefusal::ProfileAccess(error)) => {
                    panic!("unexpected profile refusal: {error}")
                }
                Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                    panic!("unexpected owed-anchor refusal: {error}")
                }
                Ok(_) => panic!("a refused carrier write must refuse rotation"),
            };

            assert_eq!(error.code(), expected_code, "{error}");
            assert!(binding_raw(name).is_none(), "no binding is recorded");
            assert!(
                matches!(
                    keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
                        .expect("audit-key entry")
                        .get_password(),
                    Err(keyring_core::Error::NoEntry)
                ),
                "no audit key is minted"
            );
            assert_eq!(
                std::fs::read(&profile.audit_log_path).expect("read log after refusal"),
                log_before,
                "the log is byte-identical"
            );
            assert_eq!(
                KeyringTipAnchorStore::new(entry_ref, &profile.audit_log_path)
                    .load_raw()
                    .expect("read anchor"),
                None,
                "no anchor is recorded"
            );
        }
    }

    /// A stored audit key that is not base64 or not 32 bytes refuses with its
    /// decode code and the corrupt-key remedy, and rotation writes nothing:
    /// the stored value, the binding, the anchor, and the log stay as they
    /// were, and no audit key replaces the undecodable one.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_an_undecodable_key_with_the_remedy_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision, TipAnchorStore};
        use stellar_agent_test_support::keyring_mock;

        for (stored, sub_code) in [
            ("not base64!", "audit.key_decode_failed"),
            ("AAAA", "audit.key_length_error"),
        ] {
            keyring_mock::install().expect("mock keyring store");
            let dir = tempfile::tempdir().expect("tmp dir");
            let name = "rotate-key-undecodable";
            let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
                .with_profile_name(name)
                .build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            AuditWriter::open(profile.audit_log_path.clone(), None)
                .expect("unkeyed writer")
                .write_entry(AuditEntry::new_value_action_submitted(
                    "stellar_pay",
                    "stellar:testnet",
                    Vec::new(),
                    "abcd1234…wxyz5678",
                    7,
                    PolicyDecision::Allow,
                    None,
                    None,
                    None,
                    "req-before-undecodable-key",
                    None,
                ))
                .expect("append");
            let log_before = std::fs::read(&profile.audit_log_path).expect("read log");
            let entry_ref = &profile.audit_log_hash_chain_key_id;
            let entry = keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
                .expect("audit-key entry");
            entry
                .set_password(stored)
                .expect("store an undecodable key");

            let args = RotateAuditKeyArgs::for_profile(name);
            let cloned_profile = profile.clone();
            let error = match rotate(&args, move |_| Ok(cloned_profile.clone()), || Ok(())) {
                Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
                Err(RotateRefusal::Wallet(error)) => error,
                Err(RotateRefusal::ProfileAccess(error)) => {
                    panic!("unexpected profile refusal: {error}")
                }
                Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                    panic!("unexpected owed-anchor refusal: {error}")
                }
                Ok(_) => panic!("an undecodable audit key must refuse rotation"),
            };
            assert_eq!(error.code(), "internal.unexpected_state");
            let message = error.message();
            assert!(message.contains(sub_code), "{message}");
            assert!(
                message.contains(&format!(
                    "investigate; if the stored audit key is corrupt, restore it from a copy of \
                     its keyring entry: a log under entry tags takes rows only under its own \
                     key, and `stellar-agent profile rotate-audit-key {name}` mints a key only \
                     for a log without entry tags, once the entry is removed; without a copy, \
                     see docs/maintainers/audit-log-recovery.md section 10"
                )),
                "{message}"
            );
            assert_eq!(
                entry.get_password().expect("the stored value survives"),
                stored,
                "no audit key replaces the undecodable one"
            );
            assert!(binding_raw(name).is_none(), "no binding is recorded");
            assert_eq!(
                std::fs::read(&profile.audit_log_path).expect("read log after refusal"),
                log_before,
                "the log is byte-identical"
            );
            assert_eq!(
                KeyringTipAnchorStore::new(entry_ref, &profile.audit_log_path)
                    .load_raw()
                    .expect("read anchor"),
                None,
                "no anchor is recorded"
            );
        }
    }

    /// A changed binding refuses before the writer opens: nothing is created
    /// or anchored at the repointed path and the key is not rotated.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_a_changed_binding_and_creates_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::keyring_mock;

        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-binding-changed";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("old.jsonl");
        rotate_hmac_like_key(&profile.audit_log_hash_chain_key_id, "test_seed")
            .expect("seed the chain-root key");
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
            .store(&stellar_agent_core::audit_log::AuditBinding::for_profile(
                &profile,
            ))
            .expect("record the binding");
        let recorded = binding_raw(name);
        let key_before = load_audit_hmac_key(&profile, name).expect("load the seeded key");

        let repointed_dir = dir.path().join("repointed");
        profile.audit_log_path = repointed_dir.join("new.jsonl");
        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        let error = match rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())) {
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(error)) => error,
            Err(RotateRefusal::ProfileAccess(e)) => panic!("unexpected profile refusal: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("unexpected owed-anchor refusal: {error}")
            }
            Ok(_) => panic!("a changed binding must refuse the rotation"),
        };
        assert_eq!(error.code(), "audit.log_binding_changed", "{error}");
        assert!(
            !repointed_dir.exists(),
            "nothing is created at the repointed path"
        );
        assert_eq!(
            stellar_agent_core::audit_log::TipAnchorStore::load_raw(&KeyringTipAnchorStore::new(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ))
            .expect("read anchor"),
            None,
            "nothing is anchored at the repointed path"
        );
        assert!(
            binding_raw(name) == recorded,
            "the refusal leaves the binding"
        );
        let key_after = load_audit_hmac_key(&profile, name).expect("load the key");
        assert!(*key_before == *key_after, "the key is not rotated");
    }

    /// A writer that holds the log's lock refuses the rotation under the code of
    /// every other audited verb, and the key stays.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_a_held_writer_lock_with_the_audit_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-writer-locked";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        rotate_hmac_like_key(&profile.audit_log_hash_chain_key_id, "test_seed")
            .expect("seed the chain-root key");
        let key_before = load_audit_hmac_key(&profile, name).expect("load the seeded key");
        let _held = AuditWriter::open(profile.audit_log_path.clone(), None).expect("hold the lock");

        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        let error = match rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())) {
            Err(RotateRefusal::Wallet(error)) => error,
            Err(_) => panic!("a held lock is a wallet refusal"),
            Ok(_) => panic!("a held lock must refuse the rotation"),
        };
        assert_eq!(error.code(), "audit.chain_key_unavailable");
        let text = error.to_string();
        assert!(
            text.contains("audit.writer_locked") && text.contains("retry the command"),
            "{text}"
        );
        let key_after = load_audit_hmac_key(&profile, name).expect("load the key");
        assert!(*key_before == *key_after, "the key is not rotated");
    }

    /// An audit-key coordinate in the owner key namespace refuses before the
    /// keyring opens: the owner entry is not overwritten and no binding is
    /// recorded.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_an_owner_namespace_coordinate() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::KeyringEntryRef;
        use stellar_agent_test_support::keyring_mock;

        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-audit-owner";
        let owner = KeyringEntryRef::default_owner_key(name);
        let owner_value =
            stellar_agent_core::profile::owner_key::encode_owner_public_key(&[0x5a; 32]);
        keyring_core::Entry::new(&owner.service, &owner.account)
            .expect("owner entry")
            .set_password(&owner_value)
            .expect("store the owner entry");
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        profile.audit_log_hash_chain_key_id = owner.clone();

        let args = RotateAuditKeyArgs::for_profile(name);
        let init_calls = std::cell::Cell::new(0_u32);
        let cloned_profile = profile.clone();
        let result = rotate(
            &args,
            move |_name| Ok(cloned_profile.clone()),
            || {
                init_calls.set(init_calls.get() + 1);
                Ok(())
            },
        );
        assert!(
            keyring_core::Entry::new(&owner.service, &owner.account)
                .expect("owner entry")
                .get_password()
                .ok()
                == Some(owner_value),
            "the owner entry is not overwritten"
        );
        assert!(binding_raw(name).is_none(), "no binding is recorded");
        assert!(!profile.audit_log_path.exists(), "nothing is created");
        assert_eq!(init_calls.get(), 0, "the refusal precedes the keyring");
        let error = match result {
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(error)) => error,
            Err(RotateRefusal::ProfileAccess(e)) => panic!("unexpected profile refusal: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("unexpected owed-anchor refusal: {error}")
            }
            Ok(_) => panic!("an owner-namespace coordinate must refuse the rotation"),
        };
        assert_eq!(error.code(), "validation.key_matches_owner_public_key");
        assert!(error.to_string().contains(AUDIT_KEY_FIELD), "{error}");
    }

    /// An absent binding is recorded, and an equal one is left byte-identical
    /// by a rotation, which keeps the key's coordinate.
    #[test]
    #[serial]
    fn rotate_audit_key_records_an_absent_binding_and_keeps_an_equal_one() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::keyring_mock;

        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-binding-equal";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let args = RotateAuditKeyArgs::for_profile(name);

        assert!(binding_raw(name).is_none(), "nothing recorded yet");
        let cloned_profile = profile.clone();
        assert!(
            rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())).is_ok(),
            "the first rotation succeeds"
        );
        let recorded = binding_raw(name).expect("an absent binding is recorded");
        assert!(
            recorded
                == stellar_agent_core::audit_log::AuditBinding::for_profile(&profile)
                    .to_keyring_value(),
            "the first rotation records the profile's binding"
        );

        let cloned_profile = profile.clone();
        assert!(
            rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())).is_ok(),
            "a rotation over an equal binding succeeds"
        );
        assert!(binding_raw(name) == Some(recorded), "byte-identical");
    }

    /// A profile minting its first key adopts a log written only by unkeyed
    /// writers, even with its binding already recorded: a profile with no key
    /// has had no keyed use of its log. The adopted log then opens under the
    /// keyed path.
    #[test]
    #[serial]
    fn the_first_key_adopts_a_quickstart_log_under_a_recorded_binding() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision};
        use stellar_agent_test_support::keyring_mock;

        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-quickstart";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        {
            let mut writer =
                AuditWriter::open(profile.audit_log_path.clone(), None).expect("unkeyed writer");
            for request_id in ["req-quickstart-1", "req-quickstart-2"] {
                writer
                    .write_entry(AuditEntry::new_value_action_submitted(
                        "stellar_pay",
                        "stellar:testnet",
                        Vec::new(),
                        "abcd1234…wxyz5678",
                        7,
                        PolicyDecision::Allow,
                        None,
                        None,
                        None,
                        request_id,
                        None,
                    ))
                    .expect("append");
            }
        }
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
            .store(&stellar_agent_core::audit_log::AuditBinding::for_profile(
                &profile,
            ))
            .expect("record the binding");

        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        match rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())) {
            Ok(_) => {}
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(error)) => {
                panic!("the first key must adopt a quickstart log: {error}")
            }
            Err(RotateRefusal::ProfileAccess(error)) => panic!("profile access refused: {error}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("the first key must adopt a quickstart log: {error}")
            }
        }
        let adopted = std::fs::read_to_string(&profile.audit_log_path)
            .expect("read the log")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter(|line| {
                let row: serde_json::Value = serde_json::from_str(line).expect("JSON row");
                row["kind"] == "audit_tip_anchored" && row["reason"] == "adopted"
            })
            .count();
        assert_eq!(adopted, 1, "the first key adopts the log once");

        let access = stellar_agent_network::keyring::keyed_audit_access(
            &profile,
            name,
            BindingCheck::Enforce,
        )
        .expect("keyed access");
        drop(
            AuditWriter::open(profile.audit_log_path.clone(), Some(access))
                .expect("the adopted log opens under the keyed path"),
        );
    }

    /// A profile whose old key is seeded and whose log holds the boundary row
    /// and one more row, written by the keyed, keyring-anchored writer.
    fn tagged_profile(name: &str, dir: &std::path::Path) -> Profile {
        use stellar_agent_core::audit_log::{AuditEntry, NewToolInvocation, PolicyDecision};

        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.join("audit.jsonl");
        rotate_hmac_like_key(&profile.audit_log_hash_chain_key_id, "test_seed")
            .expect("seed the old key");
        let mut writer = open_locked_audit_writer(&profile, name, BindingHistory::NotRecorded)
            .expect("open the writer");
        writer
            .write_entry(AuditEntry::new_tool_invocation(NewToolInvocation::new(
                "stellar_pay_commit",
                "stellar:testnet",
                vec![],
                PolicyDecision::Allow,
                "req-pre",
            )))
            .expect("append a pre-rotation row");
        profile
    }

    /// A profile with evidence files without a root refuses the rotation with
    /// the evidence code before the key write; the key and both evidence
    /// files stay as they are.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_initialized_evidence_with_its_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir_in(storage_sandbox.path()).expect("tmp dir");
        let name = "rotate-evidence";
        let profile = tagged_profile(name, dir.path());
        let outbox_path = stellar_agent_core::audit_log::outbox_path(&profile.audit_log_path);
        for suffix in [".evidence.0", ".evidence.1"] {
            let mut slot = outbox_path.clone().into_os_string();
            slot.push(suffix);
            std::fs::write(slot, b"evidence without its owner").expect("write evidence fixture");
        }
        let key_before = load_audit_hmac_key(&profile, name).expect("load the key");
        let outbox = stellar_agent_core::audit_log::outbox_path(&profile.audit_log_path);
        let slots = || {
            [".evidence.0", ".evidence.1"].map(|suffix| {
                let mut slot = outbox.clone().into_os_string();
                slot.push(suffix);
                std::fs::read(slot).expect("read an evidence file")
            })
        };
        let images = slots();
        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        let error = match rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())) {
            Err(RotateRefusal::Wallet(error)) => error,
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::ProfileAccess(e)) => panic!("unexpected profile refusal: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("unexpected owed-anchor refusal: {error}")
            }
            Ok(_) => panic!("evidence without an owner must refuse the rotation"),
        };
        assert_eq!(error.code(), "audit.outbox_evidence_unusable", "{error}");
        assert!(
            error.message().contains("evidence image without owner"),
            "{error}"
        );
        let key_after = load_audit_hmac_key(&profile, name).expect("load the key again");
        assert_eq!(*key_before, *key_after, "the key stays");
        assert_eq!(slots(), images, "both evidence files stay");
    }

    /// The rotation appends `audit_entry_tags_rekeyed { cause: rotation }`
    /// and then its `keyring_key_written` row, both tagged under the new key:
    /// keyed verify under the new key checks every tag and reports the rekey
    /// row as the boundary.
    #[test]
    #[serial]
    fn rotate_audit_key_appends_a_rekey_row_under_the_new_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::verify_log;

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-rekey";
        let profile = tagged_profile(name, dir.path());

        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        match rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())) {
            Ok(_) => {}
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(e)) => panic!("the rotation must succeed: {e}"),
            Err(RotateRefusal::ProfileAccess(e)) => panic!("the rotation must succeed: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("the rotation must succeed: {error}")
            }
        }
        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .expect("read the log")
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON row"))
            .collect();
        let kinds: Vec<&str> = rows
            .iter()
            .map(|row| row["kind"].as_str().expect("kind"))
            .collect();
        assert_eq!(
            kinds,
            [
                "audit_entry_tags_started",
                "tool_invocation",
                "audit_entry_tags_rekeyed",
                "keyring_key_written"
            ]
        );
        assert_eq!(rows[2]["cause"], "rotation");
        let new_key = load_audit_hmac_key(&profile, name).expect("load the new key");
        let verified = verify_log(&profile.audit_log_path, Some(&new_key))
            .expect("the log verifies under the new key");
        assert!(verified.entry_tags_verified, "{verified:?}");
        let boundary = verified.entry_tags_boundary.expect("a boundary");
        assert_eq!(boundary.kind, "audit_entry_tags_rekeyed");
        assert_eq!(boundary.line, 3);
    }

    /// A log whose entry tags fail under the key being replaced refuses the
    /// rotation with `audit.entry_tag_invalid` before any key write: the
    /// stored key stays the old one.
    ///
    /// The failing row sits in a rotated archive, which the writer's open
    /// does not replay, so the open succeeds and the tag walk under the old
    /// key is what refuses.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_a_log_whose_tags_fail_under_the_old_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::rotation::test_seam;
        use stellar_agent_core::audit_log::test_helpers::rotated_archives_newest_first;
        use stellar_agent_core::audit_log::{AuditEntry, NewToolInvocation, PolicyDecision};

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-old-tags";
        let profile = tagged_profile(name, dir.path());
        let old_key = load_audit_hmac_key(&profile, name).expect("load the old key");
        {
            let threshold = test_seam::set_rotation_threshold(&profile.audit_log_path, 1);
            let mut writer = open_locked_audit_writer(&profile, name, BindingHistory::NotRecorded)
                .expect("reopen the writer");
            writer
                .write_entry(AuditEntry::new_tool_invocation(NewToolInvocation::new(
                    "stellar_pay_commit",
                    "stellar:testnet",
                    vec![],
                    PolicyDecision::Allow,
                    "req-rotated",
                )))
                .expect("append across a rotation");
            drop(threshold);
        }
        let archive = rotated_archives_newest_first(&profile.audit_log_path)
            .pop()
            .expect("an archive");
        // Strip the tag of the archive's second row; the chain is unchanged,
        // because the tag is outside the hashed body.
        let stripped: String = std::fs::read_to_string(&archive)
            .expect("read the archive")
            .split_inclusive('\n')
            .enumerate()
            .map(|(index, line)| {
                if index != 1 {
                    return line.to_owned();
                }
                let mut entry: AuditEntry = serde_json::from_str(line).expect("row");
                assert!(entry.entry_tag.take().is_some(), "the row was tagged");
                let mut bytes = serde_json::to_string(&entry).expect("serialize");
                bytes.push('\n');
                bytes
            })
            .collect();
        std::fs::write(&archive, stripped).expect("write the archive");

        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        let refused = rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(()));
        let Err(refusal) = refused else {
            panic!("the tag walk under the old key must refuse the rotation");
        };
        let RotateRefusal::Integrity(error) = &refusal else {
            panic!("the tag walk under the old key must refuse the rotation");
        };
        assert_eq!(error.wire_code(), "audit.entry_tag_invalid", "{error}");
        assert_eq!(
            rendered(&refusal),
            ("audit.entry_tag_invalid".to_owned(), error.to_string()),
            "the verb prints the verifier's own code and message"
        );
        assert_eq!(
            *load_audit_hmac_key(&profile, name).expect("load the key"),
            *old_key,
            "the stored key is unchanged"
        );
    }

    /// The kinds of the rows of the log at `path`, oldest first.
    fn log_kinds(path: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .expect("read the log")
            .lines()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line).expect("JSON row")["kind"]
                    .as_str()
                    .expect("kind")
                    .to_owned()
            })
            .collect()
    }

    /// A consent row the rotation's open drains while the keyring refuses the
    /// anchor write lies past the anchor: the verb exits 1 before the key
    /// write and prints the keyring's `auth.*` code and a message that names
    /// the rerun, the old key in the keyring and no rekey row in the log.
    #[test]
    #[serial]
    fn rotate_audit_key_refuses_while_the_anchor_is_behind_the_last_row() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        use stellar_agent_core::audit_log::{AuditEntry, AuditOutbox};

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-anchor-behind";
        let log_path = dir.path().join("audit.jsonl");
        let audit_key = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build()
            .audit_log_hash_chain_key_id;
        let anchor = KeyringTipAnchorStore::new(&audit_key, &log_path)
            .anchor_entry_ref()
            .clone();
        let failing = stellar_agent_test_support::keyring_mock::install_with_write_failure_switch(
            &anchor.service,
            &anchor.account,
        )
        .expect("mock keyring store");
        let profile = tagged_profile(name, dir.path());
        let old_key = load_audit_hmac_key(&profile, name).expect("load the old key");
        AuditOutbox::for_log(
            &profile.audit_log_path,
            KeyringTipAnchorStore::shared(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
        )
        .append(&AuditEntry::new_approval_attested(
            "PaymentSimulated",
            "stellar_pay_commit",
            None,
            "ABCDEFGHIJKLMNOPQRSTUV",
            "cli",
            "req-queued",
        ))
        .expect("queue a consent row");
        failing.store(true, std::sync::atomic::Ordering::SeqCst);

        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        let code = run_with_dependencies(&args, move |_name| Ok(cloned_profile.clone()), || Ok(()));
        failing.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(code, 1, "the verb exits 1 on an owed anchor refusal");
        fixture.assert_refusal(
            Some("auth.keyring_platform_error"),
            &[
                "the audit key was not rotated",
                "; the audit key was not rotated: retry `stellar-agent profile rotate-audit-key \
                 rotate-anchor-behind`",
            ],
        );
        assert_eq!(
            *load_audit_hmac_key(&profile, name).expect("load the key"),
            *old_key,
            "the stored key is unchanged"
        );
        let kinds = log_kinds(&profile.audit_log_path);
        assert_eq!(
            kinds,
            [
                "audit_entry_tags_started",
                "tool_invocation",
                "approval_attested"
            ],
            "the open drained the consent row and the rotation wrote nothing"
        );
    }

    /// The code and message the verb prints for `refusal`.
    fn rendered(refusal: &RotateRefusal) -> (String, String) {
        let error = refusal_envelope(refusal)
            .error
            .expect("a refusal renders an error envelope");
        (error.code, error.message)
    }

    /// An owed anchor write the keyring refuses reports the keyring's
    /// `auth.*` code, and its message ends with the sentence that the key was
    /// not rotated and the command to rerun. Any other store failure is
    /// `audit.chain_key_unavailable` with the `audit.tip_anchor_unavailable`
    /// detail and the same sentence. A writer refusal other than a store
    /// error is the one the writer's other strict callers report.
    #[test]
    fn anchor_not_current_reports_a_keyring_refusal_under_its_auth_code() {
        use stellar_agent_core::audit_log::TipAnchorStoreError;

        let name = "rotate-anchor-owed";
        let not_rotated = "the audit key was not rotated: retry \
                           `stellar-agent profile rotate-audit-key rotate-anchor-owed`";
        for (auth, code, message) in [
            (
                AuthError::KeyringPlatformError {
                    detail: "write Linux Secret Service: credential store operation failed"
                        .to_owned(),
                },
                "auth.keyring_platform_error",
                format!(
                    "keyring operation failed: write Linux Secret Service: credential store \
                     operation failed; {not_rotated}"
                ),
            ),
            (
                AuthError::KeyringInteractiveSessionRequired,
                "auth.keyring_interactive_session_required",
                format!(
                    "{}; {not_rotated}",
                    AuthError::KeyringInteractiveSessionRequired
                ),
            ),
        ] {
            let typed = anchor_not_current(
                name,
                &WriterError::TipAnchorStore(TipAnchorStoreError::from_auth(
                    "anchor write failed",
                    auth,
                )),
            );
            assert_eq!(rendered(&typed), (code.to_owned(), message));
        }

        let untyped = anchor_not_current(
            name,
            &WriterError::TipAnchorStore(TipAnchorStoreError::new("anchor write failed")),
        );
        assert_eq!(
            rendered(&untyped),
            (
                "audit.chain_key_unavailable".to_owned(),
                format!(
                    "profile 'rotate-anchor-owed' cannot be audited: audit.tip_anchor_unavailable: \
                     the tip anchor does not cover the audit log's last entry and could not be \
                     written (audit tip anchor store: anchor write failed); {not_rotated}; the \
                     command refuses to proceed unaudited. See \
                     docs/maintainers/audit-log-recovery.md"
                )
            )
        );

        let unsettled = WriterError::AppendUnsettled {
            kind: std::io::ErrorKind::Other,
        };
        let (code, message) = rendered(&anchor_not_current(name, &unsettled));
        assert_eq!(code, "audit.chain_key_unavailable", "{message}");
        assert!(message.contains(&unsettled.to_string()), "{message}");
    }

    /// A rotation stopped after its key write, with the anchor covering every
    /// row tagged under the replaced key, requires a rerun:
    /// the next keyed open appends `audit_entry_tags_rekeyed { cause: open_repair }`
    /// and refuses with `audit.history_unverified`
    /// until a rerun of `rotate-audit-key` re-signs every root.
    #[test]
    #[serial]
    fn a_rotation_stopped_after_its_key_write_is_repaired_by_the_rerun() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::verify_log;

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-stopped";
        let profile = tagged_profile(name, dir.path());
        rotate_hmac_like_key(&profile.audit_log_hash_chain_key_id, "rotate_audit_key")
            .expect("persist the replacement key");

        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        match rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())) {
            Ok(_) => {}
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(e)) => panic!("the rerun must rotate: {e}"),
            Err(RotateRefusal::ProfileAccess(e)) => panic!("the rerun must rotate: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("the rerun must rotate: {error}")
            }
        }
        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .expect("read the log")
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON row"))
            .collect();
        let rekeys: Vec<&str> = rows
            .iter()
            .filter(|row| row["kind"] == "audit_entry_tags_rekeyed")
            .map(|row| row["cause"].as_str().expect("cause"))
            .collect();
        assert_eq!(rekeys, ["open_repair", "rotation"]);
        let key = load_audit_hmac_key(&profile, name).expect("load the key");
        let verified = verify_log(&profile.audit_log_path, Some(&key)).expect("the log verifies");
        assert!(verified.entry_tags_verified, "{verified:?}");
    }

    /// A new key that cannot be read back refuses as a failed re-sign does. The
    /// key is written, and the rerun that the message names repairs the log.
    #[test]
    #[serial]
    fn a_key_that_cannot_be_read_back_is_repaired_by_the_rerun() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::{Arc, Mutex};

        use stellar_agent_core::audit_log::verify_log;
        use stellar_agent_core::profile::schema::KeyringEntryRef;
        use stellar_agent_network::keyring::read_keyring_string;
        use stellar_agent_test_support::keyring_mock::{
            ReadHook, inject_error, install_with_read_hooks,
        };

        let name = "rotate-read-back";
        let entry = KeyringEntryRef::default_audit_key(name);
        // While this holds the old key, the first read that finds another one fails.
        let replaced: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let hook = {
            let replaced = Arc::clone(&replaced);
            let entry = entry.clone();
            move || {
                // The read below runs this hook again, which finds the lock held.
                let Ok(mut old) = replaced.try_lock() else {
                    return;
                };
                if old.is_none() {
                    return;
                }
                let current = read_keyring_string(&entry).unwrap();
                if old.take_if(|old| current.as_ref() != Some(old)).is_some() {
                    inject_error(
                        &entry.service,
                        &entry.account,
                        keyring_core::Error::PlatformFailure("read back refused".into()),
                    )
                    .unwrap();
                }
            }
        };
        install_with_read_hooks(vec![ReadHook::new(
            &entry.service,
            &entry.account,
            Arc::new(hook),
        )])
        .expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = tagged_profile(name, dir.path());
        let old_key = read_keyring_string(&entry).expect("read the old key");
        replaced.lock().unwrap().clone_from(&old_key);

        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        let Err(RotateRefusal::Wallet(error)) =
            rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(()))
        else {
            panic!("a failed read back must refuse");
        };
        assert_eq!(error.code(), "internal.unexpected_state");
        let message = error.message();
        assert!(
            message.contains(
                "audit.resign_incomplete: audit key rotated but reading the new key back failed \
                 (keyring operation failed: "
            ) && message.ends_with("; re-run rotate-audit-key to converge"),
            "{message}"
        );
        let new_key = read_keyring_string(&entry).expect("read the new key");
        assert!(
            new_key.is_some() && new_key != old_key,
            "the key is written"
        );

        rotate_succeeds(&profile, name);
        let key = load_audit_hmac_key(&profile, name).expect("load the key");
        let verified = verify_log(&profile.audit_log_path, Some(&key)).expect("the log verifies");
        assert!(
            verified.hmac_verified && verified.entry_tags_verified,
            "{verified:?}"
        );
    }

    /// A log under entry tags takes no first mint: with its key entry
    /// removed, the rotation refuses before it writes a key or a row. The log
    /// moved aside as evidence, the profile starts a new log once the
    /// re-anchor acknowledges the rollback of the old anchor, and the
    /// rotation then mints a key that tags the new log.
    #[test]
    #[serial]
    fn a_lost_key_takes_no_first_mint_on_a_keyed_log() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::commands::audit::reanchor::{ReanchorArgs, reanchor};
        use stellar_agent_core::audit_log::verify_log;

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-lost-key";
        let profile = tagged_profile(name, dir.path());
        let entry = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&entry.service, &entry.account)
            .expect("key entry")
            .delete_credential()
            .expect("remove the key");
        let log_before = std::fs::read(&profile.audit_log_path).expect("read the log");
        let args = RotateAuditKeyArgs::for_profile(name);
        let run = || {
            let cloned_profile = profile.clone();
            rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(()))
        };

        let error = match run() {
            Err(RotateRefusal::Wallet(error)) => error,
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::ProfileAccess(e)) => panic!("unexpected profile refusal: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("unexpected owed-anchor refusal: {error}")
            }
            Ok(_) => panic!("a keyed log without its key must not take a first mint"),
        };
        assert_eq!(error.code(), "audit.chain_key_unavailable", "{error}");
        assert!(
            error
                .message()
                .contains("only a writer holding the profile's audit key appends to this log"),
            "{error}"
        );
        assert!(
            load_audit_hmac_key(&profile, name).is_err(),
            "no key was minted"
        );
        assert_eq!(
            std::fs::read(&profile.audit_log_path).expect("read the log"),
            log_before,
            "the log is unchanged"
        );

        let saved = dir.path().join("saved");
        std::fs::create_dir(&saved).expect("evidence directory");
        for file in std::fs::read_dir(dir.path()).expect("list the audit directory") {
            let file = file.expect("directory entry").path();
            if file.is_file() && file.extension().is_none_or(|extension| extension != "lock") {
                std::fs::rename(&file, saved.join(file.file_name().expect("file name")))
                    .expect("move the lineage aside");
            }
        }
        assert!(
            verify_log(&saved.join("audit.jsonl"), None).is_ok(),
            "the saved log keeps its hash chain"
        );
        let refused = run();
        assert!(
            matches!(&refused, Err(RotateRefusal::Wallet(e)) if e.code() == "audit.tip_anchor_mismatch"),
            "the old anchor names the moved log"
        );
        let cloned_profile = profile.clone();
        reanchor(
            &ReanchorArgs {
                profile: name.to_owned(),
                acknowledge_rollback: true,
                acknowledge_binding_change: false,
                acknowledge_unauthenticated_tail: false,
            },
            move |_name| Ok(cloned_profile.clone()),
            || Ok(()),
        )
        .expect("the re-anchor acknowledges the rollback");
        match run() {
            Ok(_) => {}
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(e)) => panic!("the first mint on the new log: {e}"),
            Err(RotateRefusal::ProfileAccess(e)) => panic!("the first mint on the new log: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("the first mint on the new log: {error}")
            }
        }
        let key = load_audit_hmac_key(&profile, name).expect("the minted key");
        let verified =
            verify_log(&profile.audit_log_path, Some(&key)).expect("the new log verifies");
        assert!(verified.entry_tags_verified, "{verified:?}");
    }

    /// A first mint takes an anchored log without entry tags: a writer
    /// without the key and with the anchor store opens it, and the minted key
    /// tags the log from then on.
    #[test]
    #[serial]
    fn a_first_mint_takes_an_anchored_log_without_entry_tags() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{
            AuditEntry, NewToolInvocation, PolicyDecision, verify_log,
        };

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "rotate-anchored-untagged";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let mut writer = AuditWriter::open_with_tip_anchor(
            profile.audit_log_path.clone(),
            None,
            KeyringTipAnchorStore::shared(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
            BindingHistory::NotRecorded,
        )
        .expect("open an anchored writer without the key");
        writer
            .write_entry(AuditEntry::new_tool_invocation(NewToolInvocation::new(
                "stellar_pay_commit",
                "stellar:testnet",
                vec![],
                PolicyDecision::Allow,
                "req-untagged",
            )))
            .expect("append an untagged anchored row");
        drop(writer);
        assert!(load_audit_hmac_key(&profile, name).is_err(), "no key yet");

        let args = RotateAuditKeyArgs::for_profile(name);
        let cloned_profile = profile.clone();
        match rotate(&args, move |_name| Ok(cloned_profile.clone()), || Ok(())) {
            Ok(_) => {}
            Err(RotateRefusal::Integrity(e)) => panic!("unexpected integrity refusal: {e}"),
            Err(RotateRefusal::Wallet(e)) => panic!("the first mint: {e}"),
            Err(RotateRefusal::ProfileAccess(e)) => panic!("the first mint: {e}"),
            Err(RotateRefusal::OwedAnchorRefused { error, .. }) => {
                panic!("the first mint: {error}")
            }
        }
        let key = load_audit_hmac_key(&profile, name).expect("the minted key");
        let verified = verify_log(&profile.audit_log_path, Some(&key)).expect("the log verifies");
        assert!(verified.entry_tags_verified, "{verified:?}");
    }

    /// Installation coordinates refuse on testnet before the keyring opens.
    #[tokio::test]
    #[serial]
    async fn installation_coordinate_refuses_without_writing() {
        crate::common::installation_key_fixture::assert_installation_profile_refusal(
            |profile| &mut profile.audit_log_hash_chain_key_id,
            async |fixture, profile, name| {
                let args = RotateAuditKeyArgs::for_profile(name);
                run_with_dependencies(&args, |_| Ok(profile.clone()), || fixture.init())
            },
        )
        .await;
    }

    /// The recovery of an owed anchor write and the refusal of an unusable key
    /// write the profile name as one shell argument.
    #[test]
    fn printed_commands_quote_the_profile_name() {
        use stellar_agent_test_support::command_text::{
            NAME_TO_QUOTE, assert_commands_quote_the_name,
        };
        assert_commands_quote_the_name(&key_not_rotated(NAME_TO_QUOTE));
        let unreadable = WalletError::Auth(AuthError::KeyringPlatformError {
            detail: "locked".to_owned(),
        });
        assert_commands_quote_the_name(&unusable_stored_key(unreadable, NAME_TO_QUOTE).to_string());
    }
}
