//! `stellar-agent audit reanchor --profile <name>` with
//! `--acknowledge-rollback`, `--acknowledge-binding-change`, or both: move the
//! audit log's keyring-held tip anchor to the log's current tip.
//!
//! # When this is needed
//!
//! The tip anchor keeps the active log file's entry count, tip hash, and byte
//! offset in the keyring, outside the log file. A log that no longer contains
//! the anchored tip (restored from an older copy, truncated, or replaced) makes
//! every value-moving verb refuse with `audit.tip_anchor_mismatch`, and makes
//! `audit verify --profile` refuse the same way.
//!
//! The audit binding records the log path digest and audit-key coordinate a
//! persisted profile writes under. A profile edited to name another log or key
//! makes every keyed audit writer refuse with `audit.log_binding_changed`. This
//! verb is the only way out of either state.
//!
//! The anchor, the re-anchor counter, and the audit binding live in the
//! keyring, outside the log file. Anyone who can restore the keyring's own
//! storage together with the log can restore an older state. With a headless
//! keyring backend these entries are kept in a file on the same host. Anyone
//! who can write that file can restore older entries or delete one, which
//! needs no key material.
//!
//! # Why the acknowledgement is required
//!
//! Moving the anchor forgives whatever caused the disagreement, and accepting a
//! binding change forgives whatever changed the profile. Either may have been
//! the operator or tampering. The verb cannot tell them apart, so it refuses
//! until the operator acknowledges each condition. Without the flag the
//! recorded state asks for, the verb only reads: it opens no writer and needs
//! no audit key, so the refusal also reports beside a running server, creates
//! nothing, and exits 1.
//!
//! # The acknowledgement matrix
//!
//! - Binding equal or absent: `--acknowledge-rollback` is required and
//!   `--acknowledge-binding-change` is ignored. The verb re-anchors, bumps the
//!   counter, appends `rollback_acknowledged`, and records an absent binding.
//!   This row covers a disagreeing anchor (`audit.tip_anchor_mismatch`) and a
//!   missing one (`audit.tip_anchor_missing`): an absent anchor on a log that
//!   shows it was anchored before, through a recorded binding, a chain-root
//!   sidecar, or an `audit_tip_anchored` row.
//! - Binding changed or unreadable, anchor agreeing or absent without evidence:
//!   `--acknowledge-binding-change` is required and `--acknowledge-rollback` is
//!   ignored. The verb appends one `binding_changed` row.
//! - Binding changed or unreadable, anchor disagreeing, which includes an
//!   absent anchor whose log shows prior anchoring: both flags are required.
//!   The verb appends `rollback_acknowledged`, then `binding_changed`.
//! - In every row of this matrix, an active file that ends in entries without
//!   a valid entry tag, on a log whose entry tags are in force, also requires
//!   `--acknowledge-unauthenticated-tail`. The verb keeps those entries and
//!   appends an `audit_entries_quarantined` row naming their count directly
//!   after them, before its `audit_tip_anchored` rows. Without such entries
//!   the flag is ignored. The count is decided under the writer's lock.
//!
//! An anchor disagrees when the anchor-against-walk rule of `audit verify`
//! refuses it, or when it cannot be parsed. A log that moved forward past its
//! anchor agrees. The binding and the flags are checked before the repair
//! writer opens, because opening creates the directory, the lock sidecar, and
//! the log file. For a changed binding, disagreement is decided again under
//! the writer's lock, and that decision is the one acted on.
//!
//! An absent anchor disagrees when a chain-root sidecar or an
//! `audit_tip_anchored` row shows prior anchoring, and agrees otherwise. Both
//! decisions apply this rule. The decision under the lock reads the rows from
//! the writer's replay of the active file, the same facts the writer's own
//! `audit.tip_anchor_missing` refusal reads.
//!
//! # What it does
//!
//! Replays the whole active file first, so a log whose own hash chain is broken
//! is refused rather than blessed. Without a stored audit key it repairs the
//! log unkeyed; a key that is there but unreadable or refused stops the run
//! with that key's own code. Then it writes the current tip as the anchor,
//! increments the current path's monotonic re-anchor counter once, and appends
//! one `audit_tip_anchored` row per acknowledged condition, each carrying the
//! one bumped count. A `rollback_acknowledged` row names this path's superseded
//! anchor. A `binding_changed` row names the anchor of the log path the
//! previous binding named, or none when that binding was unreadable. The new
//! binding is stored last, so a run that stops earlier leaves the refusal in
//! place and a rerun appends its rows again.
//!
//! After the last repair row, and before the new binding is stored, it drains
//! the audit outbox. Operator rows queued while the log was refused follow the
//! repair rows. A drain refusal does not undo the repair: the verb succeeds
//! and lists the refusal under `warnings`, led by its `audit.*` sub-code, and
//! the rows stay queued. Without a required acknowledgement the log, the
//! anchors, the binding, and the outbox are left unchanged.
//!
//! # Concurrency
//!
//! Repair takes the audit writer's exclusive sidecar lock. While an MCP server
//! holds any audit carrier, a run with the required flags refuses with
//! `audit.carriers_busy`.
//! Stop that server, repair, and start it again. The server acquires its writer
//! when needed, including for V1 reservation reconciliation during simulation.
//! The registry normally retains it until exit. A replaced-file refusal during
//! acquisition marks it for eviction; a later acquisition drops it once callers
//! release it.
//!
//! # Exit codes
//!
//! - 0 on success.
//! - 1 without a required acknowledgement, and on any failure.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::{
    audit_log::{
        AuditBinding, AuditWriter, BindingHistory, PriorAnchoring, ReanchorAcknowledgement,
        ReanchorReport, RecordedBinding, StoredTipAnchor, TipAnchor, TipAnchorStore, WriterError,
        current_tip, stored_anchor_disagrees_with_walk, verify_log,
    },
    envelope::Envelope,
    error::{ValidationError, WalletError},
    profile::schema::Profile,
};
use stellar_agent_network::keyring::{
    KeyringAuditBindingStore, KeyringTipAnchorStore, init_platform_keyring_store,
};

use crate::common::help;
use crate::common::render;

use super::super::profile::audit_emit::{absent_key_as_none, load_audit_hmac_key};

/// Arguments for the `audit reanchor` subcommand.
#[derive(Debug, Args)]
pub struct ReanchorArgs {
    #[arg(long, value_name = "NAME", required = true, help = help::PROFILE_REQUIRED)]
    pub profile: String,

    /// Accept the last entry of the log as it is now. Needed unless only the path or the key
    /// changed.
    #[arg(long)]
    pub acknowledge_rollback: bool,

    /// Accept that the profile names another log path or key than before.
    #[arg(long)]
    pub acknowledge_binding_change: bool,

    /// Keep the last entries although the wallet did not sign them, and mark them as unverified.
    #[arg(long)]
    pub acknowledge_unauthenticated_tail: bool,
}

/// Success payload for the `audit reanchor` envelope.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct ReanchorData {
    /// Profile whose audit log was re-anchored.
    profile: String,
    /// Coordinates of the replaced anchor as `<entry count>:<end offset>`,
    /// `None` when the log had never been anchored, or a structural description
    /// when the stored value could not be parsed.
    previous_anchor: Option<String>,
    /// Coordinates of the anchor now in force, or `none` when the repaired log
    /// has no entries to anchor.
    current_anchor: String,
    /// The current path's re-anchor counter after this run. Each run bumps it
    /// once, whether it acknowledged a rollback, a binding change, or both.
    reanchor_count: u64,
    /// The conditions this run acknowledged, in the order their rows were
    /// appended: `unauthenticated_tail`, `rollback`, `binding_change`.
    acknowledged: Vec<&'static str>,
    /// Number of entries the `audit_entries_quarantined` row of this run
    /// covers; 0 when the run quarantined nothing.
    quarantined_rows: u64,
    /// How the recorded audit binding compared with the profile before this
    /// run: `absent`, `equal`, `changed`, or `unreadable`.
    recorded_binding: &'static str,
    /// For a binding change, the anchor of the log path the previous binding
    /// named, as `<entry count>:<end offset>`. `None` when nothing was
    /// anchored there, when the recorded binding was unreadable, or when no
    /// binding change was acknowledged.
    previous_binding_anchor: Option<String>,
    /// Number of queued audit-outbox rows appended after the repair rows.
    /// Omitted when the drain refused: the rows appended before the refusal
    /// stay queued and are appended again by the next drain.
    #[serde(skip_serializing_if = "Option::is_none")]
    outbox_drained: Option<usize>,
    /// Conditions the repair stood despite, each led by its `audit.*`
    /// sub-code: `audit.outbox_unusable`, `audit.outbox_busy`,
    /// `audit.outbox_rows_missing`, or the
    /// condition an append of the drain refused on, such as
    /// `audit.io_error`. Omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

/// Runs the `audit reanchor` subcommand.
///
/// Returns `0` on success, `1` on refusal or failure.
///
/// # Panics
///
/// Never panics.
pub(super) fn run(args: &ReanchorArgs) -> i32 {
    run_with_dependencies(
        args,
        |name| {
            super::load_profile!(
                name,
                "stellar_agent::commands::audit::reanchor",
                "profile access refused for audit reanchor"
            )
        },
        init_platform_keyring_store,
    )
}

/// Testable core of [`run`] with the profile loader and the platform-keyring
/// initializer injected.
///
/// Production callers use [`run`]. Tests substitute an in-memory profile backed
/// by a temp-dir audit log and a no-op initializer, so the acknowledgement gate
/// and the repair itself can be driven against a mock keyring store without
/// touching the OS keychain or a persisted profile file.
fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &ReanchorArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, WalletError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    match reanchor(args, load_profile, init_keyring) {
        Ok(data) => {
            render::render_json(&Envelope::ok(data));
            0
        }
        Err(e) => {
            render::render_json(&Envelope::<()>::err(&e));
            1
        }
    }
}

/// Performs the repair and returns what the verb renders, or the refusal.
///
/// Crate-visible so the key rotation's tests drive the re-anchor that a
/// lost-key recovery runs between its two rotation attempts.
pub(crate) fn reanchor<LoadProfile, InitKeyring>(
    args: &ReanchorArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> Result<ReanchorData, WalletError>
where
    LoadProfile: Fn(&str) -> Result<Profile, WalletError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let profile = load_profile(&args.profile)?;
    init_keyring()?;

    // The binding is read before the repair writer opens: opening creates the
    // directory, the lock sidecar, and the log file at the path the profile
    // names.
    let binding_store = KeyringAuditBindingStore::for_profile(&args.profile);
    let expected = AuditBinding::for_profile(&profile);
    let recorded = binding_store.classify(&expected)?;
    if recorded.refuses() {
        return reanchor_binding_change(args, &profile, &binding_store, &expected, &recorded);
    }

    if !args.acknowledge_rollback {
        return Err(rollback_not_acknowledged(args, &profile)?);
    }

    let mut writer = open_repair_writer(&profile, &args.profile)?;
    let quarantine = unauthenticated_tail_acknowledged(args, &writer)?;
    let mut acknowledgements = Vec::with_capacity(2);
    let mut acknowledged = Vec::with_capacity(2);
    if quarantine {
        acknowledgements.push(ReanchorAcknowledgement::UnauthenticatedTail);
        acknowledged.push("unauthenticated_tail");
    }
    acknowledgements.push(ReanchorAcknowledgement::Rollback);
    acknowledged.push("rollback");
    let report = writer
        .reanchor_acknowledging(&acknowledgements)
        .map_err(|e| writer_error(&e, &args.profile))?;
    // An absent binding is recorded after a successful repair.
    if recorded == RecordedBinding::Absent {
        binding_store.store(&expected)?;
    }
    Ok(reanchor_data(
        &args.profile,
        report,
        acknowledged,
        recorded.label(),
        None,
    ))
}

/// The refusal for a run without `--acknowledge-rollback`, naming the anchor in
/// force, the one the repair would write, and an unfinished last row, which the
/// repair refuses. Built from reads alone.
///
/// # Errors
///
/// The failure to read the stored anchor, and the refusal of a log whose chain
/// is broken or whose path does not name a regular file.
fn rollback_not_acknowledged(
    args: &ReanchorArgs,
    profile: &Profile,
) -> Result<WalletError, WalletError> {
    let current = stored_anchor(&profile_anchor_store(profile))?.coordinates();
    let tip = current_tip(&profile.audit_log_path).map_err(|e| writer_error(&e, &args.profile))?;
    Ok(WalletError::Validation(
        ValidationError::AuditReanchorNotAcknowledged {
            profile: args.profile.clone(),
            current: current.unwrap_or_else(|| NO_ANCHOR.to_owned()),
            proposed: anchor_coordinates_or_none(tip.anchor.as_ref()),
            unfinished_row: tip.unfinished_row,
        },
    ))
}

/// What the refusal names in place of coordinates when no anchor is stored or
/// the log holds no entry: a word, so it never reads as a position in the log.
const NO_ANCHOR: &str = "none";

/// The coordinates of `anchor`, or [`NO_ANCHOR`] for a log without entries.
fn anchor_coordinates_or_none(anchor: Option<&TipAnchor>) -> String {
    anchor.map_or_else(|| NO_ANCHOR.to_owned(), TipAnchor::coordinates)
}

/// Whether the repair quarantines an unauthenticated tail, decided under the
/// lock `writer` holds.
///
/// `false` when the active file ends in no entry without a valid entry tag,
/// whatever the flag says.
///
/// # Errors
///
/// [`ValidationError::AuditUnauthenticatedTailNotAcknowledged`] for such
/// entries without `--acknowledge-unauthenticated-tail`, and the writer's
/// failure to count them.
fn unauthenticated_tail_acknowledged(
    args: &ReanchorArgs,
    writer: &AuditWriter,
) -> Result<bool, WalletError> {
    let count = writer
        .unauthenticated_tail_count()
        .map_err(|e| writer_error(&e, &args.profile))?;
    if count == 0 {
        return Ok(false);
    }
    if !args.acknowledge_unauthenticated_tail {
        return Err(WalletError::Validation(
            ValidationError::AuditUnauthenticatedTailNotAcknowledged {
                profile: args.profile.clone(),
                count,
            },
        ));
    }
    Ok(true)
}

/// The arm of [`reanchor`] for a binding that changed or does not parse.
///
/// `--acknowledge-binding-change` is required. `--acknowledge-rollback` is
/// required too when the current path's anchor disagrees with its log, and is
/// ignored otherwise. A missing flag refuses before the repair writer opens
/// and writes nothing. The new binding is stored after every row is appended.
fn reanchor_binding_change(
    args: &ReanchorArgs,
    profile: &Profile,
    binding_store: &KeyringAuditBindingStore,
    expected: &AuditBinding,
    recorded: &RecordedBinding,
) -> Result<ReanchorData, WalletError> {
    let disagreeing = anchor_disagrees_with_log(profile, recorded.history())?;
    if let Some(missing) = missing_acknowledgements(args, disagreeing) {
        return Err(binding_change_not_acknowledged(args, missing));
    }

    let mut writer = open_repair_writer(profile, &args.profile)?;
    reanchor_binding_change_locked(args, binding_store, expected, recorded, &mut writer)
}

/// Rechecks the acknowledgements and performs the repair under the writer lock.
/// `recorded` is a binding that `refuses()`.
fn reanchor_binding_change_locked(
    args: &ReanchorArgs,
    binding_store: &KeyringAuditBindingStore,
    expected: &AuditBinding,
    recorded: &RecordedBinding,
    writer: &mut AuditWriter,
) -> Result<ReanchorData, WalletError> {
    // Decided again under the lock from the writer's replay of the active
    // file; this decision is the one acted on.
    let disagreeing = writer
        .stored_anchor_disagrees(recorded.history())
        .map_err(|e| writer_error(&e, &args.profile))?;
    if let Some(missing) = missing_acknowledgements(args, disagreeing) {
        return Err(binding_change_not_acknowledged(args, missing));
    }
    let quarantine = unauthenticated_tail_acknowledged(args, writer)?;

    let previous_binding_anchor = if let RecordedBinding::Changed(old) = recorded {
        previous_binding_anchor(old)?
    } else {
        None
    };

    let mut acknowledgements = Vec::with_capacity(3);
    let mut acknowledged = Vec::with_capacity(3);
    if quarantine {
        acknowledgements.push(ReanchorAcknowledgement::UnauthenticatedTail);
        acknowledged.push("unauthenticated_tail");
    }
    if disagreeing {
        acknowledgements.push(ReanchorAcknowledgement::Rollback);
        acknowledged.push("rollback");
    }
    acknowledgements.push(ReanchorAcknowledgement::BindingChange {
        previous_anchor: previous_binding_anchor.clone(),
    });
    acknowledged.push("binding_change");

    let report = writer
        .reanchor_acknowledging(&acknowledgements)
        .map_err(|e| writer_error(&e, &args.profile))?;
    // Stored last: a run that stops before this write leaves the refusal in
    // place, and a rerun appends its rows again.
    binding_store.store(expected)?;
    Ok(reanchor_data(
        &args.profile,
        report,
        acknowledged,
        recorded.label(),
        previous_binding_anchor,
    ))
}

/// The refusal for a changed binding whose required flags are not all given;
/// `missing` names the flags still needed.
fn binding_change_not_acknowledged(args: &ReanchorArgs, missing: &'static str) -> WalletError {
    WalletError::Validation(ValidationError::AuditBindingChangeNotAcknowledged {
        profile: args.profile.clone(),
        missing,
    })
}

/// The acknowledgement flags a changed binding still needs, or `None` when
/// every required flag is present.
fn missing_acknowledgements(args: &ReanchorArgs, disagreeing: bool) -> Option<&'static str> {
    let rollback_missing = disagreeing && !args.acknowledge_rollback;
    match (args.acknowledge_binding_change, rollback_missing) {
        (true, false) => None,
        (true, true) => Some("--acknowledge-rollback"),
        (false, false) => Some("--acknowledge-binding-change"),
        (false, true) => Some("--acknowledge-binding-change and --acknowledge-rollback"),
    }
}

/// Whether the current path's stored anchor disagrees with its log, decided
/// without opening a writer.
///
/// Reads the stored value and walks the log read-only. An absent anchor
/// disagrees when evidence of prior anchoring survives. An unparseable anchor
/// disagrees. A log that cannot be walked has no tip an anchor could agree
/// with, so a present anchor disagrees with it.
fn anchor_disagrees_with_log(
    profile: &Profile,
    binding: BindingHistory,
) -> Result<bool, WalletError> {
    let stored = stored_anchor(&profile_anchor_store(profile))?;
    let walked = verify_log(&profile.audit_log_path, None)
        .ok()
        .and_then(|ok| ok.active_tip);
    if stored == StoredTipAnchor::Absent {
        let (count, holds_row) = walked
            .as_ref()
            .map_or((0, false), |tip| (tip.entry_count, tip.holds_anchoring_row));
        return Ok(
            PriorAnchoring::find(binding, &profile.audit_log_path, count, holds_row).is_some(),
        );
    }
    Ok(
        stored_anchor_disagrees_with_walk(&profile.audit_log_path, &stored, walked.as_ref())
            .unwrap_or(true),
    )
}

/// The anchor store of the log path and audit key `profile` names.
fn profile_anchor_store(profile: &Profile) -> KeyringTipAnchorStore {
    KeyringTipAnchorStore::new(
        &profile.audit_log_hash_chain_key_id,
        &profile.audit_log_path,
    )
}

/// Reads the anchor `store` holds, without a writer.
fn stored_anchor(store: &KeyringTipAnchorStore) -> Result<StoredTipAnchor, WalletError> {
    let raw = store
        .load_raw()
        .map_err(|e| super::tip_anchor_unavailable(&e))?;
    Ok(StoredTipAnchor::from_raw(raw.as_deref()))
}

/// Reads the anchor of the log path a previous binding named, at the
/// coordinate that binding's audit key and path digest derive.
///
/// Returns its `<entry count>:<end offset>` coordinates, a structural
/// description when the stored value does not parse, or `None` when nothing
/// was anchored there.
fn previous_binding_anchor(old: &AuditBinding) -> Result<Option<String>, WalletError> {
    let store = KeyringTipAnchorStore::for_path_digest(&old.audit_key, &old.log_path_sha256);
    Ok(stored_anchor(&store)?.coordinates())
}

/// The success payload for a completed repair.
///
/// A drain refusal after the repair is a warning: the repair stands and the
/// queued rows stay queued.
fn reanchor_data(
    profile: &str,
    report: ReanchorReport,
    acknowledged: Vec<&'static str>,
    recorded_binding: &'static str,
    previous_binding_anchor: Option<String>,
) -> ReanchorData {
    ReanchorData {
        profile: profile.to_owned(),
        previous_anchor: report.previous.coordinates(),
        current_anchor: anchor_coordinates_or_none(report.current.as_ref()),
        reanchor_count: report.reanchor_count,
        quarantined_rows: report.quarantined,
        outbox_drained: report.outbox_drained,
        warnings: report.outbox_refusal.into_iter().collect(),
        acknowledged,
        recorded_binding,
        previous_binding_anchor,
    }
}

/// Opens the profile's audit writer with the tip-anchor check SKIPPED.
///
/// An ordinary open would refuse on exactly the logs this verb exists to
/// repair. The writer still takes the exclusive sidecar lock, and
/// [`AuditWriter::reanchor_acknowledging`] still replays the whole file before
/// moving the anchor, so a broken chain is refused on its own merits.
///
/// A profile with no chain-root key yet opens unkeyed: the anchor is
/// independent of that key, and refusing would leave an unkeyed log with no
/// repair path. Every other failure to read the key refuses: an unkeyed repair
/// of a keyed log would write rows without an entry tag.
fn open_repair_writer(profile: &Profile, profile_name: &str) -> Result<AuditWriter, WalletError> {
    let hmac_key = absent_key_as_none(load_audit_hmac_key(profile, profile_name))?;
    let tip_anchor = KeyringTipAnchorStore::shared(
        &profile.audit_log_hash_chain_key_id,
        &profile.audit_log_path,
    );
    AuditWriter::open_for_reanchor(profile.audit_log_path.clone(), hmac_key, tip_anchor)
        .map_err(|e| writer_error(&e, profile_name))
}

/// Maps a writer failure into the CLI envelope model.
///
/// Delegates to [`super::audit_writer_error`], which keeps the `audit.*` and
/// `auth.*` codes it documents, such as `audit.tip_anchor_mismatch` and
/// `audit.carriers_busy`; every other failure carries `audit.reanchor_failed`.
fn writer_error(e: &WriterError, profile_name: &str) -> WalletError {
    super::audit_writer_error(e, "audit.reanchor_failed", profile_name)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test-only")]
    use clap::Parser;
    use clap::error::ErrorKind;

    use super::*;

    /// Local flatten wrapper so the `ReanchorArgs` clap contract can be parsed
    /// in isolation from the full command tree.
    #[derive(Debug, Parser)]
    struct Wrap {
        #[command(flatten)]
        args: ReanchorArgs,
    }

    #[test]
    fn profile_flag_is_required() {
        let err = Wrap::try_parse_from(["prog", "--acknowledge-rollback"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn acknowledge_rollback_defaults_off() {
        let w = Wrap::try_parse_from(["prog", "--profile", "acme"]).expect("parses");
        assert_eq!(w.args.profile, "acme");
        assert!(
            !w.args.acknowledge_rollback,
            "the acknowledgement must never default on"
        );
    }

    #[test]
    fn acknowledge_rollback_parses() {
        let w = Wrap::try_parse_from(["prog", "--profile", "acme", "--acknowledge-rollback"])
            .expect("parses");
        assert!(w.args.acknowledge_rollback);
    }

    // ── The acknowledgement gate and the repair, end to end ──────────────────

    use serial_test::serial;
    use stellar_agent_core::audit_log::{
        AuditEntry, AuditWriter, NewToolInvocation, PolicyDecision,
    };
    use stellar_agent_network::keyring::KeyringTipAnchorStore as TestAnchorStore;
    use stellar_agent_test_support::keyring_mock;

    fn sample_entry() -> AuditEntry {
        AuditEntry::new_tool_invocation(NewToolInvocation::new(
            "stellar_pay_commit",
            "stellar:testnet",
            vec!["destination".to_owned()],
            PolicyDecision::Allow,
            uuid::Uuid::new_v4().to_string(),
        ))
    }

    /// Writes a committed row that is not an operator row to the outbox of
    /// `profile` and returns the bytes of the outbox. An append refuses such a
    /// row, and so does the drain.
    fn queue_undeliverable_row(profile: &Profile) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(&sample_entry()).expect("row");
        bytes.push(b'\n');
        std::fs::write(
            stellar_agent_core::audit_log::outbox_path(&profile.audit_log_path),
            &bytes,
        )
        .expect("outbox");
        stellar_agent_core::audit_log::outbox::test_seam::commit_every_line(
            &profile.audit_log_path,
            &stellar_agent_network::keyring::KeyringTipAnchorStore::new(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
        )
        .expect("commitment");
        bytes
    }

    /// Builds a keyed profile over a temp-dir audit log and rolls its log back
    /// behind the anchor, which is the state the repair verb exists to fix.
    fn rolled_back_profile(name: &'static str, dir: &std::path::Path) -> Profile {
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.join("audit.jsonl");
        let coord = &profile.audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");

        let store = TestAnchorStore::shared(coord, &profile.audit_log_path);
        let key = load_audit_hmac_key(&profile, "test-profile").expect("load key");
        let snapshot = {
            let mut writer = AuditWriter::open_with_tip_anchor(
                profile.audit_log_path.clone(),
                Some(key),
                store,
                stellar_agent_core::audit_log::BindingHistory::NotRecorded,
            )
            .expect("open anchored");
            writer.write_entry(sample_entry()).expect("append");
            writer.write_entry(sample_entry()).expect("append");
            let snapshot = std::fs::read(&profile.audit_log_path).expect("read log");
            writer.write_entry(sample_entry()).expect("append");
            snapshot
        };
        std::fs::write(&profile.audit_log_path, &snapshot).expect("roll the log back");
        profile
    }

    /// The refusal event for an absent profile names the verb under the
    /// verb's log target and never the requested profile name. The loader
    /// receives the requested name, not the default one.
    #[test]
    #[serial]
    fn absent_profile_refusal_log_omits_the_requested_name() {
        use crate::common::refusal_log_fixture::{
            ABSENT_PROFILE_MARKER, assert_refusal_omits_requested_profile,
            capture_absent_profile_refusal, write_malformed_default_profile,
        };
        let (code, logs) = capture_absent_profile_refusal(|home| {
            write_malformed_default_profile(home);
            let args = ReanchorArgs {
                profile: ABSENT_PROFILE_MARKER.to_owned(),
                acknowledge_rollback: true,
                acknowledge_binding_change: false,
                acknowledge_unauthenticated_tail: false,
            };
            async move { run(&args) }
        });
        assert_refusal_omits_requested_profile(
            code,
            &logs,
            "stellar_agent::commands::audit::reanchor: profile access refused for audit reanchor",
        );
    }

    #[test]
    #[serial]
    fn without_the_acknowledgement_nothing_is_written_and_the_exit_code_is_one() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = rolled_back_profile("reanchor-gate", dir.path());

        let store = TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        );
        let before = store.load_anchor().expect("read anchor");
        let log_before = std::fs::read(&profile.audit_log_path).expect("read log");

        let args = ReanchorArgs {
            profile: "reanchor-gate".to_owned(),
            acknowledge_rollback: false,
            acknowledge_binding_change: false,
            acknowledge_unauthenticated_tail: false,
        };
        let cloned = profile.clone();
        let code = run_with_dependencies(&args, move |_| Ok(cloned.clone()), || Ok(()));

        assert_eq!(code, 1, "the verb must refuse without the acknowledgement");
        assert_eq!(
            store.load_anchor().expect("read anchor"),
            before,
            "a refused repair must not move the anchor"
        );
        assert_eq!(
            std::fs::read(&profile.audit_log_path).expect("read log"),
            log_before,
            "a refused repair must not append a row"
        );
    }

    /// The report names the anchor in force and the one the repair would
    /// write, and needs neither the writer lock nor the audit key.
    #[test]
    #[serial]
    fn the_report_names_both_anchors_beside_a_held_writer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "reanchor-report";
        let profile = rolled_back_profile(name, dir.path());
        let log = std::fs::read(&profile.audit_log_path).expect("read log");
        let current = anchor_coordinates(&profile);
        let proposed = format!("{}:{}", log_rows(&profile).len(), log.len());
        let _writer = open_repair_writer(&profile, name).expect("hold the writer lock");
        let key = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&key.service, &key.account)
            .unwrap()
            .delete_credential()
            .unwrap();

        let refused = run_reanchor(&args_with(name, false, false), &profile).unwrap_err();
        assert_eq!(refused.code(), "validation.acknowledgement_required");
        assert!(
            refused
                .to_string()
                .contains(&format!("re-anchored from {current} to {proposed} ")),
            "{refused}"
        );
    }

    /// The report names a last row that is not complete and the way out of it.
    /// The acknowledged run refuses that log and leaves it as it is. Once the
    /// file is cut at the named byte, an ordinary open accepts the log without
    /// a re-anchor.
    #[test]
    #[serial]
    fn the_report_names_an_unfinished_last_row_the_repair_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "reanchor-report-unfinished";
        let profile = anchored_profile(name, dir.path(), 2);
        let report = || {
            run_reanchor(&args_with(name, false, false), &profile)
                .unwrap_err()
                .to_string()
        };
        assert!(!report().contains("not complete"), "{}", report());

        let mut log = std::fs::read(&profile.audit_log_path).expect("read log");
        let complete = log.len();
        log.extend_from_within(..complete / 4);
        std::fs::write(&profile.audit_log_path, &log).unwrap();
        let unfinished = report();
        assert!(
            unfinished.contains(&format!(
                ":{complete} (entries:bytes); the last row, which starts at byte {complete}, is \
                 not complete"
            )),
            "{unfinished}"
        );
        for step in [
            "stop the processes that use this log and run this command again",
            "cut the file at the byte that run names",
            "docs/maintainers/audit-log-recovery.md section 2.3",
            "then run `stellar-agent audit verify --profile reanchor-report-unfinished LOG_PATH`, \
             where LOG_PATH is the `audit_log_path` of the profile; --acknowledge-rollback is \
             needed only if that refuses the log",
        ] {
            assert!(unfinished.contains(step), "{step}: {unfinished}");
        }
        assert!(
            !unfinished.contains("re-run with --acknowledge-rollback"),
            "{unfinished}"
        );

        let refused = run_reanchor(&args_with(name, true, false), &profile).unwrap_err();
        assert!(
            refused.to_string().contains("audit.partial_rotation"),
            "{refused}"
        );
        assert_eq!(std::fs::read(&profile.audit_log_path).unwrap(), log);

        log.truncate(complete);
        std::fs::write(&profile.audit_log_path, &log).unwrap();
        assert!(!report().contains("not complete"), "{}", report());
        write_anchored(&profile, 1);
    }

    /// Without a log folder the report names no anchor and creates no folder,
    /// file, or keyring entry.
    #[test]
    #[serial]
    fn the_report_without_a_log_creates_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "reanchor-report-empty";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = dir.path().join("missing").join("audit.jsonl");
        let mutations = keyring_mock::record_mutations().unwrap();

        let refused = run_reanchor(&args_with(name, false, false), &profile).unwrap_err();
        assert_eq!(refused.code(), "validation.acknowledgement_required");
        assert!(
            refused.to_string().contains("from none to none "),
            "{refused}"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        assert!(mutations.mutations().is_empty());
    }

    /// The report refuses a log whose chain is broken, and a link at the path
    /// of the log even when it leads to an intact one.
    #[test]
    #[serial]
    fn the_report_refuses_a_broken_chain_and_a_link() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "reanchor-report-broken";
        let profile = rolled_back_profile(name, dir.path());
        let args = args_with(name, false, false);
        let refused = || {
            let error = run_reanchor(&args, &profile).unwrap_err();
            assert_eq!(error.code(), "internal.unexpected_state", "{error}");
            assert!(
                error.to_string().contains("audit.reanchor_failed: "),
                "{error}"
            );
        };
        #[cfg(unix)]
        {
            let target = dir.path().join("elsewhere.jsonl");
            std::fs::rename(&profile.audit_log_path, &target).unwrap();
            std::os::unix::fs::symlink(&target, &profile.audit_log_path).unwrap();
            refused();
            std::fs::remove_file(&profile.audit_log_path).unwrap();
            std::fs::rename(&target, &profile.audit_log_path).unwrap();
        }
        let log = std::fs::read_to_string(&profile.audit_log_path).unwrap();
        std::fs::write(
            &profile.audit_log_path,
            log.replacen("stellar_pay_commit", "stellar_pay_forged", 1),
        )
        .unwrap();
        refused();
    }

    /// Only a missing audit key opens the repair writer unkeyed. A key that
    /// cannot be read and one the profile must not use refuse with the code of
    /// the read, and an untagged log gets no untagged repair row.
    #[test]
    #[serial]
    fn only_a_missing_audit_key_repairs_unkeyed() {
        use base64::Engine as _;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "reanchor-key";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        AuditWriter::open(profile.audit_log_path.clone(), None)
            .expect("open unkeyed")
            .write_entry(sample_entry())
            .expect("append");
        let args = args_with(name, true, false);
        let before = snapshot(name, &profile, &profile);
        let key = &profile.audit_log_hash_chain_key_id;

        let owner_form = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x3e_u8; 32]);
        let owner = stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key(name);
        for entry in [key, &owner] {
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password(&owner_form)
                .unwrap();
        }
        let refused = run_reanchor(&args, &profile).unwrap_err();
        assert_eq!(
            refused.code(),
            "validation.key_matches_owner_public_key",
            "{refused}"
        );
        assert_eq!(snapshot(name, &profile, &profile), before);

        keyring_mock::inject_error(
            &key.service,
            &key.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("store locked"))),
        )
        .expect("inject");
        let refused = run_reanchor(&args, &profile).unwrap_err();
        assert_eq!(refused.code(), "auth.keyring_platform_error", "{refused}");
        assert_eq!(snapshot(name, &profile, &profile), before);

        keyring_core::Entry::new(&key.service, &key.account)
            .unwrap()
            .delete_credential()
            .unwrap();
        run_reanchor(&args, &profile).expect("a log without a key has a repair path");
        assert_eq!(tip_rows(&profile).len(), 1);
    }

    #[test]
    #[serial]
    fn with_the_acknowledgement_the_log_is_repaired_and_the_counter_advances() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = rolled_back_profile("reanchor-repair", dir.path());

        let store = TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        );
        assert_eq!(store.reanchor_count().expect("read counter"), None);

        let args = ReanchorArgs {
            profile: "reanchor-repair".to_owned(),
            acknowledge_rollback: true,
            acknowledge_binding_change: false,
            acknowledge_unauthenticated_tail: false,
        };
        let cloned = profile.clone();
        let code = run_with_dependencies(&args, move |_| Ok(cloned.clone()), || Ok(()));

        assert_eq!(code, 0, "the repair must succeed");
        assert_eq!(
            store.reanchor_count().expect("read counter"),
            Some(1),
            "an acknowledged rollback must advance the counter"
        );

        let content = std::fs::read_to_string(&profile.audit_log_path).expect("read log");
        let repairs = content
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter(|line| {
                let row: serde_json::Value = serde_json::from_str(line).expect("JSON row");
                row["kind"] == "audit_tip_anchored" && row["reason"] == "rollback_acknowledged"
            })
            .count();
        assert_eq!(repairs, 1, "the repair must be recorded in the log");

        // The repaired log opens cleanly under the ordinary anchored path.
        let key = load_audit_hmac_key(&profile, "test-profile").expect("load key");
        AuditWriter::open_with_tip_anchor(
            profile.audit_log_path.clone(),
            Some(key),
            TestAnchorStore::shared(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
            stellar_agent_core::audit_log::BindingHistory::NotRecorded,
        )
        .expect("the repaired log must open cleanly");
    }

    // ── The audit binding matrix ─────────────────────────────────────────────

    use stellar_agent_core::audit_log::BindingCheck;
    use stellar_agent_network::keyring::KeyringAuditBindingStore as TestBindingStore;

    fn args_with(profile: &str, rollback: bool, binding: bool) -> ReanchorArgs {
        ReanchorArgs {
            profile: profile.to_owned(),
            acknowledge_rollback: rollback,
            acknowledge_binding_change: binding,
            acknowledge_unauthenticated_tail: false,
        }
    }

    fn run_reanchor(args: &ReanchorArgs, profile: &Profile) -> Result<ReanchorData, WalletError> {
        let cloned = profile.clone();
        reanchor(args, move |_| Ok(cloned.clone()), || Ok(()))
    }

    /// A keyed profile whose log at `old.jsonl` holds `entries` anchored rows.
    fn anchored_profile(name: &str, dir: &std::path::Path, entries: usize) -> Profile {
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.join("old.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");
        write_anchored(&profile, entries);
        profile
    }

    /// Records the current carriers of `profile`'s log in its keyring audit
    /// state, for a fixture whose subject is not the enrollment.
    fn enroll(profile: &Profile) {
        stellar_agent_core::audit_log::test_helpers::enroll_carriers(
            &profile.audit_log_path,
            &TestAnchorStore::new(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
        )
        .unwrap();
    }

    fn write_anchored(profile: &Profile, entries: usize) {
        let key = load_audit_hmac_key(profile, "test-profile").expect("load key");
        let store = TestAnchorStore::shared(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        );
        let mut writer = AuditWriter::open_with_tip_anchor(
            profile.audit_log_path.clone(),
            Some(key),
            store,
            stellar_agent_core::audit_log::BindingHistory::NotRecorded,
        )
        .expect("open anchored");
        for _ in 0..entries {
            writer.write_entry(sample_entry()).expect("append");
        }
    }

    fn record_binding(name: &str, profile: &Profile) {
        TestBindingStore::for_profile(name)
            .store(&AuditBinding::for_profile(profile))
            .expect("record binding");
    }

    fn raw_binding(name: &str) -> Option<String> {
        TestBindingStore::for_profile(name)
            .load_raw()
            .expect("read binding")
    }

    fn raw_anchor(profile: &Profile) -> Option<String> {
        stellar_agent_core::audit_log::TipAnchorStore::load_raw(&TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        ))
        .expect("read anchor")
    }

    fn anchor_coordinates(profile: &Profile) -> String {
        stellar_agent_core::audit_log::TipAnchorStore::load_anchor(&TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        ))
        .expect("read anchor")
        .expect("anchored")
        .coordinates()
    }

    fn counter(profile: &Profile) -> Option<u64> {
        TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        )
        .reanchor_count()
        .expect("read counter")
    }

    fn tip_rows(profile: &Profile) -> Vec<serde_json::Value> {
        std::fs::read_to_string(&profile.audit_log_path)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("JSON row"))
            .filter(|row| row["kind"] == "audit_tip_anchored")
            .collect()
    }

    /// Everything a refusal must leave untouched.
    fn snapshot(name: &str, old: &Profile, new: &Profile) -> Vec<Option<Vec<u8>>> {
        vec![
            std::fs::read(&old.audit_log_path).ok(),
            std::fs::read(&new.audit_log_path).ok(),
            std::fs::read(stellar_agent_core::audit_log::outbox_path(
                &old.audit_log_path,
            ))
            .ok(),
            std::fs::read(stellar_agent_core::audit_log::outbox_path(
                &new.audit_log_path,
            ))
            .ok(),
            raw_anchor(old).map(String::into_bytes),
            raw_anchor(new).map(String::into_bytes),
            raw_binding(name).map(String::into_bytes),
            counter(new).map(|c| c.to_string().into_bytes()),
        ]
    }

    /// Appends `count` chained rows without an entry tag to `profile`'s log,
    /// with every writer dropped.
    fn forge_untagged_tail(profile: &Profile, count: usize) {
        for _ in 0..count {
            stellar_agent_core::audit_log::test_helpers::append_forged_entry(
                &profile.audit_log_path,
                sample_entry(),
                |_| None,
            );
        }
    }

    /// Both arms of the matrix require `--acknowledge-unauthenticated-tail`
    /// for an active file that ends in untagged entries: without it the run
    /// refuses and writes nothing; with it the entries are quarantined and
    /// the acknowledgement comes first.
    #[test]
    #[serial]
    fn reanchor_requires_the_unauthenticated_tail_flag() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");

        // Binding absent: the rollback arm.
        let name = "tail-rollback";
        let profile = anchored_profile(name, &dir.path().join("a"), 2);
        forge_untagged_tail(&profile, 2);
        let before = snapshot(name, &profile, &profile);
        let mut args = args_with(name, true, false);
        let refused = run_reanchor(&args, &profile).expect_err("the tail needs its flag");
        assert_eq!(refused.code(), "validation.acknowledgement_required");
        assert!(
            refused
                .to_string()
                .contains("--acknowledge-unauthenticated-tail"),
            "{refused}"
        );
        assert_eq!(
            snapshot(name, &profile, &profile),
            before,
            "nothing is written"
        );
        args.acknowledge_unauthenticated_tail = true;
        let data = run_reanchor(&args, &profile).expect("the repair runs");
        assert_eq!(data.acknowledged, ["unauthenticated_tail", "rollback"]);
        assert_eq!(data.quarantined_rows, 2);
        let kinds: Vec<String> = log_rows(&profile)
            .iter()
            .map(|row| row["kind"].as_str().expect("kind").to_owned())
            .collect();
        assert_eq!(
            kinds[kinds.len() - 2..],
            ["audit_entries_quarantined", "audit_tip_anchored"]
        );

        // Binding changed, anchor agreeing: the binding-change arm.
        let name = "tail-binding";
        let profile = anchored_profile(name, &dir.path().join("b"), 2);
        let mut previous = profile.clone();
        previous.audit_log_path = dir.path().join("b").join("previous.jsonl");
        record_binding(name, &previous);
        forge_untagged_tail(&profile, 2);
        let before = snapshot(name, &previous, &profile);
        let mut args = args_with(name, false, true);
        let refused = run_reanchor(&args, &profile).expect_err("the tail needs its flag");
        assert_eq!(refused.code(), "validation.acknowledgement_required");
        assert_eq!(
            snapshot(name, &previous, &profile),
            before,
            "nothing is written"
        );
        args.acknowledge_unauthenticated_tail = true;
        let data = run_reanchor(&args, &profile).expect("the repair runs");
        assert_eq!(
            data.acknowledged,
            ["unauthenticated_tail", "binding_change"]
        );
        assert_eq!(data.quarantined_rows, 2);
    }

    #[test]
    #[serial]
    fn rollback_flag_alone_on_a_changed_binding_refuses_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let old = anchored_profile("bind-refuse", dir.path(), 2);
        record_binding("bind-refuse", &old);
        let mut new = old.clone();
        new.audit_log_path = dir.path().join("new.jsonl");
        enroll(&new);
        AuditOutbox::for_log(
            &new.audit_log_path,
            stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                &new.audit_log_hash_chain_key_id,
                &new.audit_log_path,
            ),
        )
        .append(&queued_consent("queued-refused"))
        .expect("queue");
        std::fs::remove_file(dir.path().join("new.jsonl.lock")).unwrap();
        let before = snapshot("bind-refuse", &old, &new);

        let err = run_reanchor(&args_with("bind-refuse", true, false), &new)
            .expect_err("the binding flag is required");
        assert_eq!(err.code(), "validation.acknowledgement_required");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AuditBindingChangeNotAcknowledged {
                    missing: "--acknowledge-binding-change",
                    ..
                })
            ),
            "{err:?}"
        );
        assert!(err.to_string().contains("--acknowledge-binding-change"));
        assert!(
            snapshot("bind-refuse", &old, &new) == before,
            "the log, both anchors, the binding, and the outbox are byte-identical"
        );
        assert!(
            !new.audit_log_path.exists(),
            "nothing is created at the new path"
        );
        assert!(!dir.path().join("new.jsonl.lock").exists());
    }

    #[test]
    #[serial]
    fn the_binding_flag_on_an_equal_binding_is_ignored_and_the_rollback_rule_applies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = anchored_profile("bind-equal", dir.path(), 2);
        record_binding("bind-equal", &profile);

        let err = run_reanchor(&args_with("bind-equal", false, true), &profile)
            .expect_err("an equal binding still needs the rollback flag");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AuditReanchorNotAcknowledged { .. })
            ),
            "{err:?}"
        );

        let data = run_reanchor(&args_with("bind-equal", true, true), &profile)
            .expect("the rollback rule applies");
        assert_eq!(data.acknowledged, vec!["rollback"]);
        assert_eq!(data.recorded_binding, "equal");
        let rows = tip_rows(&profile);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["reason"], "rollback_acknowledged");
    }

    /// The anchor of a log that a keyed use reached is deleted and the log
    /// truncated. Every keyed open refuses with `audit.tip_anchor_missing`;
    /// `--acknowledge-rollback` is the way out, writes its row, and the next
    /// keyed open succeeds.
    #[test]
    #[serial]
    fn the_rollback_flag_clears_a_missing_anchor_and_writes_its_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = anchored_profile("missing-anchor", dir.path(), 3);
        record_binding("missing-anchor", &profile);
        let anchor_ref = TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        )
        .anchor_entry_ref()
        .clone();
        keyring_core::Entry::new(&anchor_ref.service, &anchor_ref.account)
            .and_then(|entry| entry.delete_credential())
            .expect("delete the anchor");
        let content = std::fs::read_to_string(&profile.audit_log_path).expect("read log");
        let kept: String = content.split_inclusive('\n').take(2).collect();
        std::fs::write(&profile.audit_log_path, kept).expect("truncate the log");

        let open_keyed = || {
            let access = stellar_agent_network::keyring::keyed_audit_access(
                &profile,
                "missing-anchor",
                BindingCheck::Enforce,
            )
            .expect("keyed access");
            AuditWriter::open(profile.audit_log_path.clone(), Some(access))
        };
        let refusal = open_keyed().expect_err("a missing anchor refuses the keyed open");
        assert!(
            matches!(refusal, WriterError::TipAnchorMissing { .. }),
            "{refusal:?}"
        );
        assert_eq!(
            crate::commands::audit::audit_writer_error(
                &refusal,
                "audit.writer_unavailable",
                "missing-anchor"
            )
            .code(),
            "audit.tip_anchor_missing"
        );
        assert!(
            raw_anchor(&profile).is_none(),
            "the refusal writes no anchor"
        );

        let err = run_reanchor(&args_with("missing-anchor", false, false), &profile)
            .expect_err("the rollback flag is required");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AuditReanchorNotAcknowledged { .. })
            ),
            "{err:?}"
        );
        assert!(
            raw_anchor(&profile).is_none(),
            "a refused repair writes nothing"
        );

        let data = run_reanchor(&args_with("missing-anchor", true, false), &profile)
            .expect("the acknowledged repair succeeds");
        assert_eq!(data.acknowledged, vec!["rollback"]);
        let rows = tip_rows(&profile);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["reason"], "rollback_acknowledged");
        assert_eq!(counter(&profile), Some(1));
        drop(open_keyed().expect("the repaired log opens under the keyed path"));
    }

    #[test]
    #[serial]
    fn an_absent_binding_is_recorded_after_a_rollback_repair() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = anchored_profile("bind-absent", dir.path(), 2);
        assert!(raw_binding("bind-absent").is_none(), "nothing recorded yet");
        let data = run_reanchor(&args_with("bind-absent", true, false), &profile)
            .expect("repair succeeds");
        assert_eq!(data.recorded_binding, "absent");
        assert!(
            raw_binding("bind-absent")
                == Some(AuditBinding::for_profile(&profile).to_keyring_value()),
            "an absent binding is recorded after the repair"
        );
    }

    fn changed_binding_without_anchor(name: &str, dir: &std::path::Path) -> Profile {
        let profile = anchored_profile(name, dir, 2);
        let mut previous = profile.clone();
        previous.audit_log_path = dir.join("previous.jsonl");
        record_binding(name, &previous);
        let store = TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        );
        let anchor = store.anchor_entry_ref();
        keyring_core::Entry::new(&anchor.service, &anchor.account)
            .unwrap()
            .delete_credential()
            .unwrap();
        assert!(
            profile
                .audit_log_path
                .with_extension("jsonl.root_hmac")
                .is_file()
        );
        assert!(tip_rows(&profile).is_empty());
        profile
    }

    #[test]
    #[serial]
    fn a_changed_binding_with_missing_anchor_requires_rollback_before_and_under_lock() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let name = "bind-missing-refuse";
        let profile = changed_binding_without_anchor(name, dir.path());
        let args = args_with(name, false, true);
        let before = snapshot(name, &profile, &profile);
        let err = run_reanchor(&args, &profile).unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AuditBindingChangeNotAcknowledged {
                    missing: "--acknowledge-rollback",
                    ..
                })
            ),
            "{err:?}"
        );
        assert_eq!(snapshot(name, &profile, &profile), before);

        // The locked decision refuses on its own.
        let store = TestBindingStore::for_profile(name);
        let expected = AuditBinding::for_profile(&profile);
        let recorded = store.classify(&expected).unwrap();
        let mut writer = open_repair_writer(&profile, name).unwrap();
        let err = reanchor_binding_change_locked(&args, &store, &expected, &recorded, &mut writer)
            .unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AuditBindingChangeNotAcknowledged {
                    missing: "--acknowledge-rollback",
                    ..
                })
            ),
            "{err:?}"
        );
        assert_eq!(snapshot(name, &profile, &profile), before);
    }

    #[test]
    #[serial]
    fn a_changed_binding_with_missing_anchor_and_both_flags_writes_both_rows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let name = "bind-missing-both";
        let profile = changed_binding_without_anchor(name, dir.path());
        let data = run_reanchor(&args_with(name, true, true), &profile).unwrap();
        assert_eq!(data.acknowledged, vec!["rollback", "binding_change"]);
        let rows = tip_rows(&profile);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["reason"], "rollback_acknowledged");
        assert_eq!(rows[1]["reason"], "binding_changed");
        assert_eq!(counter(&profile), Some(1));
        assert_eq!(
            raw_binding(name),
            Some(AuditBinding::for_profile(&profile).to_keyring_value())
        );
    }

    #[test]
    #[serial]
    fn a_changed_binding_without_anchor_evidence_needs_only_the_binding_flag() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let name = "bind-no-evidence";
        let mut profile = anchored_profile(name, dir.path(), 2);
        record_binding(name, &profile);
        profile.audit_log_path = dir.path().join("unkeyed.jsonl");
        AuditWriter::open(profile.audit_log_path.clone(), None)
            .unwrap()
            .write_entry(sample_entry())
            .unwrap();
        let data = run_reanchor(&args_with(name, false, true), &profile).unwrap();
        assert_eq!(data.acknowledged, vec!["binding_change"]);
        let rows = tip_rows(&profile);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["reason"], "binding_changed");
    }

    /// An anchoring row in the active file shows prior anchoring when an
    /// archive no longer verifies: the decision under the lock reads the
    /// writer's replay of the active file, so the binding flag alone refuses
    /// and nothing is written.
    #[test]
    #[serial]
    fn an_anchoring_row_in_the_active_file_needs_rollback_despite_a_broken_archive() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::TipAnchorReason;
        use stellar_agent_core::audit_log::rotation::test_seam::set_rotation_threshold;
        use stellar_agent_core::audit_log::test_helpers::break_newest_archive_link;

        keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let name = "bind-row-broken-archive";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct")
            .with_profile_name(name)
            .build();
        profile.audit_log_path = dir.path().join("rows.jsonl");
        let mut previous = profile.clone();
        previous.audit_log_path = dir.path().join("previous.jsonl");
        record_binding(name, &previous);
        {
            let mut writer = AuditWriter::open(profile.audit_log_path.clone(), None).unwrap();
            writer.write_entry(sample_entry()).unwrap();
            writer.write_entry(sample_entry()).unwrap();
            let size = std::fs::metadata(&profile.audit_log_path).unwrap().len();
            let threshold = set_rotation_threshold(&profile.audit_log_path, size);
            writer
                .write_entry(AuditEntry::new_audit_tip_anchored(
                    TipAnchorReason::RollbackAcknowledged,
                    2,
                    None,
                    Some(1),
                    uuid::Uuid::new_v4().to_string(),
                ))
                .unwrap();
            drop(threshold);
        }
        break_newest_archive_link(&profile.audit_log_path);
        assert!(verify_log(&profile.audit_log_path, None).is_err());
        assert!(
            !profile
                .audit_log_path
                .with_extension("jsonl.root_hmac")
                .exists()
        );
        assert_eq!(tip_rows(&profile).len(), 1);
        assert_eq!(raw_anchor(&profile), None);

        let args = args_with(name, false, true);
        let before = snapshot(name, &previous, &profile);
        let err = run_reanchor(&args, &profile).unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AuditBindingChangeNotAcknowledged {
                    missing: "--acknowledge-rollback",
                    ..
                })
            ),
            "{err:?}"
        );
        assert_eq!(snapshot(name, &previous, &profile), before);
    }

    #[test]
    #[serial]
    fn the_binding_flag_alone_accepts_a_changed_binding_with_an_agreeing_anchor() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let old = anchored_profile("bind-accept", dir.path(), 2);
        record_binding("bind-accept", &old);
        let old_anchor = anchor_coordinates(&old);
        let mut new = old.clone();
        new.audit_log_path = dir.path().join("new.jsonl");
        enroll(&new);

        for id in ["queued-1", "queued-2"] {
            AuditOutbox::for_log(
                &new.audit_log_path,
                stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                    &new.audit_log_hash_chain_key_id,
                    &new.audit_log_path,
                ),
            )
            .append(&queued_consent(id))
            .expect("queue");
        }

        let data = run_reanchor(&args_with("bind-accept", false, true), &new)
            .expect("the binding flag accepts the change");
        assert_eq!(data.acknowledged, vec!["binding_change"]);
        assert_eq!(data.recorded_binding, "changed");
        assert_eq!(
            data.previous_binding_anchor.as_deref(),
            Some(old_anchor.as_str())
        );

        assert_eq!(data.outbox_drained, Some(2));
        assert!(data.warnings.is_empty(), "{:?}", data.warnings);
        let all_rows = log_rows(&new);
        assert_eq!(all_rows.len(), 3, "{all_rows:?}");
        assert_eq!(all_rows[0]["reason"], "binding_changed");
        assert_eq!(all_rows[1]["request_id"], "queued-1");
        assert_eq!(all_rows[2]["request_id"], "queued-2");
        assert!(outbox_file(&new).is_empty());
        assert_eq!(inspect_outbox(&new.audit_log_path).unwrap().pending, 0);
        let json = serde_json::to_value(&data).expect("JSON");
        assert_eq!(json["outbox_drained"], 2);
        assert!(json.get("warnings").is_none(), "{json}");

        let rows = tip_rows(&new);
        assert_eq!(rows.len(), 1, "exactly one row: {rows:?}");
        assert_eq!(rows[0]["reason"], "binding_changed");
        assert_eq!(rows[0]["previous_anchor"], old_anchor.as_str());
        assert_eq!(rows[0]["reanchor_count"], 1);
        assert_eq!(counter(&new), Some(1), "the counter is bumped once");
        assert!(
            raw_binding("bind-accept") == Some(AuditBinding::for_profile(&new).to_keyring_value()),
            "the new binding is stored"
        );
        assert_eq!(anchor_coordinates(&new), data.current_anchor);

        let access = stellar_agent_network::keyring::keyed_audit_access(
            &new,
            "bind-accept",
            BindingCheck::Enforce,
        )
        .expect("a keyed acquisition proceeds");
        AuditWriter::open(new.audit_log_path.clone(), Some(access))
            .expect("the accepted log opens keyed");
    }

    /// On a changed binding with an agreeing anchor, the rollback flag is
    /// ignored: the repair appends one `binding_changed` row and no
    /// `rollback_acknowledged` row.
    #[test]
    #[serial]
    fn the_rollback_flag_is_ignored_on_a_changed_binding_with_an_agreeing_anchor() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let old = anchored_profile("bind-ignore-rollback", dir.path(), 2);
        record_binding("bind-ignore-rollback", &old);
        let mut new = old.clone();
        new.audit_log_path = dir.path().join("new.jsonl");
        enroll(&new);

        let data = run_reanchor(&args_with("bind-ignore-rollback", true, true), &new)
            .expect("both flags accept the change");
        assert_eq!(data.acknowledged, vec!["binding_change"]);
        let rows = tip_rows(&new);
        assert_eq!(rows.len(), 1, "exactly one row: {rows:?}");
        assert_eq!(rows[0]["reason"], "binding_changed");
        assert_eq!(counter(&new), Some(1), "the counter is bumped once");
    }

    /// Rolls the log at `profile`'s path back one entry behind its anchor.
    fn roll_back(profile: &Profile) {
        let before = std::fs::read(&profile.audit_log_path).expect("read log");
        write_anchored(profile, 1);
        assert_ne!(std::fs::read(&profile.audit_log_path).unwrap(), before);
        std::fs::write(&profile.audit_log_path, &before).expect("roll back");
    }

    #[test]
    #[serial]
    fn both_flags_on_a_disagreeing_anchor_append_rollback_then_binding_changed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let old = anchored_profile("bind-both", dir.path(), 2);
        record_binding("bind-both", &old);
        let old_anchor = anchor_coordinates(&old);
        let mut new = old.clone();
        new.audit_log_path = dir.path().join("new.jsonl");
        enroll(&new);
        write_anchored(&new, 2);
        roll_back(&new);
        let superseded = anchor_coordinates(&new);
        AuditOutbox::for_log(
            &new.audit_log_path,
            stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                &new.audit_log_hash_chain_key_id,
                &new.audit_log_path,
            ),
        )
        .append(&queued_consent("queued-refused"))
        .expect("queue");
        let before = snapshot("bind-both", &old, &new);

        let err = run_reanchor(&args_with("bind-both", false, true), &new)
            .expect_err("a disagreeing anchor needs the rollback flag too");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AuditBindingChangeNotAcknowledged {
                    missing: "--acknowledge-rollback",
                    ..
                })
            ),
            "{err:?}"
        );
        assert!(
            snapshot("bind-both", &old, &new) == before,
            "nothing written"
        );

        let data =
            run_reanchor(&args_with("bind-both", true, true), &new).expect("both flags accept");
        assert_eq!(data.acknowledged, vec!["rollback", "binding_change"]);
        let rows = tip_rows(&new);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0]["reason"], "rollback_acknowledged");
        assert_eq!(rows[0]["previous_anchor"], superseded.as_str());
        assert_eq!(rows[1]["reason"], "binding_changed");
        assert_eq!(rows[1]["previous_anchor"], old_anchor.as_str());
        assert_eq!(rows[0]["reanchor_count"], 1);
        assert_eq!(rows[1]["reanchor_count"], 1);
        assert_eq!(counter(&new), Some(1));
    }

    /// A binding-change repair appends every repair row, drains the outbox,
    /// and then stores the binding.
    #[test]
    #[serial]
    fn both_flags_drain_queued_rows_after_both_repair_rows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let old = anchored_profile("bind-both-outbox", dir.path(), 2);
        record_binding("bind-both-outbox", &old);
        let old_anchor = anchor_coordinates(&old);
        let mut new = old.clone();
        new.audit_log_path = dir.path().join("new.jsonl");
        enroll(&new);
        write_anchored(&new, 2);
        roll_back(&new);
        let superseded = anchor_coordinates(&new);
        let before = log_rows(&new);
        for id in ["queued-1", "queued-2"] {
            AuditOutbox::for_log(
                &new.audit_log_path,
                stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                    &new.audit_log_hash_chain_key_id,
                    &new.audit_log_path,
                ),
            )
            .append(&queued_consent(id))
            .expect("queue");
        }

        let data = run_reanchor(&args_with("bind-both-outbox", true, true), &new)
            .expect("both flags accept");
        assert_eq!(data.outbox_drained, Some(2));
        assert!(data.warnings.is_empty(), "{:?}", data.warnings);
        assert_eq!(data.acknowledged, vec!["rollback", "binding_change"]);
        assert_eq!(data.recorded_binding, "changed");
        assert_eq!(data.previous_anchor, Some(superseded));
        assert_eq!(
            data.previous_binding_anchor.as_deref(),
            Some(old_anchor.as_str())
        );
        let rows = log_rows(&new);
        assert_eq!(rows.len(), before.len() + 4, "{rows:?}");
        assert_eq!(&rows[..before.len()], before.as_slice());
        let tail = &rows[before.len()..];
        assert_eq!(tail[0]["reason"], "rollback_acknowledged");
        assert_eq!(tail[1]["reason"], "binding_changed");
        assert_eq!(tail[2]["request_id"], "queued-1");
        assert_eq!(tail[3]["request_id"], "queued-2");
        assert_eq!(inspect_outbox(&new.audit_log_path).unwrap().pending, 0);
        assert!(outbox_file(&new).is_empty());
        assert_eq!(
            anchor_coordinates(&new),
            data.current_anchor,
            "the reported anchor covers the drained rows"
        );
        assert_eq!(counter(&new), Some(1));
        assert_eq!(
            raw_binding("bind-both-outbox"),
            Some(AuditBinding::for_profile(&new).to_keyring_value())
        );
        let json = serde_json::to_value(&data).expect("JSON");
        assert_eq!(json["outbox_drained"], 2);
        assert!(json.get("warnings").is_none(), "{json}");
    }

    /// On a binding change a refused drain is a warning, and the new binding
    /// is stored with either set of required acknowledgements.
    #[test]
    #[serial]
    fn a_refused_drain_on_a_binding_change_is_a_warning_and_the_binding_is_stored() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for rollback in [false, true] {
            keyring_mock::install().expect("mock keyring store");
            let dir = tempfile::tempdir().expect("tmp dir");
            let old = anchored_profile("bind-outbox-unusable", dir.path(), 2);
            record_binding("bind-outbox-unusable", &old);
            let old_anchor = anchor_coordinates(&old);
            let mut new = old.clone();
            new.audit_log_path = dir.path().join("new.jsonl");
            enroll(&new);
            if rollback {
                write_anchored(&new, 2);
                roll_back(&new);
            }
            let before = log_rows(&new);
            let bytes = queue_undeliverable_row(&new);

            let data = run_reanchor(&args_with("bind-outbox-unusable", rollback, true), &new)
                .expect("the repair stands");
            let (acknowledged, reasons) = if rollback {
                (
                    vec!["rollback", "binding_change"],
                    vec!["rollback_acknowledged", "binding_changed"],
                )
            } else {
                (vec!["binding_change"], vec!["binding_changed"])
            };
            assert_eq!(data.acknowledged, acknowledged);
            assert_eq!(data.recorded_binding, "changed");
            assert_eq!(
                data.previous_binding_anchor.as_deref(),
                Some(old_anchor.as_str())
            );
            assert_eq!(data.outbox_drained, None);
            assert_eq!(data.warnings.len(), 1);
            assert!(
                data.warnings[0].starts_with("audit.outbox_unusable"),
                "{:?}",
                data.warnings
            );
            assert_eq!(outbox_file(&new), bytes, "the outbox is left as it was");
            let rows = log_rows(&new);
            assert_eq!(rows.len(), before.len() + reasons.len(), "{rows:?}");
            assert_eq!(&rows[..before.len()], before.as_slice());
            for (row, reason) in rows[before.len()..].iter().zip(reasons) {
                assert_eq!(row["reason"], reason);
            }
            assert_eq!(anchor_coordinates(&new), data.current_anchor);
            assert_eq!(counter(&new), Some(1));
            assert!(
                raw_binding("bind-outbox-unusable")
                    == Some(AuditBinding::for_profile(&new).to_keyring_value()),
                "the binding is stored after a refused drain"
            );
            let json = serde_json::to_value(&data).expect("JSON");
            assert_eq!(json["warnings"][0], data.warnings[0]);
            assert!(json.get("outbox_drained").is_none(), "{json}");
        }
    }

    #[test]
    #[serial]
    fn an_unusable_stored_anchor_counts_as_disagreeing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let old = anchored_profile("bind-unusable", dir.path(), 2);
        record_binding("bind-unusable", &old);
        let mut new = old.clone();
        new.audit_log_path = dir.path().join("new.jsonl");
        enroll(&new);
        stellar_agent_network::keyring::write_keyring_string(
            TestAnchorStore::new(&new.audit_log_hash_chain_key_id, &new.audit_log_path)
                .anchor_entry_ref(),
            "not-an-anchor",
        )
        .expect("plant");

        let err = run_reanchor(&args_with("bind-unusable", false, true), &new)
            .expect_err("an unusable anchor needs the rollback flag");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AuditBindingChangeNotAcknowledged {
                    missing: "--acknowledge-rollback",
                    ..
                })
            ),
            "{err:?}"
        );
        let data =
            run_reanchor(&args_with("bind-unusable", true, true), &new).expect("both flags accept");
        assert_eq!(data.acknowledged, vec!["rollback", "binding_change"]);
    }

    #[test]
    #[serial]
    fn an_unparseable_record_gives_previous_anchor_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = anchored_profile("bind-garbage", dir.path(), 2);
        stellar_agent_network::keyring::write_keyring_string(
            TestBindingStore::for_profile("bind-garbage").entry_ref(),
            "garbage",
        )
        .expect("plant");

        let data = run_reanchor(&args_with("bind-garbage", false, true), &profile)
            .expect("the binding flag accepts an unreadable record");
        assert_eq!(data.recorded_binding, "unreadable");
        assert_eq!(data.previous_binding_anchor, None);
        let rows = tip_rows(&profile);
        let last = rows.last().expect("a row");
        assert_eq!(last["reason"], "binding_changed");
        assert!(last["previous_anchor"].is_null(), "{last}");
        assert!(
            raw_binding("bind-garbage")
                == Some(AuditBinding::for_profile(&profile).to_keyring_value()),
            "the new binding replaces the unreadable record"
        );
    }

    /// A run that stops before the binding write leaves the refusal in place,
    /// and a rerun appends its rows again.
    #[test]
    #[serial]
    fn a_failed_binding_write_leaves_the_refusal_and_a_rerun_appends_again() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().expect("tmp dir");
        let coordinate =
            stellar_agent_core::profile::schema::KeyringEntryRef::default_audit_binding(
                "bind-rerun",
            );
        let mut old = Profile::builder_testnet("bind-rerun", "acct", "n-svc", "n-acct")
            .with_profile_name("bind-rerun")
            .build();
        old.audit_log_path = dir.path().join("old.jsonl");
        keyring_mock::install_with_write_error(
            &coordinate.service,
            &coordinate.account,
            Some(&AuditBinding::for_profile(&old).to_keyring_value()),
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("planted"))),
        )
        .expect("mock keyring store");
        let coord = old.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");
        write_anchored(&old, 2);
        let mut new = old.clone();
        new.audit_log_path = dir.path().join("new.jsonl");
        enroll(&new);

        AuditOutbox::for_log(
            &new.audit_log_path,
            stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                &new.audit_log_hash_chain_key_id,
                &new.audit_log_path,
            ),
        )
        .append(&queued_consent("queued-before-binding-failure"))
        .expect("queue");

        let err = run_reanchor(&args_with("bind-rerun", false, true), &new)
            .expect_err("the binding write fails");
        assert_eq!(
            err.category(),
            stellar_agent_core::error::ErrorCategory::Auth
        );
        assert_eq!(tip_rows(&new).len(), 1, "the rows were appended");
        let rows = log_rows(&new);
        assert_eq!(
            rows.len(),
            2,
            "the queued row drained before the binding write failed"
        );
        assert_eq!(rows[0]["reason"], "binding_changed");
        assert_eq!(rows[1]["request_id"], "queued-before-binding-failure");
        assert!(outbox_file(&new).is_empty());
        assert_eq!(inspect_outbox(&new.audit_log_path).unwrap().pending, 0);
        assert_eq!(
            raw_binding("bind-rerun"),
            Some(AuditBinding::for_profile(&old).to_keyring_value())
        );
        let refusal = stellar_agent_network::keyring::keyed_audit_access(
            &new,
            "bind-rerun",
            BindingCheck::Enforce,
        )
        .expect_err("the refusal stays in place");
        assert_eq!(refusal.code(), "audit.log_binding_changed");

        run_reanchor(&args_with("bind-rerun", false, true), &new).expect("the rerun succeeds");
        assert_eq!(tip_rows(&new).len(), 2, "the rerun appends its rows again");
        stellar_agent_network::keyring::keyed_audit_access(
            &new,
            "bind-rerun",
            BindingCheck::Enforce,
        )
        .expect("the binding is accepted");
    }

    // ── Repair with queued consent rows ──────────────────────────────────────

    use stellar_agent_core::audit_log::{AuditOutbox, inspect_outbox};

    fn queued_consent(request_id: &str) -> AuditEntry {
        AuditEntry::new_approval_attested(
            "PaymentSimulated",
            "stellar_pay_commit",
            None,
            "ABCDEFGHIJKLMNOPQRSTUV",
            "cli",
            request_id,
        )
    }

    fn log_rows(profile: &Profile) -> Vec<serde_json::Value> {
        std::fs::read_to_string(&profile.audit_log_path)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON row"))
            .collect()
    }

    fn outbox_file(profile: &Profile) -> Vec<u8> {
        std::fs::read(stellar_agent_core::audit_log::outbox_path(
            &profile.audit_log_path,
        ))
        .unwrap_or_default()
    }

    #[test]
    #[serial]
    fn without_the_acknowledgement_the_log_the_anchor_and_the_outbox_are_unchanged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = rolled_back_profile("reanchor-outbox-gate", dir.path());
        AuditOutbox::for_log(
            &profile.audit_log_path,
            stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
        )
        .append(&queued_consent("queued-1"))
        .expect("queue");
        let store = TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        );
        let anchor_before = store.load_raw().expect("read anchor");
        let log_before = std::fs::read(&profile.audit_log_path).expect("read log");
        let outbox_before = outbox_file(&profile);

        let args = ReanchorArgs {
            profile: "reanchor-outbox-gate".to_owned(),
            acknowledge_rollback: false,
            acknowledge_binding_change: false,
            acknowledge_unauthenticated_tail: false,
        };
        let cloned = profile.clone();
        let code = run_with_dependencies(&args, move |_| Ok(cloned.clone()), || Ok(()));

        assert_eq!(code, 1);
        assert_eq!(store.load_raw().expect("read anchor"), anchor_before);
        assert_eq!(
            std::fs::read(&profile.audit_log_path).expect("read log"),
            log_before
        );
        assert_eq!(
            outbox_file(&profile),
            outbox_before,
            "the outbox is left as it was"
        );
    }

    #[test]
    #[serial]
    fn with_the_acknowledgement_queued_rows_follow_the_repair_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = rolled_back_profile("reanchor-outbox-drain", dir.path());
        let store = TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        );
        let mismatching = store
            .load_anchor()
            .expect("read anchor")
            .expect("anchored")
            .coordinates();
        for id in ["queued-1", "queued-2"] {
            AuditOutbox::for_log(
                &profile.audit_log_path,
                stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                    &profile.audit_log_hash_chain_key_id,
                    &profile.audit_log_path,
                ),
            )
            .append(&queued_consent(id))
            .expect("queue");
        }

        let args = ReanchorArgs {
            profile: "reanchor-outbox-drain".to_owned(),
            acknowledge_rollback: true,
            acknowledge_binding_change: false,
            acknowledge_unauthenticated_tail: false,
        };
        let cloned = profile.clone();
        let code = run_with_dependencies(&args, move |_| Ok(cloned.clone()), || Ok(()));
        assert_eq!(code, 0);

        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .expect("read log")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("JSON row"))
            .collect();
        let repair_at = rows
            .iter()
            .position(|row| row["kind"] == "audit_tip_anchored")
            .expect("the repair row");
        assert_eq!(rows[repair_at]["previous_anchor"], mismatching);
        let tail: Vec<&str> = rows[repair_at + 1..]
            .iter()
            .map(|row| row["request_id"].as_str().expect("request id"))
            .collect();
        assert_eq!(
            tail,
            vec!["queued-1", "queued-2"],
            "queued rows follow the repair"
        );
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 0);
    }

    #[tokio::test]
    #[serial]
    async fn a_drain_refusal_after_the_repair_is_a_warning_and_the_repair_stands() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = rolled_back_profile("reanchor-outbox-unusable", dir.path());
        let bytes = queue_undeliverable_row(&profile);

        let mut writer = open_repair_writer(&profile, "reanchor-outbox-unusable").expect("open");
        let report = writer.reanchor().expect("the repair succeeds");
        drop(writer);
        let refusal = report.outbox_refusal.clone().expect("the drain refused");
        assert!(refusal.starts_with("audit.outbox_unusable"), "{refusal}");
        assert_eq!(report.outbox_drained, None);
        assert_eq!(outbox_file(&profile), bytes, "the outbox is left as it was");

        let data = serde_json::to_value(reanchor_data(
            "reanchor-outbox-unusable",
            report,
            vec!["rollback"],
            "absent",
            None,
        ))
        .expect("JSON");
        assert_eq!(data["warnings"][0], serde_json::json!(refusal));
        assert!(
            data.get("outbox_drained").is_none(),
            "a refused drain reports no count: {data}"
        );

        // Removing the committed row still refuses after a successful tip repair.
        std::fs::remove_file(stellar_agent_core::audit_log::outbox_path(
            &profile.audit_log_path,
        ))
        .expect("move the outbox aside");
        let key = load_audit_hmac_key(&profile, "reanchor-outbox-unusable").expect("load key");
        let store = TestAnchorStore::shared(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        );
        assert!(matches!(
            AuditWriter::open_with_tip_anchor(
                profile.audit_log_path.clone(),
                Some(key.clone()),
                store,
                stellar_agent_core::audit_log::BindingHistory::NotRecorded
            ),
            Err(WriterError::OutboxRowsMissing {
                recorded: 1,
                found: 0
            })
        ));
        // The repair itself stands: the anchor agrees with the repaired log.
        let writer = AuditWriter::open_for_reanchor(
            profile.audit_log_path.clone(),
            Some(key),
            TestAnchorStore::shared(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
        )
        .expect("the repaired log opens for inspection");
        assert!(
            !writer
                .stored_anchor_disagrees(stellar_agent_core::audit_log::BindingHistory::NotRecorded)
                .expect("decide"),
            "the anchor agrees with the repaired log"
        );
    }

    /// An anchor read the keyring refuses, at the current path or at the path
    /// a previous binding named, reports the keyring's `auth.*` code.
    #[test]
    #[serial]
    fn a_refused_anchor_read_reports_its_auth_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile = Profile::builder_testnet("reanchor-refused", "acct", "n-svc", "n-acct")
            .with_profile_name("reanchor-refused")
            .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let refuse = |store: &TestAnchorStore| {
            let anchor = store.anchor_entry_ref().clone();
            keyring_mock::inject_error(
                &anchor.service,
                &anchor.account,
                keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                    "credential store locked",
                ))),
            )
            .expect("inject");
        };

        refuse(&TestAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        ));
        let current = anchor_disagrees_with_log(
            &profile,
            stellar_agent_core::audit_log::BindingHistory::NotRecorded,
        )
        .unwrap_err();
        assert_eq!(current.code(), "auth.keyring_platform_error", "{current}");

        let old = AuditBinding::for_profile(&profile);
        refuse(&TestAnchorStore::for_path_digest(
            &old.audit_key,
            &old.log_path_sha256,
        ));
        let previous = previous_binding_anchor(&old).unwrap_err();
        assert_eq!(previous.code(), "auth.keyring_platform_error", "{previous}");
    }
}
