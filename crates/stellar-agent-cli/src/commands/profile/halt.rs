//! `profile halt` and `profile resume`: the emergency stop of one profile.
//!
//! [`stellar_agent_core::profile::halt`] owns the marker file, the list of what
//! a halt stops, and the limits of its protection: a process that can write the
//! data directory can remove the marker.
//!
//! The commands for the rules, the keys and the approvals keep working, so that
//! the operator can change the rules before the profile resumes.
//!
//! The two commands treat the audit log in opposite ways. A stop never waits
//! for the log: the marker comes first, and a failed row is only reported. A
//! resume gives power back, so its row comes first, and without the row the
//! halt stays.
//!
//! While an MCP server holds the log, a row goes to the audit outbox, and the
//! server appends it at its next audit write or when it exits.

use clap::{ArgGroup, Args};
use serde::Serialize;
use stellar_agent_core::approval::OperatorRowSink;
use stellar_agent_core::audit_log::AuditEntry;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{IoSource, ValidationError, WalletError};
use stellar_agent_core::profile::ResolvedProfileName;
use stellar_agent_core::profile::halt::{
    self, HaltError, HaltMarker, HaltState, validate_halt_reason,
};
use stellar_agent_core::profile::name::shell_word;
use stellar_agent_core::profile::schema::{Profile, canonical_data_root};
use stellar_agent_network::keyring::init_platform_keyring_store;
use uuid::Uuid;

use super::{key_ops::validate_nonblank_reason, profile_target};
use crate::common::consent::{
    OperatorRowOutcome, WriterHold, acquire_operator_row_sink, append_operator_row,
};
use crate::common::help;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::render::{print_error, print_success, sanitize_for_table};

#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct HaltArgs {
    #[arg(value_name = "NAME", help = help::PROFILE_NAME)]
    name: Option<String>,

    #[arg(long, value_name = "NAME", help = help::PROFILE_INSTEAD_OF_NAME)]
    profile: Option<String>,

    /// Why you halt it, at most 128 characters. Every refusal repeats it; a secret
    /// key in it is replaced with `[REDACTED]`.
    #[arg(long)]
    reason: Option<String>,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    output: OutputFormat,
}

impl HaltArgs {
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct ResumeArgs {
    #[arg(value_name = "NAME", help = help::PROFILE_NAME)]
    name: Option<String>,

    #[arg(long, value_name = "NAME", help = help::PROFILE_INSTEAD_OF_NAME)]
    profile: Option<String>,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    output: OutputFormat,
}

impl ResumeArgs {
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

/// Where the audit row of a command went.
///
/// `NotWritten` is reported only where the outcome does not depend on the row:
/// by a halt, and by a resume of a profile that is not halted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AuditRowOutcome {
    Written,
    Queued,
    NotWritten,
}

impl AuditRowOutcome {
    fn label(self) -> &'static str {
        match self {
            Self::Written => OperatorRowOutcome::Written.label(),
            Self::Queued => OperatorRowOutcome::Queued.label(),
            Self::NotWritten => "not_written",
        }
    }
}

impl From<OperatorRowOutcome> for AuditRowOutcome {
    fn from(outcome: OperatorRowOutcome) -> Self {
        match outcome {
            OperatorRowOutcome::Written => Self::Written,
            OperatorRowOutcome::Queued => Self::Queued,
        }
    }
}

#[derive(Debug, Serialize)]
struct HaltCommandData {
    profile: String,
    halted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    halted_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    /// Whether a marker existed before a resume. A halt leaves it out.
    #[serde(skip_serializing_if = "Option::is_none")]
    was_halted: Option<bool>,
    audit_row: AuditRowOutcome,
}

/// The halt state as `profile show` prints it.
#[derive(Debug, Serialize)]
pub(super) struct HaltStateView {
    /// True for any marker, also for one that cannot be read: agent actions
    /// refuse in both cases.
    halted: bool,
    halted_at: Option<String>,
    halt_reason: Option<String>,
    /// Why the marker cannot be read. The profile is halted all the same.
    #[serde(skip_serializing_if = "Option::is_none")]
    halt_marker_error: Option<String>,
}

impl From<&HaltState> for HaltStateView {
    fn from(state: &HaltState) -> Self {
        Self {
            halted: state.is_halted(),
            halted_at: state.halted_at().map(str::to_owned),
            halt_reason: state.reason().map(str::to_owned),
            halt_marker_error: match state {
                HaltState::Unreadable(detail) => Some(detail.clone()),
                _ => None,
            },
        }
    }
}

/// Writes the halt marker, then its audit row.
///
/// Returns `1` when nothing was halted, and also when the result of a completed
/// halt cannot be printed. `profile show` tells the two apart.
pub(super) fn run_halt(args: &HaltArgs) -> i32 {
    let format = args.output;
    let name = args.profile_name();
    let profile = match load_profile_reconciled(&ResolvedProfileName::from_flag(name)) {
        Ok(profile) => profile,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            print_error(&profile_access_envelope(&e), format);
            return 1;
        }
    };
    if let Some(reason) = &args.reason
        && let Err(refusal) = reason_refusal(reason)
    {
        print_error(&refusal, format);
        return 1;
    }
    let data_root = match data_root() {
        Ok(root) => root,
        Err(error) => {
            print_error(&Envelope::err(&error), format);
            return 1;
        }
    };
    let marker = match HaltMarker::now(args.reason.clone()) {
        Ok(marker) => marker,
        Err(error) => {
            print_error(&Envelope::err(&marker_io_error(&error)), format);
            return 1;
        }
    };
    if let Err(error) = halt::write_halt(&data_root, name, &marker) {
        print_error(&Envelope::err(&marker_io_error(&error)), format);
        return 1;
    }
    tracing::warn!(profile = %name, "profile halted; agent actions refuse until resumed");

    let entry = AuditEntry::new_profile_halted(
        name,
        marker.halted_at.clone(),
        marker.reason.as_deref(),
        Uuid::new_v4().to_string(),
    );
    let audit_row = match operator_row_sink(&profile, name)
        .and_then(|sink| append_operator_row(&sink, name, entry))
    {
        Ok(outcome) => outcome.into(),
        Err(error) => {
            tracing::warn!(
                profile = %name,
                code = error.code(),
                error = %error,
                "profile halt: the halt is in effect; its audit row was NOT written"
            );
            AuditRowOutcome::NotWritten
        }
    };

    print_success(
        &mut std::io::stdout(),
        HaltCommandData {
            profile: name.to_owned(),
            halted: true,
            halted_at: Some(marker.halted_at),
            reason: marker.reason,
            was_halted: None,
            audit_row,
        },
        format,
        |data| Ok(render_table(data)),
    )
}

/// Records the resume, then removes the halt marker.
///
/// Every refusal leaves an existing marker in place. `1` also comes back when
/// the result of a completed resume cannot be printed. A second run is safe:
/// without a marker it only records another row.
pub(super) fn run_resume(args: &ResumeArgs) -> i32 {
    let format = args.output;
    let name = args.profile_name();
    let profile = match load_profile_reconciled(&ResolvedProfileName::from_flag(name)) {
        Ok(profile) => profile,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            print_error(&profile_access_envelope(&e), format);
            return 1;
        }
    };
    let data_root = match data_root() {
        Ok(root) => root,
        Err(error) => {
            print_error(&Envelope::err(&error), format);
            return 1;
        }
    };
    let was_halted = match halt::read_halt(&data_root, name) {
        Ok(marker) => marker.is_some(),
        Err(error) => {
            let refusal = WalletError::Validation(ValidationError::ProfileHaltUnreadable {
                profile: name.to_owned(),
                detail: error.to_string(),
            });
            print_error(&Envelope::err(&refusal), format);
            return 1;
        }
    };
    let entry = AuditEntry::new_profile_resumed(name, was_halted, Uuid::new_v4().to_string());
    let recorded =
        operator_row_sink(&profile, name).and_then(|sink| append_operator_row(&sink, name, entry));
    if !was_halted {
        let audit_row = match recorded {
            Ok(outcome) => outcome.into(),
            Err(error) => {
                tracing::warn!(
                    profile = %name,
                    code = error.code(),
                    error = %error,
                    "profile resume: the profile is not halted; its audit row was NOT written"
                );
                AuditRowOutcome::NotWritten
            }
        };
        return print_resumed(name, false, audit_row, format);
    }

    // The row is committed while the marker still stops every agent action.
    let audit_row = match recorded {
        Ok(outcome) => outcome.into(),
        Err(error) => {
            tracing::warn!(
                profile = %name,
                code = error.code(),
                error = %error,
                "profile resume: the audit row cannot be recorded; the halt stays in place"
            );
            print_error(&Envelope::err(&error), format);
            return 1;
        }
    };
    if let Err(error) = halt::clear_halt(&data_root, name) {
        tracing::error!(
            profile = %name,
            error = %error,
            "profile resume: the row is recorded and the halt marker cannot be removed; the profile stays halted"
        );
        print_error(&Envelope::err(&marker_removal_error(name, &error)), format);
        return 1;
    }
    tracing::warn!(profile = %name, "profile resumed; agent actions are no longer refused");
    print_resumed(name, true, audit_row, format)
}

/// Builds the refusal for a marker that stays after the resume row was written.
/// The row then records an attempt, and the marker decides the state.
fn marker_removal_error(name: &str, error: &HaltError) -> WalletError {
    match marker_io_error(error) {
        WalletError::Io {
            source_kind,
            message,
        } => WalletError::Io {
            source_kind,
            message: format!(
                "{message}; the profile stays halted and the profile_resumed row records this attempt; \
                 fix the marker file or its directory, then run \"stellar-agent profile resume --profile {}\" again",
                shell_word(name)
            )
            .into(),
        },
        other => other,
    }
}

fn print_resumed(
    name: &str,
    was_halted: bool,
    audit_row: AuditRowOutcome,
    format: OutputFormat,
) -> i32 {
    print_success(
        &mut std::io::stdout(),
        HaltCommandData {
            profile: name.to_owned(),
            halted: false,
            halted_at: None,
            reason: None,
            was_halted: Some(was_halted),
            audit_row,
        },
        format,
        |data| Ok(render_table(data)),
    )
}

/// Opens the way to record an operator row: the audit writer, or the outbox
/// when an MCP server holds the log.
fn operator_row_sink(profile: &Profile, name: &str) -> Result<OperatorRowSink, WalletError> {
    init_platform_keyring_store()?;
    acquire_operator_row_sink(profile, name, WriterHold::Process)
}

fn data_root() -> Result<std::path::PathBuf, WalletError> {
    canonical_data_root().map_err(|_| marker_io_error(&HaltError::NoDataRoot))
}

fn reason_refusal(reason: &str) -> Result<(), Envelope<()>> {
    validate_nonblank_reason(reason)?;
    validate_halt_reason(reason).map_err(|error| {
        Envelope::<()>::err_raw(
            "validation.reason_invalid",
            format!("--reason {}", error.detail()),
        )
    })
}

fn marker_io_error(error: &HaltError) -> WalletError {
    match error {
        HaltError::InvalidName { reason } => {
            WalletError::Validation(ValidationError::ConfigInvalid {
                component: "profile",
                reason: format!("the profile name is not a valid profile name: {reason}"),
            })
        }
        other => WalletError::Io {
            source_kind: IoSource::HaltMarker,
            message: other.to_string().into(),
        },
    }
}

fn render_table(data: &HaltCommandData) -> String {
    let mut rows = vec![
        ("profile", sanitize_for_table(&data.profile)),
        ("halted", data.halted.to_string()),
    ];
    if let Some(halted_at) = &data.halted_at {
        rows.push(("halted_at", sanitize_for_table(halted_at)));
    }
    if let Some(reason) = &data.reason {
        rows.push(("reason", sanitize_for_table(reason)));
    }
    if let Some(was_halted) = data.was_halted {
        rows.push(("was_halted", was_halted.to_string()));
    }
    rows.push(("audit_row", data.audit_row.label().to_owned()));
    rows.iter()
        .map(|(key, value)| format!("{key:<10}  {value}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Reads the halt state for display. `name` is the requested name, not one from
/// the loaded profile.
pub(super) fn halt_state_view(name: &str) -> HaltStateView {
    HaltStateView::from(&halt::halt_state(name))
}

#[cfg(test)]
fn halt_state_view_in(data_root: &std::path::Path, name: &str) -> HaltStateView {
    HaltStateView::from(&halt::halt_state_in(data_root, name))
}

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

    use super::*;

    #[derive(Debug, Parser)]
    struct WrapHalt {
        #[command(flatten)]
        args: HaltArgs,
    }

    #[derive(Debug, Parser)]
    struct WrapResume {
        #[command(flatten)]
        args: ResumeArgs,
    }

    #[test]
    fn halt_accepts_the_flag_and_the_positional_form() {
        let w = WrapHalt::try_parse_from(["prog", "--profile", "acme", "--reason", "r"]).unwrap();
        assert_eq!(w.args.profile_name(), "acme");
        assert_eq!(w.args.reason.as_deref(), Some("r"));
        let w = WrapHalt::try_parse_from(["prog", "acme"]).unwrap();
        assert_eq!(w.args.profile_name(), "acme");
        assert!(w.args.reason.is_none());
        let err = WrapHalt::try_parse_from(["prog"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        let err = WrapHalt::try_parse_from(["prog", "a", "--profile", "b"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn resume_accepts_the_flag_and_the_positional_form() {
        let w = WrapResume::try_parse_from(["prog", "--profile", "acme"]).unwrap();
        assert_eq!(w.args.profile_name(), "acme");
        let w = WrapResume::try_parse_from(["prog", "acme", "--output", "table"]).unwrap();
        assert_eq!(w.args.output, OutputFormat::Table);
        let err = WrapResume::try_parse_from(["prog"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn invalid_reasons_are_refused_with_their_codes() {
        let empty = reason_refusal("  ").unwrap_err();
        assert_eq!(empty.error.unwrap().code, "validation.reason_empty");
        for reason in ["x".repeat(129), "a\u{1b}[31mb".to_owned()] {
            let refused = reason_refusal(&reason).unwrap_err();
            assert_eq!(refused.error.unwrap().code, "validation.reason_invalid");
        }
        reason_refusal("incident").unwrap();
    }

    #[test]
    fn the_table_lists_the_state() {
        let table = render_table(&HaltCommandData {
            profile: "alice".to_owned(),
            halted: true,
            halted_at: Some("2026-10-31T12:00:00Z".to_owned()),
            reason: Some("incident".to_owned()),
            was_halted: None,
            audit_row: AuditRowOutcome::Queued,
        });
        assert_eq!(
            table,
            "profile     alice\nhalted      true\nhalted_at   2026-10-31T12:00:00Z\n\
             reason      incident\naudit_row   queued"
        );
        let table = render_table(&HaltCommandData {
            profile: "alice".to_owned(),
            halted: false,
            halted_at: None,
            reason: None,
            was_halted: Some(false),
            audit_row: AuditRowOutcome::NotWritten,
        });
        assert_eq!(
            table,
            "profile     alice\nhalted      false\nwas_halted  false\naudit_row   not_written"
        );
    }

    #[test]
    fn the_show_view_reports_each_state() {
        let root = tempfile::tempdir().unwrap();
        let view = halt_state_view_in(root.path(), "alice");
        assert!(!view.halted);
        assert!(view.halted_at.is_none() && view.halt_marker_error.is_none());

        let marker =
            HaltMarker::new("2026-10-31T12:00:00Z".to_owned(), Some("r".to_owned())).unwrap();
        halt::write_halt(root.path(), "alice", &marker).unwrap();
        let view = halt_state_view_in(root.path(), "alice");
        assert!(view.halted);
        assert_eq!(view.halted_at.as_deref(), Some("2026-10-31T12:00:00Z"));
        assert_eq!(view.halt_reason.as_deref(), Some("r"));

        halt::clear_halt(root.path(), "alice").unwrap();
        std::fs::create_dir_all(halt::halt_path(root.path(), "alice").unwrap()).unwrap();
        let view = halt_state_view_in(root.path(), "alice");
        assert!(view.halted, "an unreadable marker reads as halted");
        assert!(view.halt_marker_error.is_some());
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["halted"], true);
        assert!(json["halted_at"].is_null());
    }

    #[test]
    fn a_marker_that_stays_names_a_quoted_resume_command() {
        use stellar_agent_test_support::command_text::{
            NAME_TO_QUOTE, assert_commands_quote_the_name,
        };
        let error = marker_removal_error(
            NAME_TO_QUOTE,
            &HaltError::Io {
                path: "marker".into(),
                source: std::io::ErrorKind::PermissionDenied.into(),
            },
        );
        assert_commands_quote_the_name(&error.to_string());
    }
}
