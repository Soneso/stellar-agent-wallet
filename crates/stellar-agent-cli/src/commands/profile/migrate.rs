//! `profile migrate`: brings a version 1 profile file to version 2.
//!
//! [`migrate`] writes a temporary file beside the profile and renames it over
//! the original. On a network mount that rename can be weaker than on a local
//! disk, so back up the file first there. After a failed save the file can be
//! the old or the new one, because the flush of the directory follows the rename.

use clap::{ArgGroup, Args};
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{InternalError, ValidationError, WalletError};
use stellar_agent_core::profile::loader::{ProfileSaveError, default_profile_dir};
use stellar_agent_core::profile::migrate::{MigrateError, MigrateOutcome, migrate};

use super::profile_target;
use crate::common::help;
use crate::common::render;

#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct MigrateArgs {
    #[arg(value_name = "NAME", help = help::PROFILE_NAME)]
    name: Option<String>,

    #[arg(long, value_name = "NAME", help = help::PROFILE_INSTEAD_OF_NAME)]
    profile: Option<String>,
}

impl MigrateArgs {
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

/// The printed outcome. `NoOp` carries the version that the file already has,
/// `2` or `3`.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum MigrateResult {
    NoOp {
        version: u32,
    },
    Migrated {
        from_version: u32,
        to_version: u32,
        path: String,
    },
}

/// Runs the subcommand. A validation refusal leaves the profile file as it was.
pub(super) fn run(args: &MigrateArgs) -> i32 {
    let profile_dir = match default_profile_dir() {
        Ok(d) => d,
        Err(error) => {
            let source = ProfileSaveError::NoStateDir(error);
            render::render_json(&Envelope::err(&migration_error(&MigrateError::Save {
                source,
            })));
            return 1;
        }
    };

    match migrate(args.profile_name(), &profile_dir) {
        Ok(MigrateOutcome::NoOp { version }) => {
            render::render_json(&Envelope::ok(MigrateResult::NoOp { version }));
            0
        }
        Ok(MigrateOutcome::Migrated {
            from_version,
            to_version,
            path,
        }) => {
            render::render_json(&Envelope::ok(MigrateResult::Migrated {
                from_version,
                to_version,
                path: path.display().to_string(),
            }));
            0
        }
        Err(error) => {
            render::render_json(&Envelope::err(&migration_error(&error)));
            1
        }
    }
}

/// A refused load keeps the code that other profile commands report for the
/// same cause. [`ProfileSaveError::to_wallet_error`] decides the code of a failed
/// save.
fn migration_error(error: &MigrateError) -> WalletError {
    match error {
        MigrateError::Load { source } => WalletError::Validation(source.to_validation_error()),
        MigrateError::Save { source } => {
            source.to_wallet_error("migration failed to save the profile")
        }
        MigrateError::UnknownVersion | MigrateError::UnknownKeys { .. } => {
            WalletError::Validation(ValidationError::ConfigInvalid {
                component: "profile",
                reason: error.to_string(),
            })
        }
        _ => WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("migration failed: {error}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use clap::Parser;
    use clap::error::ErrorKind;

    use super::*;

    #[test]
    fn a_refused_migration_save_keeps_its_code() {
        use stellar_agent_core::profile::loader::ProfileLoadError;
        for (source, code) in [
            (
                ProfileSaveError::DeletionPending(ProfileLoadError::DeletionPending {
                    record: "pending.delete.json".into(),
                }),
                "profile.deletion_pending",
            ),
            (ProfileSaveError::Busy, "profile.busy"),
            (
                ProfileSaveError::InvalidName { reason: "r" },
                "validation.config_invalid",
            ),
        ] {
            let error = migration_error(&MigrateError::Save { source });
            let mut out = Vec::new();
            assert_eq!(
                render::write_envelope(&mut out, &Envelope::<()>::err(&error), 1),
                1
            );
            assert_eq!(render::single_json_document(&out)["error"]["code"], code);
        }
    }

    /// Local flatten wrapper so the `MigrateArgs` clap contract can be parsed
    /// in isolation from the full command tree.
    #[derive(Debug, Parser)]
    struct Wrap {
        #[command(flatten)]
        args: MigrateArgs,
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
}
