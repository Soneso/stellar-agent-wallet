//! `stellar-agent profile migrate <name>`: migrate a profile to the current schema version.
//!
//! Reads the named profile, applies any pending schema migrations atomically
//! (temp-file + rename), and prints the outcome as a JSON envelope.
//!
//! If the profile is already at the current version, the command succeeds
//! without modifying the file.
//!
//! # Atomicity
//!
//! The migration writes to a temporary file in the same directory as the
//! profile, then atomically renames it to the profile path.  A failure during
//! migration leaves the original file in place.
//!
//! **NFS/SMB/FUSE caveat:** `rename(2)` is atomic on single-host POSIX
//! filesystems.  Networked filesystem mounts may have weaker rename semantics.
//! See `docs/profiles.md#migration-and-key-rotation` for operator guidance.
//!
//! # Output
//!
//! On no-op (already current):
//!
//! ```json
//! {"ok":true,"data":{"status":"no_op","version":1},"request_id":"..."}
//! ```
//!
//! On successful migration:
//!
//! ```json
//! {"ok":true,"data":{"status":"migrated","from_version":1,"to_version":2,"path":"..."},"request_id":"..."}
//! ```
//!
//! On error:
//!
//! ```json
//! {"ok":false,"error":{"code":"...","message":"..."},"request_id":"..."}
//! ```
//!
//! # Errors
//!
//! Returns exit code `1` on any migration failure. A profile that cannot be
//! loaded for migration reports the loader's validation code. A missing file
//! reports `validation.profile_not_found`, and a mainnet file without
//! `rpc_url` reports `validation.mainnet_rpc_url_required`. An endpoint URL
//! that breaks the endpoint rule, or any other unreadable file, reports
//! `validation.config_invalid`. Nothing is written on a refusal.

use clap::{ArgGroup, Args};
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{InternalError, WalletError};
use stellar_agent_core::profile::loader::default_profile_dir;
use stellar_agent_core::profile::migrate::{MigrateError, MigrateOutcome, migrate};

use super::profile_target;
use crate::common::render;

/// Arguments for `stellar-agent profile migrate`.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct MigrateArgs {
    /// Profile name to migrate, positional form.
    ///
    /// Exactly one of this positional `NAME` or the `--profile <NAME>` flag is
    /// required; supplying both, or neither, is a usage error.
    #[arg(value_name = "NAME")]
    name: Option<String>,

    /// Profile name to migrate, flag form; an alternative to the positional
    /// `NAME`.
    ///
    /// Exactly one of the positional `NAME` or this `--profile <NAME>` flag is
    /// required; supplying both, or neither, is a usage error.
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,
}

impl MigrateArgs {
    /// Returns the resolved profile name.
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

/// JSON payload returned by the migrate command on success.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[non_exhaustive]
enum MigrateResult {
    /// The profile was already at the current version; no file was written.
    NoOp {
        /// The current (already-latest) version.
        version: u32,
    },
    /// The profile was migrated from `from_version` to `to_version`.
    Migrated {
        /// The version before migration.
        from_version: u32,
        /// The version after migration.
        to_version: u32,
        /// The path of the migrated profile file.
        path: String,
    },
}

/// Runs `stellar-agent profile migrate <name>`.
///
/// Returns `0` on success, `1` on error.
///
/// # Panics
///
/// Never panics.
pub(super) fn run(args: &MigrateArgs) -> i32 {
    let profile_dir = match default_profile_dir() {
        Ok(d) => d,
        Err(err) => {
            let wallet_err = WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("could not determine profile directory: {err}"),
            });
            render::render_json(&Envelope::err(&wallet_err));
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
        // `#[non_exhaustive]` on MigrateOutcome requires a wildcard arm.
        // No other variants exist currently; this is a forward-compat guard.
        Ok(_) => {
            render::render_json(&Envelope::ok(MigrateResult::NoOp { version: 1 }));
            0
        }
        Err(error) => {
            render::render_json(&Envelope::err(&migration_error(error)));
            1
        }
    }
}

fn migration_error(error: MigrateError) -> WalletError {
    let source = match error {
        MigrateError::Load { source } => *source,
        MigrateError::Save {
            source: stellar_agent_core::profile::loader::ProfileSaveError::DeletionPending(source),
        } => source,
        error => {
            return WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("migration failed: {error}"),
            });
        }
    };
    WalletError::Validation(source.to_validation_error())
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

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
    fn pending_deletion_during_migration_save_keeps_its_code() {
        let error = MigrateError::Save {
            source: stellar_agent_core::profile::loader::ProfileSaveError::DeletionPending(
                stellar_agent_core::profile::loader::ProfileLoadError::DeletionPending {
                    record: "pending.delete.json".into(),
                },
            ),
        };
        let mut out = Vec::new();
        assert_eq!(
            render::write_envelope(&mut out, &Envelope::<()>::err(&migration_error(error)), 1),
            1
        );
        assert_eq!(
            render::single_json_document(&out)["error"]["code"],
            "profile.deletion_pending"
        );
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
