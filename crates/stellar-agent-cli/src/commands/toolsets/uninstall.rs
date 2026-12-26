//! `toolsets uninstall` subcommand.
//!
//! Uninstalls a previously-installed toolset by name.
//!
//! The uninstall runs under the toolsets directory lock and reads no install
//! record: a toolset is installed when its record file exists, and the
//! directory removed is the one named by the validated package name.  A
//! record that does not verify can therefore be removed, which is the way to
//! reinstall a toolset whose record is refused with
//! `toolset.pin_unverifiable`.

use std::path::PathBuf;

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_toolsets_install::{lock_toolsets, uninstall_toolset};
use stellar_agent_toolsets_runtime::resolve_toolsets_root;

use crate::common::help;
use crate::common::render::render_json;

/// Arguments for `toolsets uninstall`.
#[derive(Debug, Args)]
pub(super) struct ToolsetUninstallArgs {
    #[arg(value_name = "PACKAGE", help = help::TOOLSET_NAME)]
    package: String,

    #[arg(long, value_name = "PATH", help = help::TOOLSETS_DIR)]
    toolsets_dir: Option<PathBuf>,
}

/// JSON success payload for `toolsets uninstall`, carried under the envelope
/// `data` field.
#[derive(Debug, Serialize)]
struct UninstallSuccess {
    package: String,
}

/// Runs the `toolsets uninstall` subcommand.
///
/// # Exit codes
///
/// - `0` on success (`{ ok: true, data: { package }, request_id }`).
/// - `1` on any error (`{ ok: false, error: { code, message }, request_id }`).
pub(super) async fn run(args: &ToolsetUninstallArgs) -> i32 {
    match run_inner(args) {
        Ok(result) => {
            render_json(&Envelope::ok(result));
            0
        }
        Err((code, message)) => {
            render_json(&Envelope::<()>::err_raw(code, message));
            1
        }
    }
}

fn run_inner(args: &ToolsetUninstallArgs) -> Result<UninstallSuccess, (&'static str, String)> {
    let toolsets_root = resolve_toolsets_root(args.toolsets_dir.as_deref())
        .map_err(|e| ("toolsets.dir_resolve_failed", e.to_string()))?;

    let lock =
        lock_toolsets(&toolsets_root).map_err(|e| ("toolsets.uninstall_failed", e.to_string()))?;
    uninstall_toolset(&args.package, &toolsets_root, &lock)
        .map_err(|e| ("toolsets.uninstall_failed", e.to_string()))?;

    Ok(UninstallSuccess {
        package: args.package.clone(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use tempfile::TempDir;

    use super::*;

    /// Uninstalling a package that was never installed is a business refusal
    /// carrying the dotted `toolsets.uninstall_failed` code (never a bare
    /// string or a `{status:"error"}` shape).
    #[test]
    fn uninstall_missing_package_returns_typed_error_code() {
        let tmp = TempDir::new().unwrap();
        let args = ToolsetUninstallArgs {
            package: "never-installed".to_owned(),
            toolsets_dir: Some(tmp.path().to_path_buf()),
        };

        let (code, _message) =
            run_inner(&args).expect_err("uninstalling an absent package must fail");
        assert_eq!(code, "toolsets.uninstall_failed");
    }

    /// An uninstall accepts a linked toolsets folder, which an install refuses.
    #[cfg(unix)]
    #[test]
    fn uninstall_works_through_a_linked_toolsets_folder() {
        const PACKAGE: &str = "linked-toolset";
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        let linked = tmp.path().join("toolsets");
        stellar_agent_toolsets_install::write_toolset_for_test(
            &target,
            PACKAGE,
            &[],
            &[],
            "2026-06-02T00:00:00Z",
            "00000000000000000000000000000001",
            &stellar_agent_toolsets_install::PinKey::from_bytes(zeroize::Zeroizing::new([7; 32])),
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, &linked).unwrap();
        let args = ToolsetUninstallArgs {
            package: PACKAGE.to_owned(),
            toolsets_dir: Some(linked),
        };

        assert_eq!(run_inner(&args).unwrap().package, PACKAGE);
        assert!(!target.join(PACKAGE).exists());
    }
}
