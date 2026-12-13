//! `toolsets list` subcommand.
//!
//! Canonical scriptable enumeration of installed toolsets and their declared
//! actions.  Emits JSON (not parsed from `--help`).
//!
//! Only toolsets whose install record verifies under the installation's
//! toolset pin key are listed; a record that does not verify is skipped with
//! a warning, and without a pin key the list is empty.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_toolsets_runtime::{
    ToolsetListEntry, list_pinned_toolsets, resolve_toolsets_root,
};

use crate::common::render::render_json;

/// Arguments for `toolsets list`.
#[derive(Debug, Args)]
pub struct ToolsetListArgs {
    /// Override the toolsets root directory (default: OS-conventional toolsets dir).
    #[arg(long, value_name = "PATH")]
    pub toolsets_dir: Option<std::path::PathBuf>,
}

/// JSON success payload for `toolsets list`, carried under the envelope `data` field.
#[derive(Debug, Serialize)]
struct ListSuccess {
    /// Installed toolsets.
    toolsets: Vec<ToolsetListEntry>,
}

/// Runs the `toolsets list` subcommand.
///
/// # Exit codes
///
/// - `0` on success (prints the standard `{ ok: true, data: {...}, request_id }`
///   envelope to stdout, `data.toolsets` carrying the installed-toolset entries).
/// - `1` on any error (prints `{ ok: false, error: { code, message }, request_id }`),
///   including a keyring failure other than an absent pin key.
pub async fn run(args: &ToolsetListArgs) -> i32 {
    let toolsets_root = match resolve_toolsets_root(args.toolsets_dir.as_deref()) {
        Ok(root) => root,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(
                "toolsets.dir_resolve_failed",
                format!("cannot resolve toolsets dir: {e}"),
            ));
            return 1;
        }
    };

    let pin_key = match super::read_pin_key() {
        Ok(key) => key,
        Err(e) => {
            render_json(&Envelope::err(&e));
            return 1;
        }
    };

    match list_pinned_toolsets(&toolsets_root, pin_key.as_ref()) {
        Ok(toolsets) => {
            render_json(&Envelope::ok(ListSuccess { toolsets }));
            0
        }
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(
                "toolsets.list_failed",
                e.to_string(),
            ));
            1
        }
    }
}
