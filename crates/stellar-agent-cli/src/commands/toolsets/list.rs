//! `toolsets list`: shows the installed toolsets and their actions.
//!
//! A toolset whose install record does not verify under the pin key is skipped with a warning.
//! Without a pin key the list is empty.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_toolsets_runtime::{
    ToolsetListEntry, list_pinned_toolsets, resolve_toolsets_root,
};

use crate::common::help;
use crate::common::render::render_json;

#[derive(Debug, Args)]
pub(super) struct ToolsetListArgs {
    #[arg(long, value_name = "PATH", help = help::TOOLSETS_DIR)]
    toolsets_dir: Option<std::path::PathBuf>,
}

#[derive(Debug, Serialize)]
struct ListSuccess {
    toolsets: Vec<ToolsetListEntry>,
}

/// Runs `toolsets list` and returns the exit code. An absent pin key is no error, but any other
/// keyring failure is.
pub(super) async fn run(args: &ToolsetListArgs) -> i32 {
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
