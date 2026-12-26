//! `toolsets run`: checks whether a toolset may use an action. It runs no tool.
//!
//! The capabilities come from the install record, which must verify under the pin key. Otherwise
//! the check refuses with `toolset.pin_unverifiable`. The MCP tool `stellar_toolset_invoke` runs
//! the action, and the policy of the routed tool still applies there.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_toolsets_runtime::{resolve_toolset_and_check, resolve_toolsets_root};

use crate::common::help;
use crate::common::render::render_json;

#[derive(Debug, Args)]
pub(super) struct ToolsetRunArgs {
    #[arg(value_name = "TOOLSET-NAME", help = help::TOOLSET_NAME)]
    name: String,

    /// Action to check, for example `stellar_balances`.
    #[arg(value_name = "ACTION")]
    action: String,

    #[arg(long, value_name = "PATH", help = help::TOOLSETS_DIR)]
    toolsets_dir: Option<std::path::PathBuf>,
}

#[derive(Debug, Serialize)]
struct RunResult {
    toolset: String,
    action: String,
    routed_to: String,
    /// Says that nothing ran, so that `ok: true` is not read as a finished action.
    note: &'static str,
}

/// Runs `toolsets run` and returns the exit code. The `toolset.*` codes are those of the MCP tool
/// `stellar_toolset_invoke`.
pub(super) async fn run(args: &ToolsetRunArgs) -> i32 {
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

    match resolve_toolset_and_check(&args.name, &args.action, &toolsets_root, pin_key.as_ref()) {
        Ok((tool_name, _pin)) => {
            let result = RunResult {
                toolset: args.name.clone(),
                action: args.action.clone(),
                routed_to: tool_name.to_owned(),
                note: "enforcement passed; CLI execution not wired — use the MCP surface (stellar_toolset_invoke) for actual execution",
            };
            render_json(&Envelope::ok(result));
            0
        }
        Err(e) => {
            use stellar_agent_toolsets_runtime::ToolsetRuntimeError;
            let code = match &e {
                ToolsetRuntimeError::ToolsetNotInstalled => "toolset.not_installed",
                ToolsetRuntimeError::UnknownToolsetAction => "toolset.unknown_action",
                ToolsetRuntimeError::CapabilityNotDeclared { .. } => {
                    "toolset.capability_not_declared"
                }
                ToolsetRuntimeError::ToolNotAllowed { .. } => "toolset.tool_not_allowed",
                ToolsetRuntimeError::PinUnverifiable { .. } => "toolset.pin_unverifiable",
                ToolsetRuntimeError::ContentDigestMismatch { .. } => {
                    "toolset.content_digest_mismatch"
                }
                ToolsetRuntimeError::Io(_) => "toolset.io_error",
                _ => "toolset.error",
            };
            render_json(&Envelope::<()>::err_raw(code, e.to_string()));
            1
        }
    }
}
