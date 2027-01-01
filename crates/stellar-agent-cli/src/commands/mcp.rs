//! Help of `stellar-agent mcp`. The server itself starts before the CLI parses its arguments.

use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub(crate) struct McpArgs {
    #[command(subcommand)]
    command: Option<McpCommand>,
}

#[derive(Debug, Subcommand)]
enum McpCommand {
    /// Serve MCP over standard input and standard output.
    Serve {
        /// Profile to serve.
        #[arg(long)]
        profile: Option<String>,
    },
}
