//! The MCP server of the `stellar-agent` executable.
//!
//! [`entry`] starts the process, [`transport`] builds and serves the server
//! over stdio, and [`server`] holds the server and its admission checks.

#![deny(unsafe_code)]
#![warn(missing_docs)]

/// Longest JSON-RPC line the server reads from its client, in bytes (1 MiB).
///
/// The `rmcp` codec has no limit by default, so a client could make the
/// server buffer one line without end.
pub const STELLAR_AGENT_MCP_MAX_LINE_BYTES: usize = 1024 * 1024;

/// The tool registry's iterator, for a test that walks the linked tools.
#[cfg(feature = "test-helpers")]
pub use inventory;

/// Process startup, argument parsing and shutdown.
pub mod entry;

/// The MCP server, its construction and its write admission.
pub mod server;

/// Bounded stdio transport, server startup and shutdown.
pub mod transport;

pub mod policy_adapter;

pub(crate) mod sequence_floor;

pub(crate) mod tools;
