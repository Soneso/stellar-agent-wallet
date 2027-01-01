//! Toolset format parsing and capability-manifest validation.
//!
//! [`parse_toolset`] turns a toolset directory's `TOOLSET.md` (agentskills
//! format) into a validated [`Toolset`] or a [`ToolsetFormatError`].
//! [`validate_toolset_tool_args`] guards the arguments of a tool call before
//! dispatch.
//!
//! `stellar-agent-toolsets-install` installs what this crate parses, and
//! `stellar-agent-toolsets-runtime` enforces the parsed capabilities.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod args_error;
pub mod capability;
pub mod error;
pub mod parse;
pub mod sanitise;
pub mod validate;

pub use args_error::ToolsetArgsError;
pub use capability::{Capability, CapabilitySet};
pub use error::ToolsetFormatError;
pub use parse::{Toolset, parse_toolset};
pub use sanitise::sanitise_display;
pub use validate::{
    ARGS_KEY_DENYLIST, TOOLSET_ARGS_MAX_DEPTH, TOOLSET_ARGS_MAX_NODES, validate_toolset_tool_args,
};

/// Public test-helper for parsing a capability value string into a
/// [`CapabilitySet`].
///
/// Only available under `#[cfg(any(test, feature = "test-helpers"))]`.
/// Sibling crates use this in tests to build `CapabilitySet` values without
/// depending on internal crate details.
#[cfg(any(test, feature = "test-helpers"))]
pub use capability::parse_capability_value_pub;
