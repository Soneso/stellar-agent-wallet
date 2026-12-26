//! `stellar-agent profile list`: list known profile names.
//!
//! Reads the OS-conventional profile directory and prints a JSON envelope
//! containing an alphabetically sorted array of profile names.
//!
//! # Output
//!
//! On success: a JSON array of profile names, sorted alphabetically.
//!
//! ```json
//! {"ok":true,"data":["default","mainnet-ops"],"request_id":"..."}
//! ```
//!
//! On empty directory:
//!
//! ```json
//! {"ok":true,"data":[],"request_id":"..."}
//! ```
//!
//! # Errors
//!
//! Returns exit code `1` with `validation.config_invalid` when the state
//! directory cannot be determined, or when the profiles directory or one of its
//! entries cannot be read. A partial list is never printed.

use clap::Args;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::loader;

use crate::common::render;

/// Arguments for `stellar-agent profile list`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct ListArgs;

/// Runs `stellar-agent profile list`.
///
/// Returns `0` on success, `1` on error.
///
/// # Panics
///
/// Never panics.
pub(super) fn run(_args: &ListArgs) -> i32 {
    match loader::list_profiles() {
        Ok(names) => {
            render::render_json(&Envelope::ok(names));
            0
        }
        Err(err) => {
            render::render_json(&Envelope::err(&WalletError::Validation(
                err.to_validation_error(),
            )));
            1
        }
    }
}
