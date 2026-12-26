//! `profile list`: names the profile files in the profile directory, sorted.
//!
//! The files are not opened, so a listed profile can still fail to load. A
//! missing directory gives an empty list. A directory that cannot be read in
//! full is an error, because a short list would hide a profile.

use clap::Args;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::loader;

use crate::common::render;

#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct ListArgs;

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
