//! Audited MPP recovery that carries authenticated replay history.

use clap::{ArgGroup, Args};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::profile::ResolvedProfileName;
use stellar_agent_mpp::{MppAuthorizationStore, MppStateReset};

use super::{key_ops::validate_nonblank_reason, profile_target};
use crate::common::{
    profile_access::{load_profile_reconciled, profile_access_envelope},
    render,
};

/// Arguments for `stellar-agent profile reset-mpp-state`.
#[derive(Debug, Args)]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct ResetMppStateArgs {
    /// Profile name; supply either NAME or --profile NAME.
    #[arg(value_name = "NAME")]
    name: Option<String>,
    /// Profile name; an alternative to the positional NAME.
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,
    /// Operator reason recorded in the audit row.
    #[arg(long, value_name = "REASON")]
    reason: String,
    /// Acknowledges closing unclaimed charges and discarding unauthenticated history.
    #[arg(
        long,
        required = true,
        help = "Keep the records of the MPP snapshot on disk when it authenticates and close charges not yet committed. A state file rolled back before the reset loses the records written after that snapshot; the result reports a carry the generation counter proves stale. When no snapshot authenticates, every replay marker is discarded, and a charge settled before the reset loses its settled status."
    )]
    acknowledge: bool,
}

impl ResetMppStateArgs {
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

pub(super) fn run(args: &ResetMppStateArgs) -> i32 {
    if let Err(envelope) = validate_nonblank_reason(&args.reason) {
        render::render_json(&envelope);
        return 1;
    }

    let profile_name = args.profile_name();
    let profile = match load_profile_reconciled(&ResolvedProfileName::from_flag(profile_name)) {
        Ok(profile) => profile,
        Err(error) => {
            render::render_json(&profile_access_envelope(&error));
            return 1;
        }
    };
    let now_ms = match stellar_agent_network::clock::now_ms() {
        Ok(now) => now,
        Err(error) => {
            render::render_json(&Envelope::err(&error));
            return 1;
        }
    };
    if let Err(error) = stellar_agent_network::keyring::init_platform_keyring_store() {
        render::render_json(&Envelope::err(&error));
        return 1;
    }
    match MppAuthorizationStore::reset_for_profile(
        profile_name,
        &profile,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
        &args.reason,
        (now_ms / 1_000).cast_signed(),
    ) {
        Ok(outcome) => {
            render::render_json(&Envelope::ok(serde_json::json!({
                "profile": profile_name,
                "reset": true,
                "discarded_generation": outcome.discarded_generation,
                "carried_records": outcome.carried_records,
                "carried_generation": outcome.carried_generation,
                "stale_carry": outcome.stale_carry.is_some(),
                "warnings": stale_carry_warning(&outcome).into_iter().collect::<Vec<_>>(),
                "reason": args.reason,
            })));
            0
        }
        Err(error) => {
            render::render_json(&Envelope::<()>::err_raw(error.code(), error.message()));
            1
        }
    }
}

/// The one-line warning for a carried snapshot the committed counter proves
/// stale.
fn stale_carry_warning(outcome: &MppStateReset) -> Option<String> {
    let stale = outcome.stale_carry?;
    Some(format!(
        "carried MPP snapshot generation {} is older than committed generation {}; records written after it are lost",
        stale.carried_generation, stale.committed_generation
    ))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test fixtures use expect for concise setup"
    )]

    use super::*;

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn reset_writes_nothing_when_the_clock_cannot_be_read() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let name = "reset-clock";
        let profile = crate::commands::mpp::tests::stage_profile(
            name,
            "account",
            home.path(),
            "http://127.0.0.1:1",
        );
        stellar_agent_core::profile::loader::save(name, &profile).expect("save profile");
        let args = ResetMppStateArgs {
            name: Some(name.to_owned()),
            profile: None,
            reason: "recovery".to_owned(),
            acknowledge: true,
        };
        render::take_rendered_for_test();
        let clock = stellar_agent_network::clock::set_clock_error_for_test();
        assert_eq!(run(&args), 1);
        assert_eq!(
            render::take_rendered_for_test()[0]["error"]["code"],
            "wallet.clock_error"
        );
        assert!(!profile.audit_log_path.exists());
        assert!(!home.path().join("mpp").exists());
        drop(clock);
        assert_eq!(run(&args), 0, "only the clock stopped the command");
        assert!(profile.audit_log_path.exists());
    }
}
