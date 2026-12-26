//! `profile show`: prints the settings that a profile resolves to, with the
//! environment overrides applied, and its halt state.
//!
//! URLs are printed as scheme, host and port only, because a path or a query
//! can hold a provider key.
//! [`Profile::redacted`](stellar_agent_core::profile::schema::Profile::redacted)
//! does this.

use clap::{ArgGroup, Args};
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::schema::RedactedProfile;

use super::profile_target;
use crate::common::help;
use crate::common::render;

#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct ShowArgs {
    #[arg(value_name = "NAME", help = help::PROFILE_NAME)]
    name: Option<String>,

    #[arg(long, value_name = "NAME", help = help::PROFILE_INSTEAD_OF_NAME)]
    profile: Option<String>,
}

impl ShowArgs {
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

#[derive(Debug, Serialize)]
struct ShowData {
    #[serde(flatten)]
    profile: RedactedProfile,
    #[serde(flatten)]
    halt: super::halt::HaltStateView,
}

pub(super) fn run(args: &ShowArgs) -> i32 {
    // RECONCILIATION-EXEMPT, and the only exemption in this crate.
    //
    // The other commands refuse a profile whose `policy_owner_key_id.service`
    // names a different profile. The operator needs this output to repair that
    // field, so a refusal here would leave no way to inspect the mismatch.
    //
    // The exemption is safe because `show` performs no keyed operation: it
    // opens no store, writes nothing, and derives no per-profile path from the
    // loaded contents. The halt marker is located by the requested name.
    //
    // `crates/stellar-agent-cli/tests/cli/profile_reconciliation_discipline.rs`
    // pins this file as the sole allowlist entry.
    match loader::load(args.profile_name(), None) {
        Ok(profile) => {
            render::render_json(&Envelope::ok(ShowData {
                profile: profile.redacted(),
                halt: super::halt::halt_state_view(args.profile_name()),
            }));
            0
        }
        Err(err) => {
            let wallet_err = WalletError::Validation(err.to_validation_error());
            render::render_json(&Envelope::err(&wallet_err));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use clap::Parser;
    use clap::error::ErrorKind;
    use stellar_agent_core::profile::schema::Profile;

    use super::*;

    /// Local flatten wrapper so the `ShowArgs` clap contract can be parsed in
    /// isolation from the full command tree.
    #[derive(Debug, Parser)]
    struct Wrap {
        #[command(flatten)]
        args: ShowArgs,
    }

    #[test]
    #[serial_test::serial]
    fn show_not_found_returns_exit_1() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = ShowArgs {
            name: Some("__nonexistent_profile_for_tests__".to_owned()),
            profile: None,
        };
        let code = run(&args);
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }

    /// Accepts a positional profile name or `--profile`, and rejects both or neither.
    #[test]
    fn profile_selector_accepts_positional_or_flag_and_rejects_conflict_or_missing() {
        let cases: [(&str, &[&str], Result<&str, ErrorKind>); 4] = [
            ("positional_name", &["prog", "acme"], Ok("acme")),
            ("profile_flag", &["prog", "--profile", "acme"], Ok("acme")),
            (
                "both_positional_and_flag",
                &["prog", "acme", "--profile", "other"],
                Err(ErrorKind::ArgumentConflict),
            ),
            (
                "neither_positional_nor_flag",
                &["prog"],
                Err(ErrorKind::MissingRequiredArgument),
            ),
        ];

        for (name, argv, expected) in cases {
            let parsed = Wrap::try_parse_from(argv);
            match expected {
                Ok(want) => {
                    assert!(parsed.is_ok(), "case {name}: parse failed: {parsed:?}");
                    if let Ok(w) = parsed {
                        assert_eq!(w.args.profile_name(), want, "case {name}");
                    }
                }
                Err(want_kind) => {
                    assert!(
                        parsed.is_err(),
                        "case {name}: expected {want_kind:?}: {parsed:?}"
                    );
                    if let Err(err) = parsed {
                        assert_eq!(err.kind(), want_kind, "case {name}");
                    }
                }
            }
        }
    }

    #[test]
    fn profile_serde_shows_no_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .audit_log_path(dir.path().join("audit.log"))
            .build();
        let json = serde_json::to_string(&profile).unwrap();
        // Ensure the JSON does not contain anything that looks like a secret.
        // mcp_signer_default / mcp_nonce_key_alias expose service+account (opaque refs).
        assert!(json.contains("\"mcp_signer_default\""));
        assert!(json.contains("\"mcp_nonce_key_alias\""));
        // Verify only service+account appear, not any secret payload.
        assert!(json.contains("\"service\""));
        assert!(json.contains("\"account\""));
        // No raw key bytes (they wouldn't be here, but assert for documentation).
        assert!(!json.contains("seed"));
        assert!(!json.contains("secret"));
    }
}
