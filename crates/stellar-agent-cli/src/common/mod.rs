//! Shared CLI-layer helpers used across all subcommands.
//!
//! # Modules
//!
//! - [`help`]: the help texts of the options that several subcommands share.
//! - [`network`]: `TargetNetwork` enum unifying the network selector across
//!   write subcommands.  Carries passphrase constants and implements
//!   `FromStr` / `Display` for clap.
//! - `private_open`: opens a bearer URL in the browser through a private
//!   redirect file, so no launcher argument ever carries the secret.
//! - [`profile_access`]: the profile-access choke point, the one place that
//!   decides whether a missing profile file may be replaced by the synthesised
//!   zero-config profile, keyed on the resolved name's provenance.
//! - [`render`]: `render_json` and `sanitize_for_table` output helpers
//!   shared by `pay` and `accounts create`.
//! - [`served_pages`]: the profile's `[served_pages]` block turned into the
//!   identity every operator-facing HTTP listener renders.
//! - [`signer_ceremony`]: `resolve_software_signer_from_env`, the single
//!   mlock-protected secret-env signer ceremony shared by every write
//!   subcommand that accepts a `--*-secret-env <VAR>` flag.
//! - `spending_preview`: the spending bounds `profile init` and
//!   `profile enable-mainnet` write to stderr before their first write.
//!
//! # Free helpers
//!
//! - [`display_available`]: whether a graphical display is available for a
//!   browser auto-launch, shared by every subcommand that offers one.
//! - `interrupted`: resolves when the operator interrupts a ceremony wait,
//!   shared by every subcommand that holds a browser handoff while it waits.
//! - `log_pair_refusal`: the `debug` record of a localhost ceremony that
//!   cannot hold both loopback addresses, shared by every such ceremony.
//!
//! # Re-exports
//!
//! - [`resolve_profile_name`]: resolve the effective profile name from an
//!   explicit CLI arg, `STELLAR_AGENT_PROFILE` env var, or `"default"`, with
//!   the provenance of the result.
//! - [`validate_path_component_ascii_safe`]: validates that a string is safe
//!   to use as a path component (no path traversal, no special characters).

#[cfg(test)]
pub(crate) mod approval_fixture;
pub(crate) mod business_entry;
#[cfg(test)]
mod capture_isolation;
#[cfg(test)]
mod checked_classic;
#[cfg(test)]
pub(crate) mod classic_rows;
pub(crate) mod consent;
pub(crate) mod help;
#[cfg(test)]
pub(crate) mod identity_fixture;
#[cfg(test)]
pub(crate) mod installation_key_fixture;
pub(crate) mod intent_summary;
pub(super) mod network;
#[cfg(all(test, feature = "mainnet-write"))]
mod operation_replay_tests;
#[cfg(test)]
#[allow(dead_code, reason = "shared across acceptance and process tests")]
pub(crate) mod payment_proof;
pub(crate) mod presence;
pub(crate) mod private_open;
pub(super) mod profile_access;
#[cfg(all(test, feature = "mainnet-write"))]
mod proof_row_status_tests;
#[cfg(all(test, feature = "mainnet-write"))]
pub(crate) mod protected_authority_tests;
pub(crate) mod protected_confirm;
pub(crate) mod protected_write;
#[cfg(all(test, feature = "mainnet-write"))]
pub(crate) mod protected_write_fixture;
#[cfg(test)]
pub(crate) mod refusal_fixture;
#[cfg(test)]
pub(crate) mod refusal_log_fixture;
#[cfg(test)]
pub(crate) mod remote_consent_fixture;
pub(super) mod render;
#[cfg(test)]
pub(crate) mod selection_fixture;
pub(super) mod served_pages;
pub(super) mod signer_ceremony;
pub(crate) mod spending_preview;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod tty;
#[cfg(test)]
pub(crate) mod unenforced_fixture;

/// Returns `true` when a graphical display is available for a browser launch.
///
/// On Linux, requires `DISPLAY` or `WAYLAND_DISPLAY`; a headless host must not
/// spawn a browser. Other platforms are assumed to have a display. A browser
/// that is spawned receives only a private redirect file's URL (see
/// `private_open`), never the one-time token.
///
/// Shared by every subcommand that offers to auto-launch a browser
/// (`approve serve`, `approve operator enroll --interactive`) so the
/// headless-detection rule cannot drift between them.
#[must_use]
pub(super) fn display_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Resolves once `signal` reports an operator interrupt (Ctrl-C).
///
/// A command races this against its ceremony wait, so an interrupt ends the
/// wait and the command still runs its shutdown and removes its browser
/// handoff file. When the interrupt listener cannot be installed, `signal`
/// returns an error and this never resolves: the wait continues to its own
/// end rather than being cut short.
pub(crate) async fn interrupted(signal: impl Future<Output = std::io::Result<()>>) {
    if let Err(error) = signal.await {
        tracing::debug!(
            error = %error,
            "interrupt listener unavailable; the wait continues without it"
        );
        std::future::pending::<()>().await;
    }
}

/// Builds the usage error a [`clap::builder::TypedValueParser`] returns when it
/// refuses a flag value.
///
/// The error is a `ValueValidation` refusal carrying `reason` and, when `arg`
/// has a long name, that name as `--<long>` in the `InvalidArg` context. The
/// caller composes `reason` and must not put the rejected value in it: the
/// usage-error envelope then never holds the value.
pub(crate) fn usage_refusal(
    reason: impl std::fmt::Display,
    arg: Option<&clap::Arg>,
) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let mut error = clap::Error::raw(ErrorKind::ValueValidation, reason);
    if let Some(long) = arg.and_then(clap::Arg::get_long) {
        error.insert(
            ContextKind::InvalidArg,
            ContextValue::String(format!("--{long}")),
        );
    }
    error
}

/// Records at `debug` why the localhost ceremony named `ceremony` cannot
/// hold both loopback addresses: the family whose bind failed, or `both`
/// when no port could be held on the two together, and the error kind.
///
/// The caller reports its own refusal code; this only adds the detail the
/// code does not carry.
pub(crate) fn log_pair_refusal(
    ceremony: &'static str,
    pair: &stellar_agent_loopback_http::PairBindError,
) {
    tracing::debug!(
        ceremony,
        family = pair
            .family()
            .map_or("both", stellar_agent_loopback_http::LoopbackFamily::as_str),
        kind = ?pair.kind(),
        "the ceremony cannot hold both loopback addresses"
    );
}

/// Profile-name resolution and path-component validation, re-exported from
/// `stellar-agent-core` so the CLI and the MCP server cannot drift apart on
/// either rule.
///
/// [`resolve_profile_name`] returns the name together with its provenance;
/// CLI call sites that treat every profile name alike take `.name`. Sites
/// that decide whether a missing profile file may be synthesised take the
/// whole [`ResolvedProfileName`] (see [`profile_access`]).
pub use stellar_agent_core::profile::name::{
    ResolvedProfileName, resolve_profile_name, validate_path_component_ascii_safe,
};

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use std::time::Duration;

    use clap::error::{ContextKind, ContextValue, ErrorKind};

    use super::{interrupted, usage_refusal};

    /// A named flag puts `--<long>` in the `InvalidArg` context and the reason
    /// in the message.
    #[test]
    fn usage_refusal_names_the_flag_and_carries_the_reason() {
        let arg = clap::Arg::new("endpoint").long("rpc-url");
        let error = usage_refusal("`--rpc-url`: bad", Some(&arg));
        assert_eq!(error.kind(), ErrorKind::ValueValidation);
        assert!(error.to_string().contains("`--rpc-url`: bad"));
        assert_eq!(
            error.get(ContextKind::InvalidArg),
            Some(&ContextValue::String("--rpc-url".to_owned()))
        );
    }

    /// Without an argument, or one with no long name, the context stays empty.
    #[test]
    fn usage_refusal_without_a_long_name_has_no_invalid_arg_context() {
        let positional = clap::Arg::new("value");
        for arg in [None, Some(&positional)] {
            let error = usage_refusal("refused", arg);
            assert_eq!(error.kind(), ErrorKind::ValueValidation);
            assert_eq!(error.get(ContextKind::InvalidArg), None);
        }
    }

    /// A delivered interrupt resolves the wait.
    #[tokio::test(flavor = "current_thread")]
    async fn interrupted_resolves_on_the_signal() {
        tokio::time::timeout(Duration::from_secs(5), interrupted(async { Ok(()) }))
            .await
            .expect("a delivered interrupt resolves");
    }

    /// A listener that could not be installed never cuts the wait short.
    #[tokio::test(flavor = "current_thread")]
    async fn interrupted_without_a_listener_never_resolves() {
        let outcome = tokio::time::timeout(
            Duration::from_millis(200),
            interrupted(async { Err(std::io::Error::other("no signal listener")) }),
        )
        .await;
        assert!(outcome.is_err(), "a failed listener must not end the wait");
    }
}
