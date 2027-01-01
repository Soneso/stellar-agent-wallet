//! Helpers that several subcommands share.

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
pub(crate) mod seed;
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

/// Whether a browser can be opened here.
///
/// On Linux this needs `DISPLAY` or `WAYLAND_DISPLAY`, because a headless host must not spawn a
/// browser. Other platforms count as having a display.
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
/// A command races this against its wait, so that an interrupt still runs the shutdown and removes
/// the browser handoff file. If the listener cannot be installed, `signal` returns an error and
/// this never resolves. The wait then goes on to its own end.
pub(crate) async fn interrupted(signal: impl Future<Output = std::io::Result<()>>) {
    if let Err(error) = signal.await {
        tracing::debug!(
            error = %error,
            "interrupt listener unavailable; the wait continues without it"
        );
        std::future::pending::<()>().await;
    }
}

/// Builds the usage error of a [`clap::builder::TypedValueParser`] that refuses a value.
///
/// The caller must not put the refused value in `reason`, because the value can hold a credential
/// and the error's own text contains the reason. The usage-error envelope of this program never
/// shows the reason.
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

/// Logs at `debug` which loopback address a ceremony could not hold, and why. The caller still
/// reports its own refusal, which does not carry this detail.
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

/// Shared with the MCP server, so that both resolve and check a profile name by the same rules. A
/// caller that may replace a missing profile file needs the whole [`ResolvedProfileName`]; see
/// [`profile_access`].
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
