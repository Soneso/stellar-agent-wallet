//! `stellar-agent approve serve`: local web UI for the pending-approval queue.
//!
//! Starts a loopback HTTP server (crate `stellar-agent-approval-ui`) that lets
//! the operator review and approve/reject pending approvals in a browser
//! instead of running `approve --id <nonce> --profile <name>` per entry on a terminal. The server
//! drives the exact same wallet-controlled attest/reject spine as the CLI, with
//! `Surface::Serve`.
//!
//! # Flow
//!
//! The following bootstrap flow applies to local serving.
//! Signed-origin remote mode loads the verified policy and explicit TLS paths.
//! It requires exposure consent, prints the signed origin, and uses no browser opener.
//! Redundant `--no-open` is accepted for signed-origin remote serving.
//!
//! On start the server mints a single-use bootstrap token. The bootstrap URL is
//! `http://127.0.0.1:<port>/bootstrap/<token>` for a standard profile and
//! `http://localhost:<port>/bootstrap/<token>` for a protected one.
//! A protected inbox binds `127.0.0.1` and `[::1]` on the port before it
//! creates the token, because a browser may reach either address for
//! `localhost`, and does not start when either cannot be held. Opening the
//! URL exchanges the token for an `HttpOnly` session cookie and a session proof
//! the page keeps in the tab, then shows the inbox; every other route requires
//! the cookie, and approve and reject also require the proof. The session ends
//! after 15 minutes without operator activity or 8 hours after the exchange;
//! restart the command for a new one. The server runs until Ctrl-C.
//!
//! The browser is opened through a private redirect file (see
//! `crate::common::private_open`): the launcher receives only the file's URL,
//! never the bootstrap URL. The file stays until the server stops. A standard
//! profile always prints the URL, which is the handoff under `--no-open` or
//! when the browser cannot be opened. A protected profile prints the URL only
//! under `--open-by-operator`, which opens no browser; without that option it
//! prints the port, and a browser that cannot be opened stops the start.
//!
//! While a local server runs, the command prints `approvals pending: N` on
//! stderr when more approvals wait than before, with the terminal bell under
//! `--bell`. `--include-expired` makes the page list expired approvals too.
//!
//! # Security notes
//!
//! - Local serving binds loopback only and is never reachable off-host. For a
//!   remote host, forward the port over SSH (`ssh -L`) or use `--remote`, which
//!   serves other devices over TLS after a separate consent flag.
//! - The attestation key is read from the platform keyring only inside the
//!   decision seam; it never passes through the HTTP layer.
//! - The server must run as the same OS user as the wallet's MCP server
//!   process: the attestation binds that user's id, so a different user cannot
//!   attest.
//!
//! # Exit codes
//!
//! - `0`: a clean shutdown after Ctrl-C.
//! - `1`: failure to start (profile not found, keyring init, port in use), or an
//!   unclean shutdown: the wait for Ctrl-C fails, the server does not stop
//!   within its deadline, or the redirect file cannot be removed. Stderr then
//!   holds `approve serve: <cause>`; under `--open-by-operator` the JSON
//!   envelope holds the cause instead.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use clap::{Args, ValueEnum};

use stellar_agent_approval_ui::{
    DecisionContext, ServeConfig, ServeHandle, ServeStartError, start_serve,
};
use stellar_agent_core::approval::OperatorRowSinkSource;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{InternalError, WalletError};
use stellar_agent_network::keyring::init_platform_keyring_store;

use crate::commands::profile::policy_check::guard_consent_operator_open;
use crate::common::consent::{WriterHold, acquire_operator_row_sink};
use crate::common::help;
use crate::common::presence::{OpenMode, register_interrupt};
use crate::common::private_open;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::render::render_json;
use crate::common::resolve_profile_name;
use crate::common::served_pages::page_identity_for;
use stellar_agent_loopback_http::brand::PageIdentity;

/// Whether the server attempts a best-effort OS toast when the queue grows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum NotifyMode {
    /// Show them.
    On,
    /// Show none.
    Off,
}

/// Arguments for `stellar-agent approve serve`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(super) struct ServeArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    pub(super) profile: Option<String>,

    /// Port of the page; 0 takes a free one.
    #[arg(long = "port", default_value_t = 0, value_name = "PORT")]
    port: u16,

    /// Print the address instead of opening the browser; standard testnet only. No effect with
    /// `--remote`.
    #[arg(long = "no-open")]
    no_open: bool,

    /// Print the address on stderr instead of opening the browser; protected profiles only.
    #[arg(long, conflicts_with_all = ["remote", "no_open"])]
    open_by_operator: bool,

    /// Desktop notifications when more approvals wait than before, with a pause between two.
    /// Linux and macOS only.
    #[arg(long = "notify", value_enum, default_value_t = NotifyMode::On, value_name = "MODE")]
    notify: NotifyMode,

    /// Ring the terminal bell when more approvals wait than before. No effect with `--remote`.
    #[arg(long = "bell")]
    bell: bool,

    /// Show expired approvals on the page too. No effect with `--remote`.
    #[arg(long = "include-expired")]
    include_expired: bool,

    /// Serve the page to other devices; also needs `--confirm-remote-exposure`.
    #[arg(long = "remote")]
    remote: bool,

    /// Confirm that other devices may reach the page.
    #[arg(long = "confirm-remote-exposure")]
    confirm_remote_exposure: bool,
}

/// Runs `stellar-agent approve serve`.
///
/// Returns `1` on any failure to start. Once the server is running it awaits
/// Ctrl-C and returns the code of [`shutdown_code`]: `0` after a clean
/// shutdown of the local or the remote inbox, `1` otherwise.
///
/// # Panics
///
/// Never panics.
pub(super) async fn run(args: ServeArgs) -> i32 {
    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved_profile.name.clone();

    // Resolve the profile for the attestation-key reference.
    // Reconciled: the attestation-key reference and the approval-store path
    // below both come from this file, so a file that names another profile is
    // refused here rather than used to serve approvals under this name.
    let profile = match load_profile_reconciled(&resolved_profile) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            render_json(&profile_access_envelope(&e));
            return 1;
        }
    };

    let protected = profile.protection_requirements().is_protected();
    let signed_remote = protected
        && args.remote
        && crate::commands::profile::policy_check::has_signed_origin(&profile_name, &profile);
    if let Some(failure) = protected_browser_refusal(
        protected && !signed_remote,
        &args,
        crate::common::display_available(),
    ) {
        render_json(&Envelope::<()>::err(&WalletError::Approval(failure)));
        return 1;
    }
    if args.open_by_operator
        && let Err(envelope) = guard_consent_operator_open(&profile_name, &profile)
    {
        render_json(&envelope);
        return 1;
    }
    let store_path = match super::common::approval_store_path(&profile_name) {
        Ok(path) => path,
        Err(err) => {
            render_json(&Envelope::<()>::err(&err));
            return 1;
        }
    };

    // One-time keyring bootstrap for the whole server run.
    if let Err(e) = init_platform_keyring_store() {
        render_json(&Envelope::<()>::err(&e));
        return 1;
    }

    let row_sink: OperatorRowSinkSource = {
        let (profile, name) = (profile.clone(), profile_name.clone());
        Arc::new(move || acquire_operator_row_sink(&profile, &name, WriterHold::Decision))
    };
    // A log that no decision could write to stops the start, not the first
    // decision. The sink goes at once: the inbox holds none while it waits.
    if let Err(e) = row_sink() {
        render_json(&Envelope::<()>::err(&e));
        return 1;
    }

    let mut context = install_durable_access(
        DecisionContext::new(
            stellar_agent_core::approval::ApprovalContext::from_profile(&profile_name, &profile),
            store_path,
            profile.attestation_key_id.clone(),
            stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                &profile_name,
                &profile,
            ),
            row_sink,
            None,
        ),
        &profile_name,
        &profile,
    );

    if protected {
        let authority =
            stellar_agent_core::approval::PresenceApprovalAuthority::for_profile(&profile_name)
                .and_then(|authority| {
                    if !args.remote {
                        context.context.check_policy(&authority.load_current()?)?;
                    }
                    Ok(authority)
                });
        match authority {
            Ok(authority) => context = context.with_presence_authority(authority),
            Err(error) => {
                render_json(&Envelope::<()>::err(&error));
                return 1;
            }
        }
    }
    let page_identity = page_identity_for(&profile);

    if args.remote {
        return run_remote(
            &args,
            &profile_name,
            profile.remote_approval.as_ref(),
            context,
            page_identity,
            tokio::signal::ctrl_c(),
        )
        .await;
    }

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), args.port);
    let notify_enabled = matches!(args.notify, NotifyMode::On);
    let config = ServeConfig::new(bind_addr, context, tx, notify_enabled)
        .with_page_identity(page_identity)
        .with_include_expired(args.include_expired);

    let handle = match start_serve(config).await {
        Ok(h) => h,
        Err(e) => {
            render_json(&Envelope::<()>::err(&start_error_to_wallet_error(&e)));
            return 1;
        }
    };

    let bootstrap_url = handle.bootstrap_url();
    let port = handle.local_addr().port();

    // CLI-side notice printer of both local servers: reads the watcher's
    // count-increase events until the server stops.
    let bell = args.bell;
    let notice_task = tokio::spawn(async move {
        while let Some(count) = rx.recv().await {
            print_pending_notice(count, bell);
        }
    });

    let code = if protected {
        serve_protected(
            handle,
            &bootstrap_url,
            port,
            args.open_by_operator.into(),
            private_open::browser_opener,
            tokio::signal::ctrl_c(),
        )
        .await
    } else {
        print_startup(&bootstrap_url, port, args.port != 0);
        // Open the browser only on a host with a display, and only when the URL is
        // not being handed to another process for a headless/tunnelled session.
        let open_browser = !args.no_open && crate::common::display_available();
        serve_until_shutdown(
            handle,
            &bootstrap_url,
            open_browser,
            private_open::browser_opener,
            tokio::signal::ctrl_c(),
        )
        .await
    };

    notice_task.abort();
    code
}

/// Installs the profile's durable approval records on the one context that
/// the loopback inbox and the signed-origin listener serve: revocation, and
/// the consent of protected value approvals.
pub(super) fn install_durable_access(
    context: DecisionContext,
    name: &str,
    profile: &stellar_agent_core::profile::Profile,
) -> DecisionContext {
    let access = super::revoke::DurableRevocations::new(name, profile, context.row_sink.clone());
    let intents = crate::common::presence::StoredIntents::new(&context.store_path, name);
    context
        .with_intent_lookup(std::sync::Arc::new(intents))
        .with_revocation_access(std::sync::Arc::new(access))
        .with_consent_recording(std::sync::Arc::new(
            super::consent_record::DurableConsents::new(name, profile),
        ))
}

fn protected_browser_refusal(
    protected: bool,
    args: &ServeArgs,
    display: bool,
) -> Option<stellar_agent_core::ApprovalFailure> {
    if protected && (args.remote || args.no_open || (!args.open_by_operator && !display)) {
        Some(if args.remote {
            stellar_agent_core::ApprovalFailure::PresenceRemoteUnsupported
        } else {
            stellar_agent_core::ApprovalFailure::PresenceBrowserRequired
        })
    } else {
        None
    }
}

/// Runs the started inbox server of a protected profile until `interrupt`
/// resolves (Ctrl-C), and returns the exit code.
///
/// [`OpenMode::Operator`] prints the bootstrap URL and one JSON envelope at the
/// end. The other mode opens the browser through `opener`; a failed open stops
/// the server with `approval.presence_browser_required`.
async fn serve_protected(
    handle: ServeHandle,
    url: &str,
    port: u16,
    mode: OpenMode,
    opener: impl FnOnce(&str) -> io::Result<()>,
    interrupt: impl Future<Output = io::Result<()>>,
) -> i32 {
    let handoff = match mode.open(url, opener) {
        Ok(handoff) => handoff,
        Err(_) => {
            let _ = handle.shutdown().await;
            render_json(&Envelope::<()>::err(&WalletError::Approval(
                stellar_agent_core::ApprovalFailure::PresenceBrowserRequired,
            )));
            return 1;
        }
    };
    // The signal handler is installed before the listening notice.
    let interrupt = register_interrupt(interrupt).await;
    #[allow(
        clippy::print_stderr,
        reason = "CLI startup notice excludes bearer material"
    )]
    {
        eprintln!("Protected approval inbox listens on localhost port {port}.");
    }
    let waited = interrupt.await;
    let stopped = handle.shutdown().await;
    let code = shutdown_code(
        waited,
        stopped,
        close_handoff(handoff),
        |cause| match mode {
            OpenMode::Operator => render_json(&Envelope::<()>::err(&WalletError::Internal(
                InternalError::UnexpectedState {
                    detail: format!("approve.serve_shutdown: {cause}"),
                },
            ))),
            OpenMode::Private => print_shutdown_failure(cause),
        },
    );
    if code == 0 && mode == OpenMode::Operator {
        render_json(&Envelope::ok(serde_json::json!({"stopped": true})));
    }
    code
}

/// Removes the redirect file of `handoff`, if the browser was opened through
/// one.
fn close_handoff(handoff: Option<private_open::PrivateOpen>) -> io::Result<()> {
    handoff.map_or(Ok(()), private_open::PrivateOpen::close)
}

/// The exit code of an inbox after its wait for Ctrl-C, the shutdown of its
/// server and the removal of its redirect file: `0` when all three succeeded.
/// Otherwise `report` receives every cause on one line, and the code is `1`.
///
/// A redirect file that stays is named by its error kind, because the whole
/// error can hold a path.
fn shutdown_code(
    waited: io::Result<()>,
    stopped: Result<(), impl std::fmt::Display>,
    closed: io::Result<()>,
    report: impl FnOnce(&str),
) -> i32 {
    let causes: Vec<String> = [
        waited
            .err()
            .map(|e| format!("the wait for Ctrl-C failed: {e}")),
        stopped
            .err()
            .map(|e| format!("the server did not stop cleanly: {e}")),
        closed
            .err()
            .map(|e| format!("the redirect file was not removed: {}", e.kind())),
    ]
    .into_iter()
    .flatten()
    .collect();
    if causes.is_empty() {
        return 0;
    }
    report(&causes.join("; "));
    1
}

/// Reports an unclean shutdown on stderr.
#[allow(
    clippy::print_stderr,
    reason = "CLI binary intentional user output: unclean shutdown"
)]
fn print_shutdown_failure(cause: &str) {
    eprintln!("approve serve: {cause}");
}

/// Runs the started inbox server until `shutdown_signal` resolves (Ctrl-C), and
/// returns the exit code.
///
/// When `open_browser` is set, opens the bootstrap URL through a private
/// redirect file first; `opener` receives only the file's URL. The file stays
/// while the server runs. After the signal the server stops and the file and
/// its directory are removed. When the open fails, the URL printed at startup
/// is the handoff.
async fn serve_until_shutdown(
    handle: ServeHandle,
    bootstrap_url: &str,
    open_browser: bool,
    opener: impl FnOnce(&str) -> io::Result<()>,
    shutdown_signal: impl Future<Output = io::Result<()>>,
) -> i32 {
    let browser_handoff = if open_browser {
        private_open::open_or_point_to_handoff(
            bootstrap_url,
            opener,
            "the approval inbox URL printed above",
        )
    } else {
        None
    };

    let waited = shutdown_signal.await;
    let stopped = handle.shutdown().await;
    shutdown_code(
        waited,
        stopped,
        close_handoff(browser_handoff),
        print_shutdown_failure,
    )
}

/// Runs `stellar-agent approve serve --remote`.
///
/// Refuses to start (exit `1`) unless BOTH the profile carries a
/// `[remote_approval]` block with `enabled = true` AND
/// `--confirm-remote-exposure` was passed: the profile block alone can
/// never silently turn on network exposure. Validates `bind` and `rp_id`
/// fail-closed before touching TLS or the network: `rp_id` must be a DNS
/// hostname, never an IP literal; `bind` must parse as a `SocketAddr`.
///
/// Serves until `interrupt` resolves (Ctrl-C) and returns the exit code of the
/// shutdown.
///
/// # Panics
///
/// Never panics.
async fn run_remote(
    args: &ServeArgs,
    profile_name: &str,
    remote_config: Option<&stellar_agent_core::profile::schema::RemoteApprovalConfig>,
    context: DecisionContext,
    page_identity: PageIdentity,
    interrupt: impl Future<Output = io::Result<()>>,
) -> i32 {
    let Some(remote_config) = remote_config.filter(|c| c.enabled) else {
        let err = WalletError::Internal(InternalError::UnexpectedState {
            detail: "approve.remote_not_configured: profile has no enabled [remote_approval] \
                     block; add one before passing --remote"
                .to_owned(),
        });
        render_json(&Envelope::<()>::err(&err));
        return 1;
    };

    if !args.confirm_remote_exposure {
        let err = WalletError::Internal(InternalError::UnexpectedState {
            detail: "approve.remote_exposure_not_confirmed: --remote requires \
                     --confirm-remote-exposure as an explicit, separate consent flag"
                .to_owned(),
        });
        render_json(&Envelope::<()>::err(&err));
        return 1;
    }

    let bind_addr = match stellar_agent_approval_remote::validate_remote_config(
        &remote_config.bind,
        &remote_config.rp_id,
    ) {
        Ok(addr) => addr,
        Err(e) => {
            let err = WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("approve.remote_config_invalid: {e}"),
            });
            render_json(&Envelope::<()>::err(&err));
            return 1;
        }
    };

    let signed = context.context.requirements().is_protected();

    // Standard profiles read the live allowlist and enrollment from this authority.
    // Signed mode uses the operator store only for policy credential counters.
    let authority =
        match stellar_agent_core::approval::RemoteApprovalAuthority::for_profile(profile_name) {
            Ok(authority) => authority,
            Err(e) => {
                let err = WalletError::Internal(InternalError::UnexpectedState {
                    detail: format!("approve.remote_operator_store_unavailable: {e}"),
                });
                render_json(&Envelope::<()>::err(&err));
                return 1;
            }
        };

    let config = match stellar_agent_approval_remote::RemoteServeConfig::from_profile(
        bind_addr,
        remote_config,
        authority,
        context,
    )
    .await
    {
        Ok(config) => config.with_page_identity(page_identity),
        Err(error) => {
            render_json(&Envelope::<()>::err(&error.into_wallet_error()));
            return 1;
        }
    };
    let fingerprint = config.tls.fingerprint_sha256_hex.clone();

    let handle = match stellar_agent_approval_remote::start_remote_serve(config).await {
        Ok(h) => h,
        Err(e) => {
            let err = e.into_wallet_error();
            render_json(&Envelope::<()>::err(&err));
            return 1;
        }
    };

    // The signal handler is installed before the inbox announces itself.
    let interrupt = register_interrupt(interrupt).await;
    #[cfg(any(test, feature = "test-helpers"))]
    crate::common::presence::remote_test_ready(&handle).await;

    if signed {
        print_signed_remote_startup(handle.public_origin());
    } else {
        print_remote_startup(
            &remote_config.rp_id,
            handle.local_addr().port(),
            &fingerprint,
        );
    }

    let waited = interrupt.await;
    let stopped = handle.shutdown().await;
    // The remote inbox opens no browser, so it leaves no redirect file.
    shutdown_code(waited, stopped, Ok(()), print_shutdown_failure)
}

#[allow(clippy::print_stdout, reason = "CLI signed-origin startup notice")]
fn print_signed_remote_startup(origin: &str) {
    println!("Remote approval inbox: {origin}/");
}

/// Prints the remote-approval startup banner: the HTTPS URL and the
/// certificate fingerprint for out-of-band verification on the approving
/// device.
fn print_remote_startup(rp_id: &str, port: u16, fingerprint_sha256_hex: &str) {
    #[allow(
        clippy::print_stdout,
        reason = "CLI binary intentional user output: remote-approval startup"
    )]
    {
        println!("Remote approval inbox: https://{rp_id}:{port}/");
        println!(
            "Certificate SHA-256 fingerprint (verify out-of-band before trusting): {fingerprint_sha256_hex}"
        );
        println!(
            "\"{rp_id}\" must resolve to this host from the approving device (internal DNS or a \
             hosts-file entry) — WebAuthn requires a DNS Relying Party ID, never an IP address."
        );
    }
}

/// Maps a [`ServeStartError`] to a wallet error for the JSON envelope.
///
/// A protected presence refusal keeps its approval code and fixed message. A
/// protected inbox that cannot hold both loopback addresses reports
/// `internal.unexpected_state` with `approve.serve_bind` and the pair refusal
/// in the message, and logs the family and error kind at `debug`.
fn start_error_to_wallet_error(e: &ServeStartError) -> WalletError {
    if let Some(failure) = e.presence_failure() {
        return WalletError::Approval(failure);
    }
    let detail = match e {
        ServeStartError::Bind { .. } => {
            format!("approve.serve_bind: could not bind the requested port ({e})")
        }
        ServeStartError::LoopbackPair(pair) => {
            crate::common::log_pair_refusal("approval inbox", pair);
            format!("approve.serve_bind: {e}")
        }
        // Every other start failure maps to the generic serve-start code.
        _ => format!("approve.serve_start: {e}"),
    };
    WalletError::Internal(InternalError::UnexpectedState { detail })
}

/// Prints the bootstrap URL plus at most two lines of startup guidance.
fn print_startup(bootstrap_url: &str, port: u16, port_was_explicit: bool) {
    #[allow(
        clippy::print_stdout,
        reason = "CLI binary intentional user output: approval-inbox startup"
    )]
    {
        println!("Approval inbox: {bootstrap_url}");
        println!(
            "Run this as the same OS user as the wallet's MCP server process, \
             or approvals will not attest."
        );
        if port_was_explicit {
            println!("Remote host? Forward the port: ssh -L {port}:127.0.0.1:{port} <user>@<host>");
        }
    }
}

/// Prints the count of waiting approvals, and nothing about them, to stderr,
/// with the terminal bell before it when `bell` is set.
fn print_pending_notice(count: usize, bell: bool) {
    #[allow(
        clippy::print_stderr,
        reason = "CLI binary intentional user output: pending-approval notice"
    )]
    {
        if bell {
            eprint!("\x07");
        }
        eprintln!("approvals pending: {count}");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::commands::smart_account::common::open_audit_writer;
    use clap::Parser;

    #[cfg(feature = "mainnet-write")]
    pub(crate) mod canonical_tests {
        pub(crate) fn durable_claim_context(
            context: stellar_agent_approval_ui::DecisionContext,
            name: &str,
            profile: &stellar_agent_core::profile::Profile,
        ) -> stellar_agent_approval_ui::DecisionContext {
            super::super::install_durable_access(context, name, profile)
        }
        include!("canonical_serve_tests.rs");
    }

    /// Each presence start refusal surfaces with its approval code and the
    /// fixed message of that code, never as a generic serve-start error.
    #[test]
    fn presence_start_refusals_keep_their_codes() {
        use stellar_agent_approval_ui::PresenceStartRefusal;
        for (refusal, code, message) in [
            (
                PresenceStartRefusal::PolicyUnavailable,
                "approval.presence_policy_unavailable",
                "The current owner-signed protected policy cannot be verified; restore a \
                 valid policy and start a new approval ceremony.",
            ),
            (
                PresenceStartRefusal::Changed,
                "approval.presence_changed",
                "The consent details have changed; reload the approval page and review them again.",
            ),
            (
                PresenceStartRefusal::Unavailable,
                "approval.presence_unavailable",
                "The presence ceremony cannot start or complete; no approval is recorded.",
            ),
            (
                PresenceStartRefusal::PolicyBusy,
                "approval.presence_policy_busy",
                "The owner-signed policy, the passkey records or the approval store are in use \
                 by another request; try again.",
            ),
            (
                PresenceStartRefusal::ListenerPolicyStale,
                "approval.listener_policy_stale",
                "The approval listener serves an earlier owner-signed protected policy; restart \
                 it under the current policy.",
            ),
        ] {
            let error = start_error_to_wallet_error(&ServeStartError::Presence(refusal));
            assert_eq!(error.code(), code, "{refusal:?}");
            assert_eq!(error.to_string(), message, "{refusal:?}");
        }
        let bind = start_error_to_wallet_error(&ServeStartError::Bind {
            kind: std::io::ErrorKind::AddrInUse,
            source: std::io::Error::from(std::io::ErrorKind::AddrInUse),
        });
        assert!(bind.to_string().contains("approve.serve_bind"), "{bind}");
        let pair = start_error_to_wallet_error(&ServeStartError::LoopbackPair(
            stellar_agent_approval_ui::PairBindError::PortUnavailable {
                port: 7823,
                family: stellar_agent_approval_ui::LoopbackFamily::V6,
                kind: std::io::ErrorKind::AddrInUse,
            },
        ));
        assert!(
            pair.to_string().contains(
                "approve.serve_bind: approval listener cannot hold both loopback addresses: \
                 loopback port 7823 cannot be held on IPv6: AddrInUse"
            ),
            "{pair}"
        );
    }

    /// Minimal parser wrapper so `ServeArgs` can be exercised through clap.
    #[derive(Debug, Parser)]
    struct Wrap {
        #[command(flatten)]
        args: ServeArgs,
    }

    /// A started inbox server on a temporary store, with its bootstrap URL
    /// and token.
    async fn start_test_inbox(dir: &tempfile::TempDir) -> (ServeHandle, String, String) {
        use std::sync::Mutex;

        use stellar_agent_core::audit_log::writer::AuditWriter;
        use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile};

        let profile = Profile::builder_testnet("svc", "default", "nonce", "default").build();
        let context = DecisionContext::new(
            stellar_agent_core::approval::ApprovalContext::from_profile("serve-test", &profile),
            dir.path().join("serve-test.toml"),
            KeyringEntryRef::new("svc", "default"),
            stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile_name("serve-test"),
            stellar_agent_approval_ui::decision::shared_writer(Arc::new(Mutex::new(
                AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
            ))),
            None,
        );
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let config = ServeConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            context,
            tx,
            false,
        );
        let handle = start_serve(config).await.unwrap();
        let url = handle.bootstrap_url();
        let token = handle.bootstrap_token_hex().to_owned();
        (handle, url, token)
    }

    /// The serve phase hands the browser only the private redirect file's
    /// URL, keeps the file while the server runs, and removes it once the
    /// shutdown signal stops the server. A failed open makes one attempt with
    /// the file URL and leaves nothing behind; `--no-open` opens nothing.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn serve_uses_private_open() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::common::private_open::handoff_probe::HandoffProbe;
        let bound = std::time::Duration::from_secs(30);
        let dir = tempfile::tempdir().unwrap();

        let (handle, url, token) = start_test_inbox(&dir).await;
        let listener_tasks = handle.listener_tasks();
        assert_eq!(listener_tasks.len(), 1);
        let probe = HandoffProbe::default();
        let code = tokio::time::timeout(
            bound,
            serve_until_shutdown(handle, &url, true, probe.opener(Ok(())), probe.interrupt()),
        )
        .await
        .expect("the shutdown signal ends the serve phase");
        assert_eq!(code, 0, "a clean shutdown");
        probe.assert_private_handoff(&url, &token);
        crate::common::test_support::assert_listeners_stopped(&listener_tasks, 1);

        let (handle, url, token) = start_test_inbox(&dir).await;
        let listener_tasks = handle.listener_tasks();
        let probe = HandoffProbe::default();
        let code = tokio::time::timeout(
            bound,
            serve_until_shutdown(
                handle,
                &url,
                true,
                probe.opener(Err(io::Error::other("no browser"))),
                probe.interrupt(),
            ),
        )
        .await
        .expect("the shutdown signal ends the serve phase");
        assert_eq!(code, 0, "the printed URL is the handoff");
        assert!(probe.waited());
        probe.assert_failed_open_left_nothing(&token);
        crate::common::test_support::assert_listeners_stopped(&listener_tasks, 1);

        let (handle, url, _token) = start_test_inbox(&dir).await;
        let listener_tasks = handle.listener_tasks();
        let probe = HandoffProbe::default();
        let code = tokio::time::timeout(
            bound,
            serve_until_shutdown(handle, &url, false, probe.opener(Ok(())), probe.interrupt()),
        )
        .await
        .expect("the shutdown signal ends the serve phase");
        assert_eq!(code, 0, "no browser was asked for");
        assert!(probe.waited());
        assert!(probe.launched().is_empty());
        crate::common::test_support::assert_listeners_stopped(&listener_tasks, 1);
    }

    /// An unclean shutdown exits 1 with every cause on one line, and a clean
    /// one exits 0 and reports nothing. The redirect file is named by its error
    /// kind alone, because the whole error can hold a path.
    #[test]
    fn an_unclean_shutdown_exits_1_and_names_every_cause() {
        let stop = || Err("a task panicked".to_owned());
        let close = || {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "/secret/open.html",
            ))
        };
        let wait = || Err(io::Error::other("no signal handler"));
        for (waited, stopped, closed, expected) in [
            (Ok(()), Ok(()), Ok(()), None),
            (
                wait(),
                Ok(()),
                Ok(()),
                Some("the wait for Ctrl-C failed: no signal handler"),
            ),
            (
                Ok(()),
                stop(),
                Ok(()),
                Some("the server did not stop cleanly: a task panicked"),
            ),
            (
                Ok(()),
                Ok(()),
                close(),
                Some("the redirect file was not removed: permission denied"),
            ),
            (
                Ok(()),
                stop(),
                close(),
                Some(
                    "the server did not stop cleanly: a task panicked; the redirect file was not \
                     removed: permission denied",
                ),
            ),
        ] {
            let mut reported = None;
            let code = shutdown_code(waited, stopped, closed, |cause| {
                reported = Some(cause.to_owned());
            });
            assert_eq!(reported.as_deref(), expected);
            assert_eq!(code, i32::from(expected.is_some()));
        }
    }

    /// An opener that leaves a file beside the redirect file, so the private
    /// directory cannot be removed. Returns the directory through `left`.
    fn opener_that_blocks_cleanup(
        left: &std::cell::RefCell<std::path::PathBuf>,
    ) -> impl FnOnce(&str) -> io::Result<()> + '_ {
        |file_url| {
            let file = url::Url::parse(file_url).unwrap().to_file_path().unwrap();
            let directory = file.parent().unwrap().to_owned();
            std::fs::write(directory.join("left"), b"").unwrap();
            *left.borrow_mut() = directory;
            Ok(())
        }
    }

    /// Removes the directory [`opener_that_blocks_cleanup`] kept.
    fn remove_left(left: &std::cell::RefCell<std::path::PathBuf>) {
        let directory = left.borrow();
        std::fs::remove_file(directory.join("left")).unwrap();
        std::fs::remove_dir(&*directory).unwrap();
    }

    /// Both local inboxes exit 1 when the redirect file stays or the wait for
    /// Ctrl-C fails, with the cause on stderr. Under operator-open the envelope
    /// holds the cause instead.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_local_inbox_returns_the_code_of_its_shutdown() {
        const STAYED: &str =
            "approve serve: the redirect file was not removed: directory not empty";
        const WAIT: &str = "the wait for Ctrl-C failed: no signal handler";
        if let Some((_, stderr)) =
            crate::common::test_support::capture("a_local_inbox_returns_the_code_of_its_shutdown")
        {
            assert_eq!(stderr.matches(STAYED).count(), 2, "{stderr}");
            assert_eq!(
                stderr.matches(&format!("approve serve: {WAIT}")).count(),
                1,
                "{stderr}"
            );
            return;
        }
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let left = std::cell::RefCell::default();

        let (handle, url, _) = start_test_inbox(&dir).await;
        let opener = opener_that_blocks_cleanup(&left);
        let code = serve_until_shutdown(handle, &url, true, opener, async { Ok(()) }).await;
        assert_eq!(code, 1);
        remove_left(&left);

        let (handle, url, _) = start_test_inbox(&dir).await;
        let wait = async { Err(io::Error::other("no signal handler")) };
        let code = serve_until_shutdown(handle, &url, false, |_| Ok(()), wait).await;
        assert_eq!(code, 1);

        let (handle, url, _) = start_test_inbox(&dir).await;
        let opener = opener_that_blocks_cleanup(&left);
        let code = serve_protected(handle, &url, 0, OpenMode::Private, opener, async { Ok(()) });
        assert_eq!(code.await, 1);
        remove_left(&left);

        let (handle, url, _) = start_test_inbox(&dir).await;
        crate::common::render::take_rendered_for_test();
        let wait = async { Err(io::Error::other("no signal handler")) };
        let code = serve_protected(handle, &url, 0, OpenMode::Operator, |_| Ok(()), wait).await;
        assert_eq!(code, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        let message = rendered[0]["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(&format!("approve.serve_shutdown: {WAIT}")),
            "{message}"
        );
    }

    /// The remote inbox exits 1 when its wait for Ctrl-C fails and 0 after a
    /// clean stop.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_remote_inbox_returns_the_code_of_its_shutdown() {
        let (f, _files) = super::super::revoke::tests::signed_fixture();
        let profile = f.core.authority().load_current().unwrap().profile().clone();
        let args = Wrap::try_parse_from(["prog", "--remote", "--confirm-remote-exposure"])
            .unwrap()
            .args;
        for (waited, code) in [(Ok(()), 0), (Err(io::Error::other("no signal handler")), 1)] {
            let exit = run_remote(
                &args,
                f.core.name(),
                profile.remote_approval.as_ref(),
                f.context(),
                page_identity_for(&profile),
                async { waited },
            )
            .await;
            assert_eq!(exit, code);
        }
    }

    /// A remote inbox that refuses to start never polls its interrupt, so it
    /// installs no Ctrl-C handler. The refusals are the first two and the last
    /// one, the bind of an occupied port.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_refused_remote_inbox_installs_no_interrupt_handler() {
        let (f, _files) = super::super::revoke::tests::signed_fixture();
        let mut profile = f.core.authority().load_current().unwrap().profile().clone();
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        profile.remote_approval.as_mut().unwrap().bind = held.local_addr().unwrap().to_string();
        stellar_agent_core::profile::loader::save(f.core.name(), &profile).unwrap();
        let confirmed = &["prog", "--remote", "--confirm-remote-exposure"][..];
        for (flags, configured, refusal) in [
            (confirmed, false, "approve.remote_not_configured"),
            (
                &["prog", "--remote"][..],
                true,
                "approve.remote_exposure_not_confirmed",
            ),
            (
                confirmed,
                true,
                "approve.remote_serve_start_failed: remote-approval listener bind failed: AddrInUse",
            ),
        ] {
            crate::common::render::take_rendered_for_test();
            let exit = run_remote(
                &Wrap::try_parse_from(flags).unwrap().args,
                f.core.name(),
                profile.remote_approval.as_ref().filter(|_| configured),
                f.context(),
                page_identity_for(&profile),
                async { panic!("a refused start polls no interrupt") },
            )
            .await;
            assert_eq!(exit, 1, "{refusal}");
            let rendered = crate::common::render::take_rendered_for_test();
            let message = rendered[0]["error"]["message"].as_str().unwrap();
            assert!(message.contains(refusal), "{message}");
        }
    }

    async fn operator_inbox() {
        use std::sync::Mutex;
        use stellar_agent_approval_ui::presence::test_support::PresenceClient;
        use stellar_agent_core::approval::{
            PendingApprovalStore, protected_fixtures::ProtectedConsentFixture,
        };
        let fixture = ProtectedConsentFixture::new("main");
        // The unkeyed log serves the operator-open flag, not a published consent.
        let _unpublished =
            stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
                fixture.name(),
            );
        let entry = fixture.payment(WAITING_TTL_MS);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store
            .insert(
                entry.clone(),
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
            )
            .unwrap();
        drop(store);
        let context = DecisionContext::new(
            stellar_agent_core::approval::ApprovalContext::from_profile("main", fixture.profile()),
            fixture.store_path(),
            fixture.profile().attestation_key_id.clone(),
            stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                "main",
                fixture.profile(),
            ),
            stellar_agent_approval_ui::decision::shared_writer(Arc::new(Mutex::new(
                stellar_agent_core::audit_log::writer::AuditWriter::open(
                    fixture.audit_path(),
                    None,
                )
                .unwrap(),
            ))),
            None,
        )
        .with_presence_authority(fixture.authority())
        .with_consent_recording(Arc::new(
            super::super::consent_record::DurableConsents::new(fixture.name(), fixture.profile()),
        ));
        crate::common::approval_fixture::open_record(fixture.name(), fixture.profile(), &entry);
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let handle = start_serve(ServeConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            context,
            tx,
            false,
        ))
        .await
        .unwrap();
        let url = handle.bootstrap_url();
        let addr = handle.local_addr();
        let listener_tasks = handle.listener_tasks();
        assert_eq!(listener_tasks.len(), 2);
        let browser = async {
            let client = PresenceClient::connect_inbox(&url, &entry.approval_nonce)
                .await
                .unwrap();
            assert_eq!(client.challenge().await.unwrap().status, 200);
            let path = url::Url::parse(&url).unwrap().path().to_owned();
            let second = stellar_agent_approval_ui::operator_enroll::test_support::request(
                addr,
                "GET",
                &path,
                &[],
                None,
            )
            .await
            .unwrap();
            assert_eq!(second.status, 404, "bootstrap is single-use");
            Ok(())
        };
        let exit = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            serve_protected(
                handle,
                &url,
                addr.port(),
                OpenMode::Operator,
                |_| panic!("operator-open launches no browser"),
                browser,
            ),
        )
        .await
        .expect("operator shutdown completes");
        assert_eq!(exit, 0);
        crate::common::test_support::assert_listeners_stopped(&listener_tasks, 2);
    }

    /// Revoking a consumed record inside execution refuses a child mint under
    /// its used parent authorization; the child mint reads the durable record.
    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn surface_revocation_refuses_child_mint_under_used_parent() {
        use stellar_agent_approval_ui::decision::RevocationAccess as _;
        use stellar_agent_network::checked::{CheckedConsumer, MessageDomain};
        use stellar_agent_network::policy_state::approvals::ApprovalState;
        use stellar_agent_network::policy_state::{ConsumptionBinding, DomainBinding};
        let mut f = super::super::revoke::tests::Fixture::new();
        f.consent();
        let domain = MessageDomain {
            home_domain: "example.invalid".to_owned(),
            web_auth_domain: "auth.example.invalid".to_owned(),
            server_key: [3; 32],
        };
        let mut parent = f.mint();
        parent.consumer = CheckedConsumer::X402Authenticated;
        parent.binding = DomainBinding::Message {
            domain: domain.clone(),
            content_digest: [4; 32],
            ephemeral_public_key: [5; 32],
        };
        parent.holds = vec![];
        parent.authorization_ttl_ms = 300_000;
        let minted = f
            .store
            .mint_authorization(f.core.profile(), &parent)
            .unwrap();
        stellar_agent_network::checked::test_support::consume_minted(
            &f.store,
            f.core.profile(),
            &parent,
            &minted,
            &ConsumptionBinding::Message {
                domain,
                content_digest: [4; 32],
                ephemeral_public_key: [5; 32],
            },
        )
        .unwrap();
        assert_eq!(f.view().record.state, ApprovalState::Consumed);
        assert!(!f.view().expired);
        let view = f
            .access()
            .revoke(
                &f.entry.approval_nonce,
                stellar_agent_core::approval::Surface::Cli,
                None,
            )
            .unwrap();
        assert_eq!(view.state, "revoked");
        let mut child = parent.clone();
        child.binding = DomainBinding::Soroban {
            intent_digest: [6; 32],
        };
        child.parent = Some(minted.id);
        child.operation = None;
        let before = std::fs::read(f.store.path()).unwrap();
        let result = f.store.mint_authorization(f.core.profile(), &child);
        assert!(
            matches!(
                result,
                Err(
                    stellar_agent_network::policy_state::WindowStoreError::AuthorizationRefused {
                        precondition:
                            stellar_agent_network::checked::CheckedPrecondition::ApprovalRevoked
                    }
                )
            ),
            "{result:?}"
        );
        assert_eq!(std::fs::read(f.store.path()).unwrap(), before);
        assert_eq!(f.view().record.state, ApprovalState::Revoked);
    }

    /// After `approve revoke` reports `revoked`, the payment authorization
    /// of an authenticated x402 approval under its used SEP-10 message
    /// authorization refuses `approval_revoked`, and no payment
    /// authorization exists; the message authorization minted before the
    /// revocation keeps its lifetime.
    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn revocation_refuses_the_payment_authorization_under_a_used_message() {
        use stellar_agent_approval_ui::decision::RevocationAccess as _;
        use stellar_agent_network::checked::{CheckedConsumer, CheckedPrecondition, MessageDomain};
        use stellar_agent_network::policy_state::{
            ConsumptionBinding, DomainBinding, WindowStoreError,
        };
        let mut f = super::super::revoke::tests::Fixture::new();
        f.consent();
        let domain = MessageDomain {
            home_domain: "example.invalid".to_owned(),
            web_auth_domain: "auth.example.invalid".to_owned(),
            server_key: [3; 32],
        };
        // The SEP-10 message leg consumes the approval.
        let mut message = f.mint();
        message.consumer = CheckedConsumer::X402Authenticated;
        message.binding = DomainBinding::Message {
            domain: domain.clone(),
            content_digest: [4; 32],
            ephemeral_public_key: [5; 32],
        };
        message.holds = vec![];
        message.authorization_ttl_ms = 300_000;
        let minted = f
            .store
            .mint_authorization(f.core.profile(), &message)
            .unwrap();
        stellar_agent_network::checked::test_support::consume_minted(
            &f.store,
            f.core.profile(),
            &message,
            &minted,
            &ConsumptionBinding::Message {
                domain,
                content_digest: [4; 32],
                ephemeral_public_key: [5; 32],
            },
        )
        .unwrap();
        // The owner revokes before the payment leg.
        let view = f
            .access()
            .revoke(
                &f.entry.approval_nonce,
                stellar_agent_core::approval::Surface::Cli,
                None,
            )
            .unwrap();
        assert_eq!(view.state, "revoked");
        let revoked_at = view.revoked_at_ms.expect("a committed revocation time");
        assert!(
            minted.expires_at_ms > revoked_at,
            "the message authorization keeps its lifetime"
        );
        let before = std::fs::read(f.store.path()).unwrap();
        // The payment leg refuses its authorization.
        let mut payment = message.clone();
        payment.binding = DomainBinding::Soroban {
            intent_digest: [6; 32],
        };
        payment.parent = Some(minted.id);
        payment.operation = None;
        let result = f.store.mint_authorization(f.core.profile(), &payment);
        assert!(
            matches!(
                result,
                Err(WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::ApprovalRevoked
                })
            ),
            "the payment authorization is minted after the revocation: {result:?}"
        );
        assert_eq!(
            CheckedPrecondition::ApprovalRevoked.label(),
            "approval_revoked"
        );
        assert_eq!(
            std::fs::read(f.store.path()).unwrap(),
            before,
            "the refusal writes no payment authorization"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_testnet_serve_refuses_remote_before_effects() {
        if let Some((_stdout, stderr)) = crate::common::test_support::capture(
            "protected_testnet_serve_refuses_remote_before_effects",
        ) {
            assert!(!stderr.contains("http") && !stderr.contains("listens"));
            return;
        }
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        for (signed, remote, code) in [
            (false, false, "approval.presence_browser_required"),
            (true, false, "approval.presence_browser_required"),
            (false, true, "approval.presence_remote_unsupported"),
            (true, true, "internal.unexpected_state"),
        ] {
            let mut fixture = ProtectedConsentFixture::on_chain(
                &format!("serve-testnet-{signed}-{remote}"),
                stellar_agent_core::profile::caip2::Caip2::Testnet,
            );
            let key = &fixture.profile().audit_log_hash_chain_key_id;
            stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
                .unwrap();
            drop(
                open_audit_writer(
                    fixture.profile(),
                    crate::common::profile_access::ProfileOrigin::Persisted,
                    fixture.name(),
                )
                .unwrap(),
            );
            if signed {
                fixture.sign_signed_origin_policy(
                    &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
                    &[7; 32],
                );
            }
            if !signed {
                assert!(guard_consent_operator_open(fixture.name(), fixture.profile()).is_ok());
            }
            let mut args = Wrap::try_parse_from(["prog", "--profile", fixture.name(), "--no-open"])
                .unwrap()
                .args;
            args.remote = remote;
            args.confirm_remote_exposure = remote;
            let before = crate::common::test_support::tree(fixture.home());
            let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
            crate::common::render::take_rendered_for_test();
            assert_eq!(run(args).await, 1);
            let output = crate::common::render::take_rendered_for_test();
            assert_eq!(
                output[0]["error"]["code"], code,
                "{signed}/{remote}: {output:?}"
            );
            assert!(!fixture.store_path().exists());
            assert_eq!(crate::common::test_support::tree(fixture.home()), before);
            assert!(
                mutations.mutations().is_empty(),
                "refusal must not advance policy pins"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_serve_refusals_precede_presence_state() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::caip2::Caip2;
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            for mode in ["remote", "no-open", "operator"] {
                let fixture = ProtectedConsentFixture::on_chain(
                    &format!("serve-order-{}-{mode}", chain.is_mainnet()),
                    chain,
                );
                let key = &fixture.profile().audit_log_hash_chain_key_id;
                stellar_agent_network::keyring::rotate_keyring_secret_32(
                    &key.service,
                    &key.account,
                )
                .unwrap();
                drop(
                    open_audit_writer(
                        fixture.profile(),
                        crate::common::profile_access::ProfileOrigin::Persisted,
                        fixture.name(),
                    )
                    .unwrap(),
                );
                std::fs::write(fixture.policy_path(), "this is not TOML").unwrap();
                let flag = match mode {
                    "remote" => "--remote",
                    "operator" => "--open-by-operator",
                    _ => "--no-open",
                };
                let args = Wrap::try_parse_from(["prog", "--profile", fixture.name(), flag])
                    .unwrap()
                    .args;
                let before = crate::common::test_support::tree(fixture.home());
                let mutations =
                    stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
                crate::common::render::take_rendered_for_test();
                assert_eq!(run(args).await, 1);
                let output = crate::common::render::take_rendered_for_test();
                assert_eq!(
                    output[0]["error"]["code"],
                    match mode {
                        "remote" => "approval.presence_remote_unsupported",
                        "operator" => "policy.policy_file_parse_failed",
                        _ => "approval.presence_browser_required",
                    },
                    "{chain:?}/{mode}: {output:?}"
                );
                assert_eq!(crate::common::test_support::tree(fixture.home()), before);
                assert!(mutations.mutations().is_empty());
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn serve_open_by_operator_prints_url_once() {
        use crate::common::test_support::{assert_url_output, capture};
        if let Some((stdout, stderr)) = capture("serve_open_by_operator_prints_url_once") {
            assert_url_output(&stdout, &stderr);
            assert!(stderr.contains("Protected approval inbox listens on localhost port "));
            return;
        }
        operator_inbox().await;
    }

    /// The command on a protected profile prints the notice of the approval
    /// that waits, with the bell under `--bell`, and its page shows the expired
    /// approval under `--include-expired` only.
    #[tokio::test]
    #[serial_test::serial]
    async fn protected_serve_applies_the_bell_and_the_expired_choice() {
        use std::io::BufRead as _;

        use crate::common::test_support::{CHILD, ChildGuard, child_command};
        use stellar_agent_approval_ui::operator_enroll::test_support::request;
        const NAME: &str = "protected_serve_applies_the_bell_and_the_expired_choice";
        const OPTIONS: &str = "SERVE_TEST_OPTIONS";
        const EXPIRED: &str = "expired approval: ";
        const ADDRESS: &str = "Open this URL in your browser: ";
        const NOTICE: &str = "approvals pending: ";
        // The notice follows the first tick of the watcher, half a second after
        // the start; the rest is room for a loaded machine.
        const LINE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

        if std::env::var(CHILD).as_deref() == Ok(NAME) {
            let options = std::env::var(OPTIONS).unwrap();
            serve_one_waiting_and_one_expired(EXPIRED, &options).await;
            return;
        }
        for (options, notice, shown) in [
            ("", "approvals pending: 1", false),
            (
                "--bell --include-expired",
                "\u{7}approvals pending: 1",
                true,
            ),
        ] {
            let temporary = tempfile::tempdir().unwrap();
            let directory = temporary.path().to_str().unwrap();
            let mut child = ChildGuard(
                child_command(
                    NAME,
                    &[
                        (OPTIONS, options),
                        ("TMPDIR", directory),
                        ("TMP", directory),
                    ],
                )
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
            );
            let stderr = std::io::BufReader::new(child.0.stderr.take().unwrap());
            let (sender, lines) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                stderr
                    .lines()
                    .map_while(Result::ok)
                    .try_for_each(|line| sender.send(line))
            });
            // The address and the notice can come in either order.
            let mut seen: Vec<String> = Vec::new();
            while ![ADDRESS, NOTICE]
                .iter()
                .all(|part| seen.iter().any(|line| line.contains(part)))
            {
                match lines.recv_timeout(LINE_DEADLINE) {
                    Ok(line) => seen.push(line),
                    Err(end) => panic!("{options:?}: a line is missing, {end}: {seen:?}"),
                }
            }
            let noticed = seen.iter().find(|line| line.contains(NOTICE)).unwrap();
            assert_eq!(noticed, notice, "{options:?}");
            let after = |prefix: &str| {
                seen.iter()
                    .find_map(|line| line.strip_prefix(prefix))
                    .unwrap()
            };
            let bootstrap = url::Url::parse(after(ADDRESS)).unwrap();
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, bootstrap.port().unwrap()));
            let session = request(address, "GET", bootstrap.path(), &[], None)
                .await
                .unwrap();
            let cookie = session.set_cookie.unwrap();
            let cookie = cookie.split(';').next().unwrap();
            let page = request(address, "GET", "/inbox", &[("cookie", cookie)], None)
                .await
                .unwrap();
            assert_eq!(page.status, 200);
            assert_eq!(page.body.contains(after(EXPIRED)), shown, "{options:?}");
        }
    }

    /// The lifetime of an approval that still waits when a test reads it, well
    /// above the time a test takes.
    const WAITING_TTL_MS: u64 = 10 * 60 * 1_000;

    /// The shortest lifetime: the approval has expired when the inbox shows it.
    const EXPIRED_TTL_MS: u64 = 1;

    /// Runs the command on a protected profile whose store holds one approval
    /// that waits and one that expired, whose nonce goes to stderr behind
    /// `label`. The caller ends the process.
    async fn serve_one_waiting_and_one_expired(label: &str, options: &str) {
        use stellar_agent_core::approval::{
            PendingApprovalStore, protected_fixtures::ProtectedConsentFixture,
        };
        let fixture = ProtectedConsentFixture::on_chain(
            "serve-notice",
            stellar_agent_core::profile::caip2::Caip2::Testnet,
        );
        let key = &fixture.profile().audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
            .unwrap();
        let expired = fixture.payment(EXPIRED_TTL_MS);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        for entry in [fixture.payment(WAITING_TTL_MS), expired.clone()] {
            store
                .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
                .unwrap();
        }
        drop(store);
        #[allow(
            clippy::print_stderr,
            reason = "the parent reads the nonce from stderr"
        )]
        {
            eprintln!("{label}{}", expired.approval_nonce);
        }
        let arguments = ["prog", "--profile", fixture.name(), "--open-by-operator"];
        let args = Wrap::try_parse_from(arguments.into_iter().chain(options.split_whitespace()))
            .unwrap()
            .args;
        run(args).await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn serve_open_by_operator_launches_no_browser() {
        let args = Wrap::try_parse_from(["prog", "--open-by-operator"])
            .unwrap()
            .args;
        assert!(
            protected_browser_refusal(true, &args, false).is_none(),
            "operator-open needs no display"
        );
        operator_inbox().await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn default_mode_refusals_unchanged() {
        use crate::common::test_support::capture;
        use stellar_agent_core::ApprovalFailure;
        if let Some((stdout, stderr)) = capture("default_mode_refusals_unchanged") {
            assert!(!stdout.contains("http://") && !stderr.contains("http://"));
            return;
        }
        for (flags, display, expected) in [
            (vec![], false, ApprovalFailure::PresenceBrowserRequired),
            (
                vec!["--no-open"],
                true,
                ApprovalFailure::PresenceBrowserRequired,
            ),
            (
                vec!["--remote"],
                true,
                ApprovalFailure::PresenceRemoteUnsupported,
            ),
        ] {
            let args = Wrap::try_parse_from(std::iter::once("prog").chain(flags))
                .unwrap()
                .args;
            assert_eq!(
                protected_browser_refusal(true, &args, display).map(|failure| failure.code()),
                Some(expected.code())
            );
        }
        let fixture =
            stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::new("main");
        let entry = fixture.payment(60_000);
        let context =
            stellar_agent_core::approval::ApprovalContext::from_profile("main", fixture.profile());
        let error = crate::common::presence::acquire_presence(
            &entry,
            &context,
            &fixture.authority(),
            &fixture.store_path(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "approval.presence_browser_required");
        assert_eq!(
            error.to_string(),
            "Protected consent requires a local browser with WebAuthn user verification; no approval is recorded."
        );
        #[cfg(feature = "mainnet-write")]
        {
            use crate::common::protected_confirm::{
                ClassicCliConsumer, ProtectedWriteSummary, confirm_protected_write,
            };
            let key = &fixture.profile().audit_log_hash_chain_key_id;
            stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
                .unwrap();
            let context = stellar_agent_network::NetworkContext::mainnet_write(
                fixture.profile(),
                &stellar_agent_core::profile::name::ResolvedProfileName::from_flag("main"),
                &fixture.home().join("profiles"),
                stellar_agent_network::CheckedEndpointFlags::default(),
            )
            .unwrap();
            let envelope = stellar_agent_test_support::SignedTestEnvelope::builder([8; 32])
                .unsigned()
                .sequence(2)
                .amount_stroops(17)
                .build();
            let summary = ProtectedWriteSummary::from_envelope(
                envelope.envelope_xdr(),
                ClassicCliConsumer::Pay,
                100,
                None,
            )
            .unwrap();
            let handle = crate::common::protected_confirm::tests::prepared_operation(
                &context,
                "serve-browser-refusal",
                envelope.envelope_xdr(),
            );
            let error = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                confirm_protected_write(
                    &summary,
                    600_000,
                    &context,
                    &fixture.current_policy(),
                    &fixture.store_path(),
                    &handle,
                    stellar_agent_core::audit_log::PolicyDecision::Allow,
                    &crate::common::protected_confirm::tests::governing(
                        &context,
                        &fixture.current_policy(),
                        600_000,
                    ),
                ),
            )
            .await
            .expect("direct confirmation refuses without starting a ceremony")
            .unwrap_err();
            assert_eq!(error.code(), "approval.presence_browser_required");
            assert_eq!(
                error.to_string(),
                "Protected consent requires a local browser with WebAuthn user verification; no approval is recorded."
            );
        }
    }

    #[test]
    fn parses_all_flags() {
        let w = Wrap::try_parse_from([
            "prog",
            "--profile",
            "myprofile",
            "--port",
            "7823",
            "--no-open",
            "--notify",
            "off",
            "--bell",
            "--include-expired",
            "--remote",
            "--confirm-remote-exposure",
        ])
        .expect("flags parse");
        assert_eq!(w.args.profile.as_deref(), Some("myprofile"));
        assert_eq!(w.args.port, 7823);
        assert!(w.args.no_open);
        assert_eq!(w.args.notify, NotifyMode::Off);
        assert!(w.args.bell);
        assert!(w.args.include_expired);
        assert!(w.args.remote);
        assert!(w.args.confirm_remote_exposure);
    }

    #[test]
    fn defaults_are_sane() {
        let w = Wrap::try_parse_from(["prog"]).expect("defaults parse");
        assert!(w.args.profile.is_none());
        assert_eq!(w.args.port, 0);
        assert!(!w.args.no_open);
        assert_eq!(w.args.notify, NotifyMode::On);
        assert!(!w.args.bell);
        assert!(!w.args.include_expired);
        assert!(
            !w.args.remote,
            "--remote must default to false (loopback default)"
        );
        assert!(!w.args.confirm_remote_exposure);
    }

    /// `serve::run` with an absent profile and an explicit already-bound port
    /// exits 1 at profile resolution with `validation.profile_not_found`,
    /// before it reaches the bind.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_with_bound_port_and_absent_profile_exits_1_without_panic() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let args = ServeArgs {
            profile: Some("__stellar_agent_serve_test_absent_profile".to_owned()),
            port,
            no_open: true,
            open_by_operator: false,
            notify: NotifyMode::Off,
            bell: false,
            include_expired: false,
            remote: false,
            confirm_remote_exposure: false,
        };
        let code = run(args).await;
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }

    /// `--remote` without a `[remote_approval]` profile block must exit `1`
    /// cleanly (fail-closed) rather than attempting to bind or provision TLS.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_remote_without_profile_block_exits_1_without_panic() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let _keyring = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared();
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "remote-fixture";
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
            name,
            "fixture-signer",
            "default",
            "fixture-nonce",
            "default",
        )
        .policy_engine(stellar_agent_core::profile::schema::PolicyEngineKind::Noop)
        .rpc_url(fixture.rpc.https_uri())
        .build();
        stellar_agent_core::profile::loader::save_to_dir(
            name,
            &profile,
            &fixture.sandbox.path().join("profiles"),
        )
        .unwrap();
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &profile.audit_log_hash_chain_key_id.service,
            &profile.audit_log_hash_chain_key_id.account,
        )
        .unwrap();
        let (_audit, _) = open_audit_writer(
            &profile,
            crate::common::profile_access::ProfileOrigin::Persisted,
            name,
        )
        .unwrap();
        let before = crate::common::test_support::tree(fixture.sandbox.path());
        let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let args = ServeArgs {
            profile: Some(name.to_owned()),
            port: listener.local_addr().unwrap().port(),
            no_open: true,
            open_by_operator: false,
            notify: NotifyMode::Off,
            bell: false,
            include_expired: false,
            remote: true,
            confirm_remote_exposure: true,
        };
        let code = run(args).await;
        assert_eq!(code, 1);
        fixture.assert_refusal(None, &["approve.remote_not_configured"]);
        assert_eq!(
            crate::common::test_support::tree(fixture.sandbox.path()),
            before
        );
        assert!(
            mutations.mutations().is_empty(),
            "refusal writes no keyring entries"
        );
    }
}
