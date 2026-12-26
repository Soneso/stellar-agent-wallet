//! `stellar-agent approve operator`: operator-approval credential
//! enrollment and removal.
//!
//! Manages the dedicated operator-approval credential store
//! (`stellar_agent_core::approval::operator_credentials`) that authenticates
//! an operator for the remote-approval HTTP surface
//! (`stellar-agent-approval-remote`). This is a DIFFERENT trust role from a
//! smart-account signer passkey (`stellar-agent credentials add-passkey`):
//! enrolling here only ever grants the ability to consent to pending
//! wallet-controlled approvals, never on-chain signing authority.
//!
//! # Two enrollment modes
//!
//! `enroll` never runs over the network: it either drives a loopback
//! ceremony itself or imports the result of one that already ran elsewhere.
//! A WebAuthn credential is bound to its `rp.id` at creation, and a loopback
//! HTTP origin can only claim `"localhost"` as an effective domain, so which
//! mode applies depends on where the remote-approval listener is bound:
//!
//! - `--interactive`: for a loopback or SSH-tunnelled listener. Needs a
//!   terminal on stdin and stderr. Starts a one-shot local server
//!   (`stellar_agent_approval_ui::operator_enroll`), prints its enrollment
//!   URL, and opens it through a private redirect file unless `--no-open` is
//!   passed (the launcher never receives the URL itself). The server verifies
//!   the registration over its own challenge and stages it; the page then
//!   shows a confirmation code, and the command persists the credential only
//!   after the operator types that code at the terminal before the timeout.
//!   Always produces a `rp_id: "localhost"` credential.
//! - `--credential-id` / `--public-key` / `--rp-id` / `--label` (all four
//!   together): for a domain-configured remote listener. Imports the id and
//!   public key produced by a WebAuthn ceremony run elsewhere, normally the
//!   remote listener's own `GET /enroll` page, which has to serve the
//!   ceremony from `https://<rp_id>` for the resulting credential to bind to
//!   that domain. This command's job in that mode is only to validate and
//!   persist the result.
//!
//! Either way, enrollment alone grants nothing: the profile's
//! `[remote_approval] allowed_credentials` list is the separate,
//! operator-controlled authorization step.
//!
//! # Removal
//!
//! `remove --credential-id <B64URL>` deletes the enrollment record under the
//! credential store's write lock and reports whether one was removed. It
//! never edits the profile. Revoking a credential means removing its ID from
//! `allowed_credentials` and then removing its enrollment: a running
//! listener refuses it as soon as either is gone, and its uncommitted
//! approvals refuse at mainnet commit.
//!
//! # Profile name
//!
//! Both subcommands resolve the profile from `--profile`, then
//! `STELLAR_AGENT_PROFILE`, then `"default"`, and refuse a name that is not
//! a safe path component with `validation.config_invalid` before any
//! filesystem work: the name becomes the credential store's file name.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use clap::{ArgGroup, Args, Subcommand};

use stellar_agent_approval_ui::operator_enroll::{
    ConfirmedOperatorEnrollment, EnrollmentKind, OperatorEnrollAwaitError, OperatorEnrollHandle,
    OperatorEnrollStartError, OperatorEnrollmentConfirmationError, PendingOperatorEnrollment,
    RemoteOperatorEnrollment, start_operator_enroll_server,
};
use stellar_agent_core::approval::error::ApprovalError;
use stellar_agent_core::approval::operator_credentials::{
    OperatorApprovalCredential, OperatorApprovalCredentialStore,
    default_operator_approval_credentials_path,
};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{InternalError, ValidationError, WalletError};
use stellar_agent_core::profile::ResolvedProfileName;
use stellar_agent_core::timefmt;
use stellar_agent_loopback_http::brand::PageIdentity;
use stellar_agent_network::submit::checked_timeout_deadline;

use crate::common::help;
use crate::common::network::TIMEOUT_FLAG;
use crate::common::private_open;
use crate::common::profile_access::load_profile_reconciled;
use crate::common::render::{escape_for_terminal, render_json};
use crate::common::served_pages::page_identity_for;
use crate::common::tty::{read_line_from_terminal, stdin_and_stderr_are_terminals};
use crate::common::{display_available, interrupted};
use crate::common::{resolve_profile_name, validate_path_component_ascii_safe};

/// Reminder attached to every successful enrollment, in both modes:
/// enrollment writes to the credential store only; it never touches the
/// profile's authorization allowlist.
const ALLOWLIST_NOTE: &str = "Enrollment does not by itself authorize this credential. Add its id \
     to this profile's [remote_approval] allowed_credentials list to permit it \
     to consent to remote approvals.";

/// Default `--timeout-seconds` of an enrollment ceremony, operator or
/// approval credential: five minutes for the browser registration and the
/// terminal confirmation together.
pub(super) const DEFAULT_ENROLLMENT_TIMEOUT_SECONDS: u64 = 300;

/// Arguments for `stellar-agent approve operator`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(super) struct OperatorArgs {
    /// Nested subcommand (`enroll` or `remove`).
    #[command(subcommand)]
    subcommand: OperatorSubcommand,
}

/// Subcommands of `stellar-agent approve operator`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum OperatorSubcommand {
    /// Store a passkey for the remote approval page.
    ///
    /// `--interactive` creates the passkey in the browser on this computer; it then works only
    /// for the address `localhost`, for example through an SSH tunnel. For a page under a
    /// domain, create the passkey on that page and import it here with `--credential-id`,
    /// `--public-key`, `--rp-id` and `--label`.
    ///
    /// On a standard testnet profile, the passkey can approve only after you add its id to
    /// `allowed_credentials` in the `[remote_approval]` section of the profile.
    Enroll(EnrollArgs),
    /// Delete a passkey of the remote approval page.
    ///
    /// First remove its id from `allowed_credentials` in the `[remote_approval]` section of the
    /// profile; this command does not do that. Deleting an unknown id succeeds and reports
    /// `false`.
    Remove(RemoveArgs),
}

/// Arguments for `stellar-agent approve operator remove`.
#[derive(Debug, Args)]
#[non_exhaustive]
struct RemoveArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    profile: Option<String>,

    /// Id of the passkey, in base64url.
    #[arg(
        long = "credential-id",
        value_name = "B64URL",
        allow_hyphen_values = true
    )]
    credential_id_b64url: String,
}

/// Arguments for `stellar-agent approve operator enroll`.
///
/// Exactly one of `--interactive` or the argument-import flags
/// (`--credential-id` / `--public-key` / `--rp-id` / `--label`) must be
/// given; the import flags are all-or-nothing together. `--sign-count` is
/// only meaningful alongside the import flags — interactive mode extracts
/// the sign count automatically.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(
    ArgGroup::new("enroll_mode")
        .args(["interactive", "credential_id_b64url"])
        .required(true)
        .multiple(false)
))]
struct EnrollArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    profile: Option<String>,

    /// Create a passkey in the browser, then type the code that the page shows. Needs a
    /// terminal.
    #[arg(long = "interactive")]
    interactive: bool,

    /// Print the address instead of opening the browser; only with `--interactive`.
    #[arg(long = "no-open")]
    no_open: bool,

    /// Seconds to finish the steps in the browser and the terminal; only with `--interactive`.
    #[arg(
        long = "timeout-seconds",
        value_name = "SECS",
        default_value_t = DEFAULT_ENROLLMENT_TIMEOUT_SECONDS
    )]
    timeout_seconds: u64,

    /// Id of the passkey to import, in base64url, as the enrollment page shows it.
    #[arg(
        long = "credential-id",
        value_name = "B64URL",
        allow_hyphen_values = true,
        requires_all = ["public_key_sec1_b64", "rp_id", "label"]
    )]
    credential_id_b64url: Option<String>,

    /// Public key of the passkey to import, in base64url, as the enrollment page shows it.
    #[arg(
        long = "public-key",
        value_name = "B64URL",
        conflicts_with = "interactive"
    )]
    public_key_sec1_b64: Option<String>,

    /// Domain that the imported passkey was created for.
    #[arg(
        long = "rp-id",
        value_name = "HOSTNAME",
        conflicts_with = "interactive"
    )]
    rp_id: Option<String>,

    /// Name for the passkey, for example `phone`. Required for an import.
    #[arg(long = "label", value_name = "LABEL")]
    label: Option<String>,

    // Seeds the clone-detection baseline and never affects authorization; see
    // `OperatorApprovalCredential::sign_count`.
    /// Use counter that the enrollment page shows; only for an import, and optional.
    #[arg(
        long = "sign-count",
        value_name = "U32",
        requires = "credential_id_b64url"
    )]
    sign_count: Option<u32>,
}

/// Runs `stellar-agent approve operator`.
///
/// Returns `0` on success, `1` on any error, user cancel, or timeout.
///
/// # Panics
///
/// Never panics.
pub(super) async fn dispatch(args: OperatorArgs) -> i32 {
    match args.subcommand {
        OperatorSubcommand::Enroll(enroll_args) => run_enroll(enroll_args).await,
        OperatorSubcommand::Remove(remove_args) => run_remove(&remove_args),
    }
}

async fn run_enroll(args: EnrollArgs) -> i32 {
    let resolved = match resolve_store_profile(args.profile.as_deref()) {
        Ok(resolved) => resolved,
        Err(code) => return code,
    };
    if args.interactive {
        run_enroll_interactive(resolved, args).await
    } else {
        run_enroll_args(&resolved.name, args)
    }
}

/// Resolves the profile whose operator-credential store a subcommand uses.
///
/// The name becomes the store's file name, so a name that is not a safe
/// path component (an absolute path, a separator, a `..` component) is
/// refused here, before any filesystem work, whether it came from
/// `--profile` or from `STELLAR_AGENT_PROFILE`.
///
/// # Errors
///
/// Renders `validation.config_invalid` and returns exit code `1`.
fn resolve_store_profile(flag: Option<&str>) -> Result<ResolvedProfileName, i32> {
    let resolved = resolve_profile_name(flag);
    if let Err(reason) = validate_path_component_ascii_safe(&resolved.name) {
        let err = WalletError::Validation(ValidationError::ConfigInvalid {
            component: "profile",
            reason: format!("the profile name is not a valid profile name: {reason}"),
        });
        render_json(&Envelope::<()>::err(&err));
        return Err(1);
    }
    Ok(resolved)
}

// ─────────────────────────────────────────────────────────────────────────────
// Argument-import mode
// ─────────────────────────────────────────────────────────────────────────────

/// The operator-credential store file of `profile_name`.
///
/// # Errors
///
/// Renders `approve.operator_store_unavailable` and returns exit code `1`.
fn operator_store_path(profile_name: &str) -> Result<std::path::PathBuf, i32> {
    default_operator_approval_credentials_path(profile_name).map_err(|e| {
        let err = WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("approve.operator_store_unavailable: {e}"),
        });
        render_json(&Envelope::<()>::err(&err));
        1
    })
}

/// Renders the refusal of a failed operator-credential enrollment and
/// returns exit code `1`.
fn enroll_refusal(error: &ApprovalError) -> i32 {
    let detail = match error {
        ApprovalError::DuplicateCredentialId { .. } => {
            "approve.operator_credential_already_enrolled: a credential with this id is already \
             enrolled for this profile"
                .to_owned()
        }
        e => format!("approve.operator_enroll_failed: {e}"),
    };
    render_json(&Envelope::<()>::err(&WalletError::Internal(
        InternalError::UnexpectedState { detail },
    )));
    1
}

fn run_enroll_args(profile_name: &str, args: EnrollArgs) -> i32 {
    let store_path = match operator_store_path(profile_name) {
        Ok(p) => p,
        Err(code) => return code,
    };

    let registered_at_unix_ms = match timefmt::now_unix_ms() {
        Ok(n) => n,
        Err(e) => {
            let err = WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("approve.clock_error: {e}"),
            });
            render_json(&Envelope::<()>::err(&err));
            return 1;
        }
    };

    // The `enroll_mode` ArgGroup plus `credential_id_b64url`'s `requires_all`
    // guarantee all four are present together at parse time whenever this
    // branch runs.
    let (Some(credential_id_b64url), Some(public_key_sec1_b64), Some(rp_id), Some(label)) = (
        args.credential_id_b64url,
        args.public_key_sec1_b64,
        args.rp_id,
        args.label,
    ) else {
        let err = WalletError::Internal(InternalError::UnexpectedState {
            detail: "approve.operator_enroll_args_incomplete: credential-id, public-key, rp-id, \
                     and label must all be supplied together"
                .to_owned(),
        });
        render_json(&Envelope::<()>::err(&err));
        return 1;
    };

    let store = OperatorApprovalCredentialStore::new(store_path);
    let credential = OperatorApprovalCredential {
        credential_id_b64url: credential_id_b64url.clone(),
        public_key_sec1_b64,
        rp_id,
        label,
        registered_at_unix_ms,
        sign_count: args.sign_count,
        source: stellar_agent_core::approval::OperatorCredentialSource::Enrolled,
    };

    match store.enroll(credential) {
        Ok(()) => {
            render_json(&Envelope::ok(EnrollResult {
                credential_id_b64url,
                enrolled: true,
                note: ALLOWLIST_NOTE.to_owned(),
            }));
            0
        }
        Err(ApprovalError::Invalid { reason }) => {
            let err = WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("approve.operator_credential_invalid: {reason}"),
            });
            render_json(&Envelope::<()>::err(&err));
            1
        }
        Err(e) => enroll_refusal(&e),
    }
}

/// JSON success payload for argument-import `approve operator enroll`.
#[derive(Debug, serde::Serialize)]
struct EnrollResult {
    credential_id_b64url: String,
    enrolled: bool,
    note: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// Interactive mode
// ─────────────────────────────────────────────────────────────────────────────

async fn run_enroll_interactive(resolved: ResolvedProfileName, args: EnrollArgs) -> i32 {
    // The confirmation code is typed at this terminal; without one the
    // ceremony could never be confirmed, so nothing starts.
    if !stdin_and_stderr_are_terminals() {
        render_json(&Envelope::<()>::err_raw(
            "approve.operator_enroll_tty_required",
            "interactive enrollment needs a terminal on stdin and stderr to type the \
             confirmation code the enrollment page shows",
        ));
        return 1;
    }

    let profile_name = resolved.name.clone();
    let store_path = match operator_store_path(&profile_name) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let store = OperatorApprovalCredentialStore::new(store_path.clone());

    // A protected refusal or a name mismatch blocks the ceremony.
    // Any other load failure yields the neutral identity.
    let page_identity = match page_identity_from_profile(load_profile_reconciled(&resolved)) {
        Ok(identity) => identity,
        Err(error) => {
            render_json(&Envelope::<()>::err(&error.to_wallet_error()));
            return 1;
        }
    };

    let deadline = match ceremony_deadline(args.timeout_seconds) {
        Ok(deadline) => deadline,
        Err(refusal) => {
            render_json(&refusal);
            return 1;
        }
    };
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let handle = match start_operator_enroll_server(
        store_path,
        profile_name,
        bind_addr,
        args.label.clone(),
        page_identity,
    )
    .await
    {
        Ok(h) => h,
        Err(e) => {
            if let OperatorEnrollStartError::LoopbackPair(pair) = &e {
                crate::common::log_pair_refusal("operator enrollment", pair);
            }
            let err = WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("approve.operator_enroll_interactive_start_failed: {e}"),
            });
            render_json(&Envelope::<()>::err(&err));
            return 1;
        }
    };

    let url = handle.enroll_url();
    print_interactive_startup(&url);

    let end = enroll_until_done(
        handle,
        &url,
        !args.no_open && display_available(),
        private_open::browser_opener,
        deadline,
        tokio::signal::ctrl_c(),
        || read_line_from_terminal("operator-enroll-code"),
    )
    .await;
    report_enrollment_end(end, &store)
}

/// The deadline of a ceremony whose `--timeout-seconds` is `seconds`.
///
/// Callers compute it after their other checks and directly before the server
/// starts. No later step can then fail and leave a running server.
///
/// # Errors
///
/// The refusal envelope of [`checked_timeout_deadline`].
pub(super) fn ceremony_deadline(seconds: u64) -> Result<Instant, Envelope<()>> {
    checked_timeout_deadline(Duration::from_secs(seconds), TIMEOUT_FLAG)
        .map(tokio::time::Instant::into_std)
        .map_err(|error| Envelope::err(&error))
}

/// The command that runs the shared ceremony. The ceremony's debug lines
/// carry that command's log target and prefix.
#[derive(Clone, Copy, Debug)]
pub(super) enum CeremonyLog {
    /// `approve operator enroll --interactive`.
    Operator,
    /// `approve credential enroll`.
    Credential,
}

impl CeremonyLog {
    /// Logs a server shutdown that did not complete cleanly.
    fn shutdown_failed(self, error: &str) {
        match self {
            Self::Operator => tracing::debug!(
                target: "stellar_agent::commands::approve::operator",
                error = %error,
                "approve operator enroll --interactive: shutdown did not complete cleanly"
            ),
            Self::Credential => tracing::debug!(
                target: "stellar_agent::commands::approve::credential",
                error = %error,
                "approval credential enrollment: shutdown did not complete cleanly"
            ),
        }
    }

    /// Logs a redirect file or directory that could not be removed.
    fn cleanup_failed(self, kind: io::ErrorKind) {
        match self {
            Self::Operator => tracing::debug!(
                target: "stellar_agent::commands::approve::operator",
                { error.kind = ?kind },
                "approve operator enroll --interactive: redirect file cleanup failed"
            ),
            Self::Credential => tracing::debug!(
                target: "stellar_agent::commands::approve::credential",
                { error.kind = ?kind },
                "approval credential enrollment: redirect file cleanup failed"
            ),
        }
    }
}

/// The handle operations the shared ceremony loop needs, over both the
/// loopback server and the signed-origin listener.
pub(super) trait EnrollCeremony {
    /// The kind of credential the ceremony enrolls.
    type Kind: EnrollmentKind;
    /// The URL the operator opens.
    fn enroll_url(&self) -> String;
    /// Waits for the verified registration until `deadline`.
    async fn await_completion_until(
        &mut self,
        deadline: Instant,
    ) -> Result<PendingOperatorEnrollment<Self::Kind>, OperatorEnrollAwaitError>;
    /// Stops the server.
    async fn shutdown(self) -> Result<(), String>;
}

impl<K: EnrollmentKind> EnrollCeremony for OperatorEnrollHandle<K> {
    type Kind = K;

    fn enroll_url(&self) -> String {
        Self::enroll_url(self)
    }

    async fn await_completion_until(
        &mut self,
        deadline: Instant,
    ) -> Result<PendingOperatorEnrollment<K>, OperatorEnrollAwaitError> {
        Self::await_completion_until(self, deadline).await
    }

    async fn shutdown(self) -> Result<(), String> {
        Self::shutdown(self)
            .await
            .map_err(|error| error.to_string())
    }
}

/// How an enrollment ceremony ended.
#[derive(Debug)]
pub(super) enum EnrollmentEnd<K: EnrollmentKind> {
    /// The operator typed the page's code before the deadline.
    Confirmed(ConfirmedOperatorEnrollment<K>),
    /// No verified registration arrived before the deadline.
    TimedOut,
    /// The enrollment server failed before a registration arrived.
    Failed(OperatorEnrollAwaitError),
    /// The operator interrupted the browser phase.
    Interrupted,
    /// The typed code was malformed or not the page's.
    Mismatch,
    /// The deadline passed at the prompt.
    Expired,
    /// The prompt ended without a code: end of input or an interrupt.
    Canceled,
    /// Reading the typed code failed.
    ReadFailed(io::Error),
}

/// Runs the started enrollment server until the ceremony ends, then asks for
/// the confirmation code.
///
/// When `open_browser` is set, opens the enrollment URL through a private
/// redirect file first; `opener` receives only the file's URL. When the open
/// fails, the URL printed at startup is the handoff. The ceremony then runs
/// as [`confirm_registration`] describes.
async fn enroll_until_done<Code>(
    handle: OperatorEnrollHandle<RemoteOperatorEnrollment>,
    url: &str,
    open_browser: bool,
    opener: impl FnOnce(&str) -> io::Result<()>,
    deadline: Instant,
    interrupt: impl Future<Output = io::Result<()>>,
    read_code: impl FnOnce() -> Code,
) -> EnrollmentEnd<RemoteOperatorEnrollment>
where
    Code: Future<Output = io::Result<Option<String>>>,
{
    let handoff = if open_browser {
        private_open::open_or_point_to_handoff(url, opener, "the enrollment URL printed above")
    } else {
        None
    };
    confirm_registration(
        handle,
        handoff,
        deadline,
        CeremonyLog::Operator,
        interrupt,
        read_code,
    )
    .await
}

/// Waits for the verified registration, then asks for the page's code.
///
/// `deadline`, computed before the server starts, bounds the browser handoff,
/// the wait for a verified registration and the prompt. The server stops and
/// `handoff`, the redirect file and its directory, is removed as soon as the
/// browser phase ends, an interrupt included. `log` names the command whose
/// debug lines report those cleanups.
///
/// `interrupt` is watched across both phases. `read_code` reads the typed
/// line, `Ok(None)` at end of input; it runs only once a registration is
/// staged, and its future is dropped at the deadline or an interrupt, so a
/// line it reads after that confirms nothing.
pub(super) async fn confirm_registration<Handle, Code>(
    mut handle: Handle,
    handoff: Option<private_open::PrivateOpen>,
    deadline: Instant,
    log: CeremonyLog,
    interrupt: impl Future<Output = io::Result<()>>,
    read_code: impl FnOnce() -> Code,
) -> EnrollmentEnd<Handle::Kind>
where
    Handle: EnrollCeremony,
    Code: Future<Output = io::Result<Option<String>>>,
{
    #[cfg(test)]
    enroll_trace::arm(deadline);
    let interrupt = interrupted(interrupt);
    tokio::pin!(interrupt);
    let staged = tokio::select! {
        result = handle.await_completion_until(deadline) => Some(result),
        () = &mut interrupt => None,
    };
    #[cfg(test)]
    if matches!(staged, Some(Err(OperatorEnrollAwaitError::Timeout))) {
        enroll_trace::decide("registration");
    }
    stop_enrollment(handle, log).await;
    if let Some(handoff) = handoff
        && let Err(e) = handoff.close()
    {
        log.cleanup_failed(e.kind());
    }
    let pending = match staged {
        Some(Ok(pending)) => pending,
        Some(Err(OperatorEnrollAwaitError::Timeout)) => return EnrollmentEnd::TimedOut,
        Some(Err(error)) => return EnrollmentEnd::Failed(error),
        None => return EnrollmentEnd::Interrupted,
    };

    print_confirmation_prompt(pending.label());
    #[cfg(test)]
    enroll_trace::prompt();
    let typed = tokio::select! {
        typed = tokio::time::timeout_at(tokio::time::Instant::from_std(pending.deadline()), read_code()) => typed,
        () = &mut interrupt => return EnrollmentEnd::Canceled,
    };
    let line = match typed {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return EnrollmentEnd::Canceled,
        Ok(Err(error)) => return EnrollmentEnd::ReadFailed(error),
        Err(_elapsed) => {
            #[cfg(test)]
            enroll_trace::decide("prompt");
            return EnrollmentEnd::Expired;
        }
    };
    match pending.confirm(&line, Instant::now()) {
        Ok(confirmed) => EnrollmentEnd::Confirmed(confirmed),
        Err(OperatorEnrollmentConfirmationError::Mismatch) => EnrollmentEnd::Mismatch,
        Err(OperatorEnrollmentConfirmationError::Expired) => EnrollmentEnd::Expired,
    }
}

/// Stops the server; a failed shutdown changes no outcome, since the server
/// writes nothing.
pub(super) async fn stop_enrollment(handle: impl EnrollCeremony, log: CeremonyLog) {
    if let Err(error) = handle.shutdown().await {
        log.shutdown_failed(&error);
    }
}

/// Records the ceremony's deadline, prompt and expiry branch for the tests.
#[cfg(test)]
pub(super) mod enroll_trace {
    use std::{cell::Cell, time::Instant};

    thread_local! {
        static ARMED: Cell<Option<Instant>> = const { Cell::new(None) };
        static PROMPTED: Cell<bool> = const { Cell::new(false) };
        static DECIDED: Cell<Option<(tokio::time::Instant, &'static str)>> = const { Cell::new(None) };
    }
    pub(in super::super) fn reset() {
        ARMED.set(None);
        PROMPTED.set(false);
        DECIDED.set(None);
    }
    pub(super) fn arm(deadline: Instant) {
        ARMED.set(Some(deadline));
    }
    pub(in super::super) fn armed() -> Option<Instant> {
        ARMED.get()
    }
    pub(super) fn prompt() {
        PROMPTED.set(true);
    }
    pub(in super::super) fn prompted() -> bool {
        PROMPTED.get()
    }
    pub(super) fn decide(branch: &'static str) {
        DECIDED.set(Some((tokio::time::Instant::now(), branch)));
    }
    pub(in super::super) fn decided() -> Option<(tokio::time::Instant, &'static str)> {
        DECIDED.get()
    }
}

/// Renders the envelope for how the enrollment ended and returns the exit
/// code: `0` for a persisted credential, `1` otherwise. Only a confirmed
/// enrollment writes the store.
fn report_enrollment_end(
    end: EnrollmentEnd<RemoteOperatorEnrollment>,
    store: &OperatorApprovalCredentialStore,
) -> i32 {
    if let EnrollmentEnd::ReadFailed(error) = &end {
        tracing::debug!(
            target: "stellar_agent::commands::approve::operator",
            { error.kind = ?error.kind() },
            "approve operator enroll --interactive: reading the confirmation code failed"
        );
    }
    let (code, message) = match end {
        EnrollmentEnd::Confirmed(confirmed) => return persist_confirmed(confirmed, store),
        EnrollmentEnd::TimedOut => (
            "approve.operator_enroll_interactive_timeout",
            "no enrollment completed within the timeout",
        ),
        EnrollmentEnd::Failed(e) => {
            let err = WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("approve.operator_enroll_interactive_failed: {e}"),
            });
            render_json(&Envelope::<()>::err(&err));
            return 1;
        }
        EnrollmentEnd::Interrupted => (
            "approve.operator_enroll_interactive_interrupted",
            "the ceremony was interrupted before an enrollment completed",
        ),
        EnrollmentEnd::Mismatch => (
            "approve.operator_enroll_confirmation_mismatch",
            "the code typed is not the one the enrollment page shows; nothing was enrolled",
        ),
        EnrollmentEnd::Expired => (
            "approve.operator_enroll_confirmation_expired",
            "the timeout passed before the confirmation code was typed; nothing was enrolled",
        ),
        EnrollmentEnd::Canceled | EnrollmentEnd::ReadFailed(_) => (
            "approve.operator_enroll_confirmation_canceled",
            "no confirmation code was typed; nothing was enrolled",
        ),
    };
    render_json(&Envelope::<()>::err_raw(code, message));
    1
}

/// Persists the confirmed credential and renders the success envelope from
/// the record written.
fn persist_confirmed(
    confirmed: ConfirmedOperatorEnrollment<RemoteOperatorEnrollment>,
    store: &OperatorApprovalCredentialStore,
) -> i32 {
    match confirmed.persist(store) {
        Ok(cred) => {
            render_json(&Envelope::ok(InteractiveEnrollResult {
                status: "enrolled",
                credential_id_preview: credential_id_preview(&cred.credential_id_b64url),
                label: cred.label,
                rp_id: cred.rp_id,
                sign_count: cred.sign_count,
                note: ALLOWLIST_NOTE.to_owned(),
            }));
            0
        }
        Err(ApprovalError::WriterLocked) => {
            render_json(&Envelope::<()>::err_raw(
                "approval.writer_locked",
                "another process is writing the operator-credential store; nothing was enrolled",
            ));
            1
        }
        Err(e) => enroll_refusal(&e),
    }
}

/// Prints the interactive-ceremony startup guidance to stderr, keeping
/// stdout reserved for the terminal JSON envelope.
#[allow(
    clippy::print_stderr,
    reason = "CLI binary intentional interim guidance; stdout stays JSON-only"
)]
fn print_interactive_startup(url: &str) {
    eprintln!("stellar-agent: interactive operator enrollment ready.");
    eprintln!("  Open this URL and create a passkey: {url}");
    eprintln!(
        "  Remote host? Forward the port over SSH first: ssh -L <port>:127.0.0.1:<port> <user>@<host>"
    );
}

/// Asks for the code the page shows, on stderr.
#[allow(
    clippy::print_stderr,
    reason = "CLI binary intentional prompt; stdout stays JSON-only"
)]
pub(super) fn print_confirmation_prompt(label: &str) {
    eprint!("{}", confirmation_prompt(label));
}

/// The confirmation prompt for a staged credential labelled `label`.
///
/// The label comes from the browser, so it is shown through
/// [`escape_for_terminal`]: a control or format character appears as a
/// visible escape and cannot move the cursor, erase the prompt or reach the
/// terminal's clipboard. The expected code is never part of the prompt.
fn confirmation_prompt(label: &str) -> String {
    format!(
        "stellar-agent: a passkey labelled \"{}\" was registered.\n  \
         Type the confirmation code the enrollment page shows, then press Enter: ",
        escape_for_terminal(label)
    )
}

/// Returns the first 8 characters of `id` (or the whole string if shorter)
/// followed by an ellipsis marker: a short, non-secret preview for the
/// interactive-enrollment summary. Distinct from the first-5-last-5
/// redaction used elsewhere in this crate: a preview for a one-shot success
/// summary has no tamper-evidence requirement to satisfy.
fn credential_id_preview(id: &str) -> String {
    let prefix: String = id.chars().take(8).collect();
    format!("{prefix}...")
}

/// JSON success payload for interactive `approve operator enroll`.
#[derive(Debug, serde::Serialize)]
struct InteractiveEnrollResult {
    status: &'static str,
    credential_id_preview: String,
    label: String,
    rp_id: String,
    sign_count: Option<u32>,
    note: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// Removal
// ─────────────────────────────────────────────────────────────────────────────

/// JSON success payload for `approve operator remove`. Carries no credential
/// id.
#[derive(Debug, serde::Serialize)]
struct RemoveResult {
    removed: bool,
}

fn run_remove(args: &RemoveArgs) -> i32 {
    let profile_name = match resolve_store_profile(args.profile.as_deref()) {
        Ok(resolved) => resolved.name,
        Err(code) => return code,
    };
    match default_operator_approval_credentials_path(&profile_name) {
        Ok(path) => remove_from(
            &OperatorApprovalCredentialStore::new(path),
            &args.credential_id_b64url,
        ),
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(
                "approve.operator_remove_failed",
                format!("the operator-credential store is unavailable: {e}"),
            ));
            1
        }
    }
}

/// Removes `credential_id_b64url` from `store` and renders the result.
fn remove_from(store: &OperatorApprovalCredentialStore, credential_id_b64url: &str) -> i32 {
    match store.remove(credential_id_b64url) {
        Ok(removed) => {
            render_json(&Envelope::ok(RemoveResult { removed }));
            0
        }
        Err(ApprovalError::WriterLocked) => {
            render_json(&Envelope::<()>::err_raw(
                "approval.writer_locked",
                "another process is writing the operator-credential store; nothing was removed",
            ));
            1
        }
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(
                "approve.operator_remove_failed",
                format!("the operator-credential store could not be updated: {e}"),
            ));
            1
        }
    }
}

impl OperatorArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`] falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"`, the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    pub(super) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            OperatorSubcommand::Enroll(a) => a.profile.as_deref(),
            OperatorSubcommand::Remove(a) => a.profile.as_deref(),
        }
    }
}

fn page_identity_from_profile(
    loaded: Result<
        stellar_agent_core::profile::schema::Profile,
        crate::common::profile_access::ProfileAccessError,
    >,
) -> Result<PageIdentity, crate::common::profile_access::ProfileAccessError> {
    match loaded {
        Ok(profile) => Ok(page_identity_for(&profile)),
        Err(error) if error.requires_refusal() => Err(error),
        Err(_) => Ok(PageIdentity::neutral()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;
    use clap::Parser;

    #[test]
    fn operator_page_identity_preserves_protected_refusals() {
        for error in crate::common::profile_access::protected_load_errors_for_test() {
            let expected = error.code();
            let result = page_identity_from_profile(Err(error));
            let error = result.expect_err("protected refusal was swallowed");
            assert_eq!(error.code(), expected);
        }
    }

    /// A started enrollment server on a temporary store, with its URL and
    /// bootstrap token.
    async fn start_test_enrollment(
        dir: &tempfile::TempDir,
    ) -> (
        OperatorEnrollHandle<RemoteOperatorEnrollment>,
        String,
        String,
    ) {
        let handle = start_operator_enroll_server(
            dir.path().join("enroll-test.toml"),
            "enroll-test".to_owned(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            None,
            PageIdentity::neutral(),
        )
        .await
        .unwrap();
        let url = handle.enroll_url();
        let token = handle.bootstrap_token_hex().to_owned();
        (handle, url, token)
    }

    /// The enrollment phase hands the browser only the private redirect
    /// file's URL and keeps the file while the ceremony waits. An interrupt
    /// ends the wait; the server stops, the file and its directory are
    /// removed, and the command exits `1`. A failed open makes one attempt
    /// with the file URL and leaves nothing behind; `--no-open` opens nothing.
    /// A failed redirect cleanup or shutdown is logged under the operator
    /// command's target.
    #[tokio::test(flavor = "current_thread")]
    async fn operator_enroll_uses_private_open() {
        use crate::common::private_open::handoff_probe::HandoffProbe;
        // Far beyond the test's bound: only the interrupt can end the wait.
        let ceremony = Duration::from_secs(3600);
        let bound = Duration::from_secs(30);
        let dir = tempfile::tempdir().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("enroll-test.toml"));

        let (handle, url, token) = start_test_enrollment(&dir).await;
        let listener_tasks = handle.listener_tasks();
        let probe = HandoffProbe::default();
        let end = tokio::time::timeout(
            bound,
            enroll_until_done(
                handle,
                &url,
                true,
                probe.opener(Ok(())),
                Instant::now() + ceremony,
                probe.interrupt(),
                never_typed,
            ),
        )
        .await
        .expect("the interrupt ends the enrollment wait");
        assert!(matches!(end, EnrollmentEnd::Interrupted), "{end:?}");
        probe.assert_private_handoff(&url, &token);
        crate::common::test_support::assert_listeners_stopped(&listener_tasks, 2);
        crate::common::render::take_rendered_for_test();
        assert_eq!(report_enrollment_end(end, &store), 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert_eq!(rendered[0]["ok"], false, "{rendered:?}");
        assert_eq!(
            rendered[0]["error"]["code"], "approve.operator_enroll_interactive_interrupted",
            "{rendered:?}"
        );
        assert_eq!(
            rendered[0]["error"]["message"],
            "the ceremony was interrupted before an enrollment completed",
            "{rendered:?}"
        );

        let (handle, url, token) = start_test_enrollment(&dir).await;
        let probe = HandoffProbe::default();
        let listener_tasks = handle.listener_tasks();
        let end = tokio::time::timeout(
            bound,
            enroll_until_done(
                handle,
                &url,
                true,
                probe.opener(Err(io::Error::other("no browser"))),
                Instant::now() + ceremony,
                probe.interrupt(),
                never_typed,
            ),
        )
        .await
        .expect("the interrupt ends the enrollment wait");
        assert!(matches!(end, EnrollmentEnd::Interrupted), "{end:?}");
        probe.assert_failed_open_left_nothing(&token);
        crate::common::test_support::assert_listeners_stopped(&listener_tasks, 2);

        let (handle, url, _token) = start_test_enrollment(&dir).await;
        let listener_tasks = handle.listener_tasks();
        let probe = HandoffProbe::default();
        let end = tokio::time::timeout(
            bound,
            enroll_until_done(
                handle,
                &url,
                false,
                probe.opener(Ok(())),
                Instant::now() + ceremony,
                probe.interrupt(),
                never_typed,
            ),
        )
        .await
        .expect("the interrupt ends the enrollment wait");
        assert!(matches!(end, EnrollmentEnd::Interrupted), "{end:?}");
        assert!(probe.launched().is_empty());
        crate::common::test_support::assert_listeners_stopped(&listener_tasks, 2);

        // A redirect directory that cannot be removed and a failed shutdown
        // change no outcome; both are logged under this command's target.
        let (handle, url, _token) = start_test_enrollment(&dir).await;
        let redirect = std::cell::RefCell::new(None);
        let (end, _, logs) =
            crate::commands::approve::credential::signed_tests::capture_enroll_output(async {
                let end = enroll_until_done(
                    handle,
                    &url,
                    true,
                    |file_url: &str| {
                        let file = url::Url::parse(file_url).unwrap().to_file_path().unwrap();
                        std::fs::write(file.with_file_name("stray"), b"").unwrap();
                        *redirect.borrow_mut() = Some(file);
                        Ok(())
                    },
                    Instant::now() + ceremony,
                    async { Ok(()) },
                    never_typed,
                )
                .await;
                let failing = crate::commands::approve::credential::tests::FailingShutdown;
                stop_enrollment(failing, CeremonyLog::Operator).await;
                end
            })
            .await;
        assert!(matches!(end, EnrollmentEnd::Interrupted), "{end:?}");
        for event in [
            "redirect file cleanup failed error.kind=",
            "shutdown did not complete cleanly error=",
        ] {
            let line = format!(
                "stellar_agent::commands::approve::operator: approve operator enroll --interactive: {event}"
            );
            assert!(logs.contains(&line), "{logs}");
        }
        let directory = redirect.take().unwrap().parent().unwrap().to_owned();
        std::fs::remove_file(directory.join("stray")).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }

    /// A code reader the test never answers.
    fn never_typed() -> impl Future<Output = io::Result<Option<String>>> {
        std::future::pending()
    }

    /// What the operator does at the prompt in one interactive case.
    enum Typing {
        /// Types the page's code, in upper case with spaces for separators.
        PageCode,
        /// Types a well-formed code that is not the page's.
        OtherCode,
        /// Types something that is not a code.
        Garbage,
        /// Closes stdin.
        EndOfInput,
        /// The terminal read fails.
        ReadError,
        /// Presses Ctrl-C at the prompt, once the ceremony has asked for the
        /// code.
        Interrupt,
        /// Types nothing until the deadline passes.
        Nothing,
    }

    /// Runs one interactive ceremony against a real enrollment server: a
    /// software authenticator registers over the server's challenge through
    /// the page's HTTP calls, then `typing` happens at the prompt. A typed
    /// value waits in a channel until the ceremony reads it; Ctrl-C is sent
    /// only after the ceremony has called the code reader, so it lands at
    /// the prompt and not in the browser phase. Returns the end, the store,
    /// and the registrar.
    async fn interactive_case(
        dir: &tempfile::TempDir,
        typing: Typing,
        timeout: Duration,
    ) -> (
        EnrollmentEnd<RemoteOperatorEnrollment>,
        OperatorApprovalCredentialStore,
        stellar_agent_approval_ui::operator_enroll::test_support::SoftwareRegistrar,
    ) {
        use stellar_agent_approval_ui::operator_enroll::test_support::{
            EnrollmentClient, SoftwareRegistrar,
        };
        let store = OperatorApprovalCredentialStore::new(dir.path().join("enroll-test.toml"));
        let (handle, url, token) = start_test_enrollment(dir).await;
        let addr = handle.local_addr();
        let listener_tasks = handle.listener_tasks();
        let registrar = SoftwareRegistrar::new([0x21; 32], vec![0x5a; 20]);
        let (typed_tx, typed_rx) = tokio::sync::oneshot::channel::<io::Result<Option<String>>>();
        let (interrupt_tx, interrupt_rx) = tokio::sync::oneshot::channel::<()>();
        let interrupt = async move {
            if interrupt_rx.await.is_ok() {
                Ok(())
            } else {
                std::future::pending().await
            }
        };
        let (prompt_tx, prompt_rx) = tokio::sync::oneshot::channel::<()>();
        // The ceremony calls the reader once it shows the prompt; the call
        // tells the driver the prompt is up. A dropped typing sender means
        // the operator types nothing.
        let read_code = move || {
            let _ = prompt_tx.send(());
            async move {
                match typed_rx.await {
                    Ok(typed) => typed,
                    Err(_) => std::future::pending().await,
                }
            }
        };
        let driver = {
            let store = OperatorApprovalCredentialStore::new(dir.path().join("enroll-test.toml"));
            let registrar = &registrar;
            async move {
                let client = EnrollmentClient::connect(addr, &token).await.unwrap();
                let (reply, code) = client.register(registrar, "laptop").await.unwrap();
                assert_eq!(reply.status, 200, "{reply:?}");
                assert_eq!(reply.json()["status"], "awaiting_confirmation");
                assert!(store.list().unwrap().is_empty(), "staged, not stored");
                let typed = match typing {
                    Typing::PageCode => Some(Ok(Some(code.to_uppercase().replace('-', " ")))),
                    Typing::OtherCode => {
                        let mut other = code.into_bytes();
                        other[0] = if other[0] == b'0' { b'1' } else { b'0' };
                        Some(Ok(Some(String::from_utf8(other).unwrap())))
                    }
                    Typing::Garbage => Some(Ok(Some("yes".to_owned()))),
                    Typing::EndOfInput => Some(Ok(None)),
                    Typing::ReadError => Some(Err(io::Error::other("terminal gone"))),
                    Typing::Interrupt => {
                        prompt_rx.await.expect("the ceremony reaches the prompt");
                        interrupt_tx.send(()).unwrap();
                        None
                    }
                    Typing::Nothing => None,
                };
                if let Some(typed) = typed {
                    let _ = typed_tx.send(typed);
                }
            }
        };
        let ceremony = enroll_until_done(
            handle,
            &url,
            false,
            |_| Ok(()),
            Instant::now() + timeout,
            interrupt,
            read_code,
        );
        let (end, ()) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(ceremony, driver)
        })
        .await
        .expect("the ceremony ends");
        crate::common::test_support::assert_listeners_stopped(&listener_tasks, 2);
        (end, store, registrar)
    }

    /// Only the page's code, typed before the deadline, persists the exact
    /// candidate, once. A different or malformed code, end of input, a
    /// read failure, Ctrl-C at the prompt, and the deadline each write
    /// nothing and exit `1` with their own code; a read failure is logged
    /// under the operator command's target. No registration before the
    /// deadline and a failed server each exit `1` with their own code.
    #[tokio::test(flavor = "current_thread")]
    async fn interactive_enrollment_requires_matching_terminal_code() {
        for (typing, expected) in [
            (
                Typing::OtherCode,
                "approve.operator_enroll_confirmation_mismatch",
            ),
            (
                Typing::Garbage,
                "approve.operator_enroll_confirmation_mismatch",
            ),
            (
                Typing::EndOfInput,
                "approve.operator_enroll_confirmation_canceled",
            ),
            (
                Typing::ReadError,
                "approve.operator_enroll_confirmation_canceled",
            ),
            (
                Typing::Interrupt,
                "approve.operator_enroll_confirmation_canceled",
            ),
            (
                Typing::Nothing,
                "approve.operator_enroll_confirmation_expired",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let timeout = if matches!(typing, Typing::Nothing) {
                Duration::from_secs(3)
            } else {
                Duration::from_secs(30)
            };
            let read_error = matches!(typing, Typing::ReadError);
            let (end, store, _) = interactive_case(&dir, typing, timeout).await;
            crate::common::render::take_rendered_for_test();
            let mut exit = None;
            let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
                exit = Some(report_enrollment_end(end, &store));
            });
            assert_eq!(exit, Some(1), "{expected}");
            let read_failed = "stellar_agent::commands::approve::operator: approve operator enroll \
                               --interactive: reading the confirmation code failed error.kind=";
            assert_eq!(logs.contains(read_failed), read_error, "{logs}");
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(rendered.len(), 1, "{rendered:?}");
            assert_eq!(rendered[0]["error"]["code"], expected, "{rendered:?}");
            assert!(store.list().unwrap().is_empty(), "{expected}");
        }

        // No registration before the deadline ends with the timeout code; a
        // server failure renders its own detail. Neither writes the store.
        let dir = tempfile::tempdir().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("enroll-test.toml"));
        let (handle, url, _token) = start_test_enrollment(&dir).await;
        let end = enroll_until_done(
            handle,
            &url,
            false,
            |_| Ok(()),
            Instant::now() + Duration::from_secs(1),
            std::future::pending(),
            never_typed,
        )
        .await;
        assert!(matches!(end, EnrollmentEnd::TimedOut), "{end:?}");
        crate::common::render::take_rendered_for_test();
        assert_eq!(report_enrollment_end(end, &store), 1);
        let failed = EnrollmentEnd::Failed(OperatorEnrollAwaitError::SenderDropped);
        assert_eq!(report_enrollment_end(failed, &store), 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 2, "{rendered:?}");
        assert_eq!(
            rendered[0]["error"]["code"], "approve.operator_enroll_interactive_timeout",
            "{rendered:?}"
        );
        assert_eq!(
            rendered[0]["error"]["message"], "no enrollment completed within the timeout",
            "{rendered:?}"
        );
        assert_eq!(
            rendered[1]["error"]["code"], "internal.unexpected_state",
            "{rendered:?}"
        );
        let detail = "approve.operator_enroll_interactive_failed: operator-enroll server exited \
                      before an enrollment completed";
        assert!(
            rendered[1]["error"]["message"]
                .as_str()
                .unwrap()
                .contains(detail),
            "{rendered:?}"
        );
        assert!(store.list().unwrap().is_empty());

        let dir = tempfile::tempdir().unwrap();
        let (end, store, registrar) =
            interactive_case(&dir, Typing::PageCode, Duration::from_secs(30)).await;
        assert!(matches!(end, EnrollmentEnd::Confirmed(_)), "{end:?}");
        crate::common::render::take_rendered_for_test();
        assert_eq!(report_enrollment_end(end, &store), 0);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered[0]["ok"], true, "{rendered:?}");
        assert_eq!(rendered[0]["data"]["status"], "enrolled");
        assert_eq!(rendered[0]["data"]["rp_id"], "localhost");
        assert_eq!(rendered[0]["data"]["label"], "laptop");
        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0].credential_id_b64url,
            registrar.credential_id_b64url()
        );
        assert_eq!(
            listed[0].public_key_sec1_b64,
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                registrar.public_key_sec1()
            )
        );
        assert_eq!(listed[0].rp_id, "localhost");
        assert_eq!(listed[0].label, "laptop");
        assert_eq!(listed[0].sign_count, Some(0));
        assert!(
            !rendered[0]
                .to_string()
                .contains(&registrar.credential_id_b64url()),
            "the summary carries only a preview of the id"
        );
    }

    /// Without a terminal on stdin and stderr the command refuses before it
    /// resolves a store or starts a server.
    #[tokio::test(flavor = "current_thread")]
    async fn interactive_enrollment_requires_a_terminal() {
        for streams in [(false, true), (true, false), (false, false)] {
            let _tty = crate::common::tty::tests::test_tty(streams.0, streams.1);
            // A one-second timeout keeps a ceremony that wrongly starts short.
            let args = Wrap::try_parse_from([
                "prog",
                "--interactive",
                "--no-open",
                "--timeout-seconds",
                "1",
            ])
            .unwrap()
            .args;
            crate::common::render::take_rendered_for_test();
            let resolved = resolve_profile_name(Some("enroll-tty-test"));
            assert_eq!(run_enroll_interactive(resolved, args).await, 1);
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(rendered.len(), 1, "{rendered:?}");
            assert_eq!(
                rendered[0]["error"]["code"], "approve.operator_enroll_tty_required",
                "{streams:?}"
            );
        }
    }

    /// A timeout that no deadline can represent refuses, and no server runs
    /// afterwards.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn an_unrepresentable_timeout_starts_no_server() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let _tty = crate::common::tty::tests::test_tty(true, true);
        let timeout = u64::MAX.to_string();
        let args =
            Wrap::try_parse_from(["prog", "--interactive", "--no-open", TIMEOUT_FLAG, &timeout])
                .unwrap()
                .args;
        crate::common::render::take_rendered_for_test();
        let resolved = resolve_profile_name(Some("enroll-timeout-test"));
        assert_eq!(run_enroll_interactive(resolved, args).await, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        let error = &rendered[0]["error"];
        assert_eq!(error["code"], "validation.config_invalid", "{error}");
        let message = error["message"].as_str().unwrap();
        assert!(
            message.contains(TIMEOUT_FLAG)
                && message.contains("cannot be represented as a deadline"),
            "{message}"
        );
        let metrics = tokio::runtime::Handle::current().metrics();
        assert_eq!(metrics.num_alive_tasks(), 0, "a listener task remains");
    }

    #[derive(Debug, Parser)]
    struct WrapRemove {
        #[command(flatten)]
        args: RemoveArgs,
    }

    /// `remove` parses its exact flags, removes only from the named store,
    /// reports `false` for an absent id, and writes nothing while another
    /// writer holds the store's lock.
    #[test]
    fn operator_remove_is_idempotent_and_profile_scoped() {
        let parsed = WrapRemove::try_parse_from([
            "prog",
            "--credential-id",
            "-AbCdEfGhIjKlMnOpQrStU",
            "--profile",
            "laptop",
        ])
        .unwrap();
        assert_eq!(parsed.args.credential_id_b64url, "-AbCdEfGhIjKlMnOpQrStU");
        assert_eq!(parsed.args.profile.as_deref(), Some("laptop"));
        assert!(WrapRemove::try_parse_from(["prog"]).is_err());
        assert!(WrapRemove::try_parse_from(["prog", "--credential-id", "A", "--force"]).is_err());
        let operator = OperatorArgs {
            subcommand: OperatorSubcommand::Remove(parsed.args),
        };
        assert_eq!(operator.profile_flag(), Some("laptop"));

        let dir = tempfile::tempdir().unwrap();
        let credential = |seed: u8| OperatorApprovalCredential {
            credential_id_b64url: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                [seed; 16],
            ),
            public_key_sec1_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                {
                    let mut key = [seed; 65];
                    key[0] = 0x04;
                    key
                },
            ),
            rp_id: "localhost".to_owned(),
            label: "laptop".to_owned(),
            registered_at_unix_ms: 1,
            sign_count: None,
            source: stellar_agent_core::approval::OperatorCredentialSource::Enrolled,
        };
        let first = OperatorApprovalCredentialStore::new(dir.path().join("first.toml"));
        let second = OperatorApprovalCredentialStore::new(dir.path().join("second.toml"));
        first.enroll(credential(1)).unwrap();
        first.enroll(credential(2)).unwrap();
        second.enroll(credential(1)).unwrap();
        let id = credential(1).credential_id_b64url;

        crate::common::render::take_rendered_for_test();
        assert_eq!(remove_from(&first, &id), 0);
        assert_eq!(remove_from(&first, &id), 0);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered[0]["data"], serde_json::json!({"removed": true}));
        assert_eq!(rendered[1]["data"], serde_json::json!({"removed": false}));
        assert!(!rendered[0].to_string().contains(&id));
        assert_eq!(first.list().unwrap(), vec![credential(2)]);
        assert_eq!(
            second.list().unwrap(),
            vec![credential(1)],
            "another profile is untouched"
        );

        let before = std::fs::read(dir.path().join("second.toml")).unwrap();
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.path().join("second.toml.lock"))
            .unwrap();
        lock.try_lock().unwrap();
        assert_eq!(remove_from(&second, &id), 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered[0]["error"]["code"], "approval.writer_locked");
        assert_eq!(
            std::fs::read(dir.path().join("second.toml")).unwrap(),
            before
        );
        drop(lock);
        assert_eq!(remove_from(&second, &id), 0);
        assert!(second.list().unwrap().is_empty());
    }

    /// A credential record for the `run_remove` tests.
    fn remove_test_credential(seed: u8) -> OperatorApprovalCredential {
        let mut key = [seed; 65];
        key[0] = 0x04;
        OperatorApprovalCredential {
            credential_id_b64url: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                [seed; 16],
            ),
            public_key_sec1_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                key,
            ),
            rp_id: "localhost".to_owned(),
            label: "laptop".to_owned(),
            registered_at_unix_ms: 1,
            sign_count: None,
            source: stellar_agent_core::approval::OperatorCredentialSource::Enrolled,
        }
    }

    /// Every file under `root` with its bytes, by path relative to `root`.
    fn tree_snapshot(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut found = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    found.push((path.strip_prefix(root).unwrap().to_path_buf(), bytes));
                }
            }
        }
        found.sort();
        found
    }

    /// Sets `STELLAR_AGENT_PROFILE`; the caller holds a
    /// `ProfileEnvVarGuard`, which restores the variable, and is `#[serial]`.
    #[allow(
        unsafe_code,
        reason = "test-only process environment mutation; serialised by #[serial]"
    )]
    fn set_profile_env(name: &str) {
        // SAFETY: serialised by #[serial]; the caller's guard restores the
        // variable when it drops.
        unsafe {
            std::env::set_var("STELLAR_AGENT_PROFILE", name);
        }
    }

    /// A profile name that is not a safe path component refuses with
    /// `validation.config_invalid`, by flag and by `STELLAR_AGENT_PROFILE`,
    /// and nothing anywhere is created, changed or removed: not the store
    /// the name points at outside the credential directory, not its lock
    /// sidecar, not the credential directory itself.
    #[test]
    #[serial_test::serial]
    fn operator_remove_refuses_an_unsafe_profile_name() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let outside = home.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let victim = OperatorApprovalCredentialStore::new(outside.join("victim.toml"));
        victim.enroll(remove_test_credential(1)).unwrap();
        let id = remove_test_credential(1).credential_id_b64url;
        let before = tree_snapshot(home.path());

        let absolute = outside.join("victim").to_str().unwrap().to_owned();
        let names = [
            "../outside/victim".to_owned(),
            absolute,
            "nested/victim".to_owned(),
            "..".to_owned(),
        ];
        for name in &names {
            for by_env in [false, true] {
                let args = if by_env {
                    set_profile_env(name);
                    RemoveArgs {
                        profile: None,
                        credential_id_b64url: id.clone(),
                    }
                } else {
                    RemoveArgs {
                        profile: Some(name.clone()),
                        credential_id_b64url: id.clone(),
                    }
                };
                crate::common::render::take_rendered_for_test();
                assert_eq!(run_remove(&args), 1, "{name} by_env={by_env}");
                let rendered = crate::common::render::take_rendered_for_test();
                assert_eq!(rendered.len(), 1, "{rendered:?}");
                assert_eq!(
                    rendered[0]["error"]["code"], "validation.config_invalid",
                    "{name} by_env={by_env}: {rendered:?}"
                );
            }
        }
        assert_eq!(tree_snapshot(home.path()), before, "nothing was touched");
        assert!(!home.path().join("operator-approval-credentials").exists());
        assert_eq!(victim.list().unwrap(), vec![remove_test_credential(1)]);
    }

    /// `enroll` applies the same profile-name rule as `remove`, by flag and
    /// by `STELLAR_AGENT_PROFILE`, in both modes, and creates nothing.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn operator_enroll_refuses_an_unsafe_profile_name() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let credential = remove_test_credential(3);
        for by_env in [false, true] {
            for interactive in [false, true] {
                let mut argv = vec!["prog".to_owned()];
                if by_env {
                    set_profile_env("../escape");
                } else {
                    argv.extend(["--profile".to_owned(), "../escape".to_owned()]);
                }
                if interactive {
                    argv.extend(["--interactive".to_owned(), "--no-open".to_owned()]);
                } else {
                    argv.extend([
                        "--credential-id".to_owned(),
                        credential.credential_id_b64url.clone(),
                        "--public-key".to_owned(),
                        credential.public_key_sec1_b64.clone(),
                        "--rp-id".to_owned(),
                        "localhost".to_owned(),
                        "--label".to_owned(),
                        "laptop".to_owned(),
                    ]);
                }
                let args = Wrap::try_parse_from(argv).unwrap().args;
                crate::common::render::take_rendered_for_test();
                assert_eq!(run_enroll(args).await, 1);
                let rendered = crate::common::render::take_rendered_for_test();
                assert_eq!(rendered.len(), 1, "{rendered:?}");
                assert_eq!(
                    rendered[0]["error"]["code"], "validation.config_invalid",
                    "by_env={by_env} interactive={interactive}: {rendered:?}"
                );
            }
        }
        assert!(
            tree_snapshot(home.path()).iter().all(|(path, _)| path
                == std::path::Path::new(stellar_agent_test_support::sandbox::MARKER)),
            "nothing was created"
        );
        assert_eq!(
            std::fs::read_dir(home.path())
                .unwrap()
                .filter(|entry| entry.as_ref().unwrap().file_name()
                    != stellar_agent_test_support::sandbox::MARKER)
                .count(),
            0
        );
    }

    /// Argument import refuses a label that holds a control character
    /// through the store's own check and creates no store file.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn operator_import_refuses_a_label_with_a_control_character() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let credential = remove_test_credential(4);
        let args = Wrap::try_parse_from([
            "prog",
            "--profile",
            "import-label",
            "--credential-id",
            &credential.credential_id_b64url,
            "--public-key",
            &credential.public_key_sec1_b64,
            "--rp-id",
            "localhost",
            "--label",
            "lap\u{1b}[2Ktop",
        ])
        .unwrap()
        .args;
        crate::common::render::take_rendered_for_test();
        assert_eq!(run_enroll(args).await, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert_eq!(
            rendered[0]["error"]["code"], "internal.unexpected_state",
            "{rendered:?}"
        );
        assert!(
            rendered[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("approve.operator_credential_invalid"),
            "{rendered:?}"
        );
        assert!(
            !default_operator_approval_credentials_path("import-label")
                .unwrap()
                .exists()
        );
        assert_eq!(
            std::fs::read_dir(home.path())
                .unwrap()
                .filter(|entry| entry.as_ref().unwrap().file_name()
                    != stellar_agent_test_support::sandbox::MARKER)
                .count(),
            0,
            "nothing was created"
        );
    }

    /// A duplicate credential ID reports
    /// `approve.operator_credential_already_enrolled`, and any other store
    /// refusal `approve.operator_enroll_failed`.
    #[test]
    fn enroll_refusals_name_their_detail_codes() {
        for (error, code) in [
            (
                ApprovalError::DuplicateCredentialId {
                    credential_id_redacted: "abcde...vwxyz".to_owned(),
                },
                "approve.operator_credential_already_enrolled",
            ),
            (
                ApprovalError::WriterLocked,
                "approve.operator_enroll_failed",
            ),
        ] {
            crate::common::render::take_rendered_for_test();
            assert_eq!(enroll_refusal(&error), 1);
            let rendered = crate::common::render::take_rendered_for_test();
            let message = rendered[0]["error"]["message"].as_str().unwrap();
            assert!(message.contains(code), "{message}");
        }
    }

    /// `run_remove` edits the store of the profile it resolves: `--profile`
    /// first, then `STELLAR_AGENT_PROFILE`, and the flag wins over the
    /// variable. The stores of the other profiles keep their record.
    #[test]
    #[serial_test::serial]
    fn operator_remove_selects_the_resolved_profile_store() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let store = |name: &str| {
            OperatorApprovalCredentialStore::new(
                default_operator_approval_credentials_path(name).unwrap(),
            )
        };
        assert!(
            store("alpha")
                .path()
                .starts_with(home.path().join("operator-approval-credentials"))
        );
        for name in ["alpha", "beta", "default"] {
            store(name).enroll(remove_test_credential(1)).unwrap();
        }
        let id = remove_test_credential(1).credential_id_b64url;
        let holds = |name: &str| !store(name).list().unwrap().is_empty();

        let remove = |profile: Option<&str>| {
            crate::common::render::take_rendered_for_test();
            let code = run_remove(&RemoveArgs {
                profile: profile.map(str::to_owned),
                credential_id_b64url: id.clone(),
            });
            let rendered = crate::common::render::take_rendered_for_test();
            (code, rendered[0]["data"]["removed"].clone())
        };

        assert_eq!(remove(Some("alpha")), (0, serde_json::json!(true)));
        assert!(!holds("alpha"));
        assert!(holds("beta") && holds("default"));

        set_profile_env("beta");
        assert_eq!(remove(None), (0, serde_json::json!(true)));
        assert!(!holds("beta"));
        assert!(holds("default"));

        assert_eq!(remove(Some("default")), (0, serde_json::json!(true)));
        assert!(!holds("default"));
    }

    /// A browser-supplied label reaches the terminal only escaped: ANSI and
    /// OSC sequences, carriage return, bell and C1 controls appear as
    /// visible escapes, and the prompt holds no control character other than
    /// its own line break.
    #[test]
    fn confirmation_prompt_escapes_a_hostile_label() {
        let hostile = "laptop\u{1b}[2K\u{1b}[1A\rok\u{07}\u{1b}]52;c;ZXZpbA==\u{07}\u{9b}2J";
        let prompt = confirmation_prompt(hostile);
        assert_eq!(
            prompt,
            "stellar-agent: a passkey labelled \
             \"laptop\\u{1b}[2K\\u{1b}[1A\\rok\\u{7}\\u{1b}]52;c;ZXZpbA==\\u{7}\\u{9b}2J\" \
             was registered.\n  Type the confirmation code the enrollment page shows, then \
             press Enter: "
        );
        assert!(
            prompt.chars().all(|c| c == '\n' || !c.is_control()),
            "{prompt:?}"
        );
        assert_eq!(
            confirmation_prompt("laptop"),
            "stellar-agent: a passkey labelled \"laptop\" was registered.\n  Type the \
             confirmation code the enrollment page shows, then press Enter: "
        );
    }

    #[derive(Debug, Parser)]
    struct Wrap {
        #[command(flatten)]
        args: EnrollArgs,
    }

    #[test]
    fn parses_hyphen_prefixed_credential_id() {
        let credential_id = "-AbCdEfGhIjKlMnOpQrStU";
        let parsed = Wrap::try_parse_from([
            "prog",
            "--credential-id",
            credential_id,
            "--public-key",
            "BBBBBBBB",
            "--rp-id",
            "wallet.internal",
            "--label",
            "laptop",
        ])
        .expect("hyphen-prefixed credential id parses");
        assert_eq!(
            parsed.args.credential_id_b64url.as_deref(),
            Some(credential_id)
        );

        let error = Wrap::try_parse_from([
            "prog",
            "--credential-id",
            "--public-key",
            "BBBBBBBB",
            "--rp-id",
            "wallet.internal",
            "--label",
            "laptop",
        ])
        .expect_err("a consumed public-key flag leaves an unexpected value");
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn parses_required_flags() {
        let w = Wrap::try_parse_from([
            "prog",
            "--credential-id",
            "AAAAAAAAAAAAAAAAAAAAAA",
            "--public-key",
            "BBBBBBBB",
            "--rp-id",
            "wallet.internal",
            "--label",
            "laptop",
        ])
        .expect("flags parse");
        assert_eq!(
            w.args.credential_id_b64url.as_deref(),
            Some("AAAAAAAAAAAAAAAAAAAAAA")
        );
        assert_eq!(w.args.public_key_sec1_b64.as_deref(), Some("BBBBBBBB"));
        assert_eq!(w.args.rp_id.as_deref(), Some("wallet.internal"));
        assert_eq!(w.args.label.as_deref(), Some("laptop"));
        assert!(!w.args.interactive);
        assert_eq!(w.args.sign_count, None);
    }

    #[test]
    fn missing_required_flag_fails() {
        let result = Wrap::try_parse_from(["prog", "--credential-id", "AAAA"]);
        assert!(result.is_err());
    }

    #[test]
    fn neither_interactive_nor_credential_id_fails() {
        let result = Wrap::try_parse_from(["prog"]);
        assert!(result.is_err());
    }

    #[test]
    fn interactive_alone_parses() {
        let w = Wrap::try_parse_from(["prog", "--interactive"]).expect("flags parse");
        assert!(w.args.interactive);
        assert_eq!(w.args.credential_id_b64url, None);
    }

    #[test]
    fn interactive_with_credential_id_fails() {
        let result = Wrap::try_parse_from([
            "prog",
            "--interactive",
            "--credential-id",
            "AAAAAAAAAAAAAAAAAAAAAA",
            "--public-key",
            "BBBBBBBB",
            "--rp-id",
            "wallet.internal",
            "--label",
            "laptop",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn interactive_with_public_key_fails() {
        let result = Wrap::try_parse_from(["prog", "--interactive", "--public-key", "BBBBBBBB"]);
        assert!(result.is_err());
    }

    #[test]
    fn interactive_with_rp_id_fails() {
        let result = Wrap::try_parse_from(["prog", "--interactive", "--rp-id", "wallet.internal"]);
        assert!(result.is_err());
    }

    #[test]
    fn interactive_with_label_succeeds() {
        let w = Wrap::try_parse_from(["prog", "--interactive", "--label", "laptop"])
            .expect("flags parse");
        assert!(w.args.interactive);
        assert_eq!(w.args.label.as_deref(), Some("laptop"));
    }

    #[test]
    fn interactive_with_no_open_succeeds() {
        let w = Wrap::try_parse_from(["prog", "--interactive", "--no-open"]).expect("flags parse");
        assert!(w.args.interactive);
        assert!(w.args.no_open);
    }

    #[test]
    fn no_open_in_argument_mode_parses_but_is_unused() {
        let w = Wrap::try_parse_from([
            "prog",
            "--credential-id",
            "AAAAAAAAAAAAAAAAAAAAAA",
            "--public-key",
            "BBBBBBBB",
            "--rp-id",
            "wallet.internal",
            "--label",
            "laptop",
            "--no-open",
        ])
        .expect("flags parse");
        assert!(w.args.no_open);
        assert!(!w.args.interactive);
    }

    #[test]
    fn sign_count_with_args_parses() {
        let w = Wrap::try_parse_from([
            "prog",
            "--credential-id",
            "AAAAAAAAAAAAAAAAAAAAAA",
            "--public-key",
            "BBBBBBBB",
            "--rp-id",
            "wallet.internal",
            "--label",
            "laptop",
            "--sign-count",
            "42",
        ])
        .expect("flags parse");
        assert_eq!(w.args.sign_count, Some(42));
    }

    #[test]
    fn sign_count_without_credential_id_fails() {
        let result = Wrap::try_parse_from(["prog", "--interactive", "--sign-count", "42"]);
        assert!(result.is_err());
    }

    #[test]
    fn credential_id_preview_truncates_to_eight_chars() {
        assert_eq!(
            credential_id_preview("AAAAAAAAAAAAAAAAAAAAAA"),
            "AAAAAAAA..."
        );
    }

    #[test]
    fn credential_id_preview_handles_short_ids() {
        assert_eq!(credential_id_preview("AB"), "AB...");
    }
}
