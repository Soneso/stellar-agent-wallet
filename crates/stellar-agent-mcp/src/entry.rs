//! The MCP server role of the `stellar-agent` executable: hardening,
//! arguments, start order, shutdown and exit codes.
//!
//! The start refuses what the profile file alone decides before it reads the
//! keyring. A halted profile, and a mainnet profile in a build without
//! mainnet writes, still starts for inspection; each write tool refuses in
//! its own call.
//!
//! `stdout` carries only the protocol once the server runs. Logs go to
//! `stderr`, already redacted.

use crate::transport;
use stellar_agent_core::observability;
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::name::{
    PROFILE_ENV_VAR, ProfileNameSource, ResolvedProfileName, enroll_owner_key_command,
    first_signature_command, resolve_profile_name, validate_path_component_ascii_safe,
};
use stellar_agent_network::keyring::init_platform_keyring_store;

/// The file name under which the executable serves without a subcommand.
pub const INVOKED_NAME_ROUTE: &str = "stellar-agent-mcp";

/// The CLI subcommand that serves, as usage text shows it.
pub const SUBCOMMAND_ROUTE: &str = "stellar-agent mcp serve";

/// A Linux process-isolation flag.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub enum ProcessFlag {
    /// Blocks a `ptrace` attach by an unprivileged process, and core dumps.
    /// Applies to the whole process.
    NonDumpable,
    /// Prevents gaining privileges through `exec`. Applies to the calling
    /// thread and to the threads it creates later.
    NoNewPrivileges,
}

/// Sets one Linux process-isolation flag.
///
/// # Errors
///
/// Returns the syscall's errno on failure, or zero if none is available.
#[cfg(target_os = "linux")]
pub fn set_process_flag(flag: ProcessFlag) -> Result<(), i32> {
    let (option, value): (_, libc::c_ulong) = match flag {
        ProcessFlag::NonDumpable => (libc::PR_SET_DUMPABLE, 0),
        ProcessFlag::NoNewPrivileges => (libc::PR_SET_NO_NEW_PRIVS, 1),
    };
    let unused: libc::c_ulong = 0;
    // SAFETY: these prctl options change only kernel process attributes.
    // The value and three unused zero arguments have the kernel ABI width.
    // No pointers are passed, and the return value is checked.
    #[allow(unsafe_code, reason = "raw prctl syscall; see SAFETY comment")]
    let rc = unsafe { libc::prctl(option, value, unused, unused, unused) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

/// Protects the server process from other processes of the same user on Linux.
///
/// Sets both [`ProcessFlag`]s. Call it on the initial thread before any other
/// thread exists, because a running thread does not take over
/// [`ProcessFlag::NoNewPrivileges`].
///
/// The caller must not start the server on an error: another process of the
/// same user could then read a seed while the server signs. A failed
/// `PR_SET_NO_NEW_PRIVS` only prints a warning, because it leaves the
/// protection against unprivileged `ptrace` intact.
///
/// A Linux keyring backend that needs setuid does not work under
/// `PR_SET_NO_NEW_PRIVS`, so check a new backend for that before you add it.
///
/// # Errors
///
/// The `errno` of a failed `PR_SET_DUMPABLE`, or `0` when the platform
/// reported none.
#[cfg(target_os = "linux")]
pub fn harden_process() -> Result<(), i32> {
    stellar_agent_core::test_trace::record("hardening");
    harden_with(set_process_flag)
}

#[cfg(target_os = "linux")]
fn harden_with(set_flag: impl Fn(ProcessFlag) -> Result<(), i32>) -> Result<(), i32> {
    set_flag(ProcessFlag::NonDumpable)?;
    if let Err(errno) = set_flag(ProcessFlag::NoNewPrivileges) {
        // No log subscriber exists yet.
        #[allow(clippy::print_stderr, reason = "pre-subscriber startup warning")]
        {
            eprintln!(
                "stellar-agent-mcp: PR_SET_NO_NEW_PRIVS failed (errno {errno}); \
                 setuid-escalation hardening not active"
            );
        }
    }
    Ok(())
}

/// Sets no flag on this platform, because only Linux has `PR_SET_NO_NEW_PRIVS`.
///
/// # Errors
///
/// None on this platform.
#[cfg(not(target_os = "linux"))]
pub fn harden_process() -> Result<(), i32> {
    stellar_agent_core::test_trace::record("hardening");
    Ok(())
}

/// Exit code for an argument that cannot be parsed or a profile name that
/// cannot be a file name. Later startup refusals exit with `1`.
const EXIT_USAGE: i32 = 2;

fn usage(display_name: &str) -> String {
    format!(
        "\
Usage: {display_name} [OPTIONS]

Options:
      --profile <NAME>  Profile to serve. Defaults to the STELLAR_AGENT_PROFILE
                        environment variable, then to `default`. Accepts
                        `--profile=<NAME>` as well.
  -h, --help            Print this help and exit.
  -V, --version         Print the version and exit.

The selected profile binds at startup and stays bound for the life of the
process. A profile with mainnet protections needs `--profile <NAME>`, including
`--profile default`. STELLAR_AGENT_PROFILE never selects one."
    )
}

#[derive(Debug, PartialEq, Eq)]
enum Invocation {
    Serve {
        /// `None` when the flag was absent.
        profile: Option<String>,
    },
    Version,
    Help,
}

#[derive(Debug, PartialEq, Eq)]
enum ArgvError {
    Unrecognised,
    ProfileValueMissing,
    ProfileValueEmpty,
}

impl std::fmt::Display for ArgvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unrecognised => f.write_str("unrecognised command-line argument"),
            Self::ProfileValueMissing => f.write_str("--profile requires a profile name"),
            Self::ProfileValueEmpty => f.write_str("--profile requires a non-empty profile name"),
        }
    }
}

/// Parses the arguments after the program name.
///
/// An unknown token is an error, so a mistyped flag cannot start the server
/// on another profile. The last `--profile` wins. `--help` and `--version`
/// answer as soon as they are reached.
///
/// A separate value that begins with `-` counts as missing, as in the CLI:
/// `--profile --help` is a mistake and names no profile. `--profile=-x` is
/// accepted.
fn parse_argv<I>(args: I) -> Result<Invocation, ArgvError>
where
    I: IntoIterator<Item = String>,
{
    let mut profile: Option<String> = None;
    let mut tokens = args.into_iter();
    while let Some(token) = tokens.next() {
        match token.as_str() {
            "--version" | "-V" => return Ok(Invocation::Version),
            "--help" | "-h" => return Ok(Invocation::Help),
            "--profile" => {
                let value = tokens.next().ok_or(ArgvError::ProfileValueMissing)?;
                if value.starts_with('-') {
                    return Err(ArgvError::ProfileValueMissing);
                }
                if value.is_empty() {
                    return Err(ArgvError::ProfileValueEmpty);
                }
                profile = Some(value);
            }
            other => {
                let value = other
                    .strip_prefix("--profile=")
                    .ok_or(ArgvError::Unrecognised)?;
                if value.is_empty() {
                    return Err(ArgvError::ProfileValueEmpty);
                }
                profile = Some(value.to_owned());
            }
        }
    }
    Ok(Invocation::Serve { profile })
}

/// Returns the requested profile name, or prints and exits for `--version`,
/// `--help` and arguments that do not parse.
#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "pre-subscriber usage and --version/--help path"
)]
fn requested_profile_from_argv<I: IntoIterator<Item = String>>(
    display_name: &'static str,
    args: I,
) -> Option<String> {
    match parse_argv(args) {
        Ok(Invocation::Serve { profile }) => profile,
        Ok(Invocation::Version) => {
            println!("stellar-agent-mcp {}", env!("CARGO_PKG_VERSION"));
            println!("{}", stellar_agent_core::build_info::MAINNET_WRITE_MARKER);
            std::process::exit(0);
        }
        Ok(Invocation::Help) => {
            println!("stellar-agent-mcp {}", env!("CARGO_PKG_VERSION"));
            println!("Stdio MCP server for the Stellar agent wallet.");
            println!(
                "Configure it as a subprocess in your MCP client (Claude Code, Cursor, etc.)."
            );
            println!();
            println!("{}", usage(display_name));
            std::process::exit(0);
        }
        Err(err) => {
            eprintln!("stellar-agent-mcp: {err}");
            eprintln!();
            eprintln!("{}", usage(display_name));
            std::process::exit(EXIT_USAGE);
        }
    }
}

/// Resolves the profile name and exits when it cannot be a file name.
///
/// The name becomes a path component, so it is checked before the first file
/// access. The loader checks it again for its other callers.
#[allow(clippy::print_stderr, reason = "pre-subscriber fatal startup path")]
fn resolve_and_validate_profile_name(requested: Option<&str>) -> ResolvedProfileName {
    let resolved = resolve_profile_name(requested);
    if let Err(reason) = validate_path_component_ascii_safe(&resolved.name) {
        let origin = match resolved.source {
            ProfileNameSource::Flag => "--profile",
            ProfileNameSource::Env | ProfileNameSource::Default => PROFILE_ENV_VAR,
        };
        eprintln!(
            "stellar-agent-mcp: the profile name from {origin} is not a valid \
             profile name: {reason}"
        );
        std::process::exit(EXIT_USAGE);
    }
    resolved
}

/// Exit code of a second shutdown event, distinct from `0` for a clean
/// shutdown, `1` for a failure and [`EXIT_USAGE`].
const EXIT_SECOND_SIGNAL: i32 = 3;

/// Environment variable that names shutdown listeners whose registration
/// fails, as a comma-separated list of [`ShutdownEvent::name`] values.
///
/// Compiled only with the `test-helpers` feature, so a release binary always
/// registers every listener. A subprocess test sets it to observe the warning
/// and the listeners that stay active.
#[cfg(feature = "test-helpers")]
const LISTENER_FAILURE_ENV: &str = "STELLAR_AGENT_TEST_SHUTDOWN_LISTENER_FAILURE";

/// An event that starts a graceful shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownEvent {
    /// SIGINT on Unix, Ctrl-C on Windows.
    Interrupt,
    #[cfg(unix)]
    Terminate,
    #[cfg(windows)]
    CtrlBreak,
    #[cfg(windows)]
    ConsoleClose,
}

impl ShutdownEvent {
    fn name(self) -> &'static str {
        match self {
            #[cfg(unix)]
            Self::Interrupt => "sigint",
            #[cfg(not(unix))]
            Self::Interrupt => "ctrl-c",
            #[cfg(unix)]
            Self::Terminate => "sigterm",
            #[cfg(windows)]
            Self::CtrlBreak => "ctrl-break",
            #[cfg(windows)]
            Self::ConsoleClose => "ctrl-close",
        }
    }

    /// Warns that this event will end the process without the exit drain.
    fn warn_unregistered(self, error: &std::io::Error) {
        match self {
            #[cfg(unix)]
            Self::Interrupt => tracing::warn!(
                error = %error,
                "stellar-agent-mcp: cannot listen for SIGINT; the server will not drain on Ctrl-C"
            ),
            #[cfg(not(unix))]
            Self::Interrupt => tracing::warn!(
                error = %error,
                "stellar-agent-mcp: cannot listen for Ctrl-C; the server does not drain on Ctrl-C"
            ),
            #[cfg(unix)]
            Self::Terminate => tracing::warn!(
                error = %error,
                "stellar-agent-mcp: cannot listen for SIGTERM; the server will not drain on \
                 SIGTERM"
            ),
            #[cfg(windows)]
            Self::CtrlBreak => tracing::warn!(
                error = %error,
                "stellar-agent-mcp: cannot listen for Ctrl-Break; the server does not drain on \
                 Ctrl-Break"
            ),
            #[cfg(windows)]
            Self::ConsoleClose => tracing::warn!(
                error = %error,
                "stellar-agent-mcp: cannot listen for console close; the server does not drain \
                 when its console closes"
            ),
        }
    }

    /// Always `None` in a build without the `test-helpers` feature.
    fn injected_registration_failure(self) -> Option<std::io::Error> {
        #[cfg(feature = "test-helpers")]
        if std::env::var(LISTENER_FAILURE_ENV)
            .is_ok_and(|names| names.split(',').any(|name| name.trim() == self.name()))
        {
            return Some(std::io::Error::other(
                "the listener registration failure the test requested",
            ));
        }
        None
    }
}

/// Registers one listener that forwards its events to `$events`, and
/// evaluates to whether it is registered.
///
/// A failed registration logs a warning and leaves the other listeners active.
/// The task skips an event that the native console close handler forwards.
macro_rules! listen {
    ($events:expr, $event:expr, $register:expr) => {{
        let event: ShutdownEvent = $event;
        let registered = match event.injected_registration_failure() {
            Some(error) => Err(error),
            None => $register,
        };
        match registered {
            Ok(mut listener) => {
                let events = $events.clone();
                tokio::spawn(async move {
                    while listener.recv().await.is_some() {
                        if forwarded_natively(event) {
                            continue;
                        }
                        if events.send(event).is_err() {
                            break;
                        }
                    }
                });
                true
            }
            Err(error) => {
                event.warn_unregistered(&error);
                false
            }
        }
    }};
}

#[cfg(unix)]
fn forwarded_natively(_event: ShutdownEvent) -> bool {
    false
}

/// Whether the native console close handler forwards `event`, so that one
/// close does not count as two events.
#[cfg(windows)]
fn forwarded_natively(event: ShutdownEvent) -> bool {
    event == ShutdownEvent::ConsoleClose && console_close::forwarded()
}

/// The native console close handler on Windows.
///
/// Windows ends the process when a `CTRL_CLOSE_EVENT` handler returns, and
/// asynchronous forwarding alone cannot keep the process alive until the
/// supervisor logs the event and the exit drain runs.
#[cfg(windows)]
mod console_close {
    #![allow(
        unsafe_code,
        reason = "SetConsoleCtrlHandler registration and its callback"
    )]

    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::sync::mpsc::UnboundedSender;
    use windows_sys::Win32::Foundation::{FALSE, TRUE};
    use windows_sys::Win32::System::Console::{CTRL_CLOSE_EVENT, SetConsoleCtrlHandler};
    use windows_sys::core::BOOL;

    use super::ShutdownEvent;

    static EVENTS: OnceLock<UnboundedSender<ShutdownEvent>> = OnceLock::new();

    /// Set while the handler sends the close event, and cleared when the send
    /// fails because the supervisor is gone.
    ///
    /// The Tokio listener of the same event reads it and drops a close that
    /// the handler has forwarded. The flag does not say which close it stands
    /// for, so a close from before the installation and a later one can reach
    /// the supervisor as one.
    static FORWARDED: AtomicBool = AtomicBool::new(false);

    pub(super) fn forwarded() -> bool {
        FORWARDED.load(Ordering::SeqCst)
    }

    /// Installs [`on_console_event`]. Call it after the Tokio listeners:
    /// Windows calls the last registered handler first.
    pub(super) fn install(events: &UnboundedSender<ShutdownEvent>) -> std::io::Result<()> {
        EVENTS
            .set(events.clone())
            .map_err(|_| std::io::Error::other("the console close handler is already installed"))?;
        // SAFETY: the handler is a `'static` function with the signature
        // `PHANDLER_ROUTINE` requires, and the call reads no other memory.
        let registered = unsafe { SetConsoleCtrlHandler(Some(on_console_event), TRUE) };
        if registered == FALSE {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Forwards a console close and then blocks, because Windows ends the
    /// process when the handler returns.
    ///
    /// The exit after the drain ends the process, or Windows does at its close
    /// deadline. Windows runs the handler on a thread of its own, so the block
    /// holds up no runtime work. `FALSE` passes an event on to the next
    /// handler: any other event, and a close that nobody can receive.
    unsafe extern "system" fn on_console_event(kind: u32) -> BOOL {
        if kind != CTRL_CLOSE_EVENT {
            return FALSE;
        }
        let Some(events) = EVENTS.get() else {
            return FALSE;
        };
        FORWARDED.store(true, Ordering::SeqCst);
        if events.send(ShutdownEvent::ConsoleClose).is_err() {
            FORWARDED.store(false, Ordering::SeqCst);
            return FALSE;
        }
        loop {
            std::thread::park();
        }
    }
}

#[cfg(unix)]
fn register_shutdown_listeners(events: &tokio::sync::mpsc::UnboundedSender<ShutdownEvent>) {
    use tokio::signal::unix::{SignalKind, signal};
    listen!(
        events,
        ShutdownEvent::Interrupt,
        signal(SignalKind::interrupt())
    );
    listen!(
        events,
        ShutdownEvent::Terminate,
        signal(SignalKind::terminate())
    );
}

#[cfg(windows)]
fn register_shutdown_listeners(events: &tokio::sync::mpsc::UnboundedSender<ShutdownEvent>) {
    listen!(
        events,
        ShutdownEvent::Interrupt,
        tokio::signal::windows::ctrl_c()
    );
    listen!(
        events,
        ShutdownEvent::CtrlBreak,
        tokio::signal::windows::ctrl_break()
    );
    let close_listened = listen!(
        events,
        ShutdownEvent::ConsoleClose,
        tokio::signal::windows::ctrl_close()
    );
    // Installed last so that it runs first. Without it, the listener above
    // still reports the close.
    if close_listened && let Err(error) = console_close::install(events) {
        tracing::warn!(
            error = %error,
            "stellar-agent-mcp: cannot install the native console close handler; console \
             close reaches the supervisor through its listener only"
        );
    }
}

/// Starts the shutdown supervisor and returns a future that resolves on the
/// first shutdown event.
///
/// The supervisor is its own task, so it answers during the exit drain. A
/// second event exits at once with [`EXIT_SECOND_SIGNAL`]. The end of the
/// client's input is no event: after it, the first signal does not force the exit.
///
/// When no listener can be registered, the future never resolves.
fn shutdown_signal() -> impl std::future::Future<Output = ()> {
    let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
    register_shutdown_listeners(&events_tx);
    drop(events_tx);
    let (first_tx, first_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut first = Some(first_tx);
        while let Some(event) = events_rx.recv().await {
            if let Some(first) = first.take() {
                tracing::info!(
                    event = event.name(),
                    "stellar-agent-mcp: shutdown event received; stopping the session and \
                     draining the audit outboxes"
                );
                // A dropped receiver means the session has already ended.
                first.send(()).ok();
            } else {
                // Rows that are not drained stay queued for a later writer.
                tracing::warn!(
                    event = event.name(),
                    exit_code = EXIT_SECOND_SIGNAL,
                    "stellar-agent-mcp: second shutdown event received; exiting at once, and \
                     undrained audit rows stay queued for the next draining writer"
                );
                std::process::exit(EXIT_SECOND_SIGNAL);
            }
        }
    });
    async move {
        if first_rx.await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Runs the MCP server on its own runtime and exits the process.
///
/// Call [`harden_process`] on the initial thread first; this function sets no
/// process flag.
///
/// `args` contains only server options, without the executable or subcommand.
/// `display_name` identifies the invocation route in usage text.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot be built, as `#[tokio::main]` does.
pub fn run_server_process<I: IntoIterator<Item = String>>(
    display_name: &'static str,
    args: I,
) -> ! {
    stellar_agent_core::test_trace::record("runtime");
    #[allow(
        clippy::expect_used,
        reason = "the #[tokio::main] expansion; no runtime means no server"
    )]
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed building the Runtime");
    runtime.block_on(serve(display_name, args))
}

async fn serve<I: IntoIterator<Item = String>>(display_name: &'static str, args: I) -> ! {
    // A probe for `--version`, a mistyped flag and an unusable profile name
    // must not touch the subscriber, the keyring or a profile file.
    let resolved_profile = resolve_and_validate_profile_name(
        requested_profile_from_argv(display_name, args).as_deref(),
    );

    // Installed before the transport starts: rmcp logs raw protocol lines at
    // debug level, and they must pass the redaction.
    let init_result = observability::init_subscriber(None);
    if let Err(err) = &init_result {
        #[allow(clippy::print_stderr, reason = "pre-subscriber startup warning")]
        {
            eprintln!("stellar-agent-mcp: subscriber init failed ({err}); continuing without logs");
        }
    }

    // Only a start without a profile name falls back to the synthesized testnet
    // profile, so that a first run can read balances. The fallback creates no
    // keyring entry, so a tool that needs the nonce or audit key refuses.
    let (profile, origin) = match transport::load_selected_profile(&resolved_profile) {
        Ok(loaded) => loaded,
        Err(loader::ProfileLoadError::ProtectedRequiresExplicitProfile { named_by, .. }) => {
            let err = loader::ProfileLoadError::ProtectedRequiresExplicitProfile {
                name: "NAME".to_owned(),
                named_by,
            };
            tracing::error!(
                profile_source = resolved_profile.source.as_str(),
                code = err.to_validation_error().code(),
                "stellar-agent-mcp: {err}; run `stellar-agent-mcp --profile NAME`"
            );
            std::process::exit(1);
        }
        Err(loader::ProfileLoadError::NotFound) => {
            // The name can be a value typed into the wrong place, so neither it
            // nor a path that holds it is logged.
            let origin = match resolved_profile.source {
                ProfileNameSource::Flag => "the --profile flag",
                ProfileNameSource::Env | ProfileNameSource::Default => PROFILE_ENV_VAR,
            };
            tracing::error!(
                code = loader::ProfileLoadError::NotFound
                    .to_validation_error()
                    .code(),
                profile_source = resolved_profile.source.as_str(),
                "stellar-agent-mcp: the profile named by {origin} has no profile file; create \
                 it with `stellar-agent profile init --profile NAME`. A named profile is \
                 never replaced by the synthesised first-run testnet profile: that would serve \
                 testnet under the requested name and downgrade its policy engine"
            );
            std::process::exit(1);
        }
        Err(err) => {
            tracing::error!(
                error = %err,
                profile_source = resolved_profile.source.as_str(),
                code = err.to_validation_error().code(),
                "stellar-agent-mcp: failed to load profile; aborting"
            );
            std::process::exit(1);
        }
    };

    if let Some(code) = transport::mcp_disabled_refusal(&profile) {
        tracing::error!(
            code,
            chain_id = %profile.chain_id,
            "stellar-agent-mcp: MCP is disabled for this profile (mcp_disabled = true); refusing to start"
        );
        std::process::exit(1);
    }

    // Before the build: a profile that names another one would use that
    // profile's policy, approvals and window state, and the build would report
    // the other profile's missing owner key.
    if let Some(mismatch) =
        transport::profile_name_mismatch_refusal(&profile, &resolved_profile.name)
    {
        tracing::error!(
            code = "profile.name_mismatch",
            "stellar-agent-mcp: refusing to start: {}",
            mismatch.message(transport::STARTUP_STATE_LAYOUT)
        );
        std::process::exit(1);
    }
    tracing::info!(
        profile = %resolved_profile.name,
        profile_source = resolved_profile.source.as_str(),
        chain_id = %profile.chain_id,
        "stellar-agent-mcp: profile loaded"
    );
    // The profile's keyring coordinates must belong to it alone on this host.
    // Only a protected profile is refused here; any other gets a warning.
    // Unreadable siblings are skipped with a warning.
    if let Err(conflict) =
        stellar_agent_core::profile::key_scope::enforce_key_scope(&profile, &resolved_profile.name)
    {
        let error = stellar_agent_core::error::ValidationError::from(conflict);
        tracing::error!(
            code = error.code(),
            "stellar-agent-mcp: refusing to start: {error}"
        );
        std::process::exit(1);
    }

    // Before the first keyring access. A host without a keyring backend still
    // starts a profile without policy rules and serves the tools that need no
    // stored key; the tools that sign or mint a nonce refuse. With a registered
    // backend, an owner key that cannot be read refuses the start.
    stellar_agent_core::test_trace::record("startup:configuration-admitted");
    let keyring_result = init_platform_keyring_store();
    if let Err(err) = keyring_result {
        tracing::warn!(
            error = %err,
            "stellar-agent-mcp: platform keyring store unavailable; tools that need no \
             stored key remain available. Signing tools and the previews that return a \
             commit nonce are refused, and a profile with the v1 policy engine does not \
             start, until a keyring backend is configured"
        );
    }

    let protected = profile.protection_requirements().is_protected();
    // The profile's origin fixes the audit binding check for the server's
    // lifetime, so the synthesized profile never records a binding.
    let server = match transport::build_selected_server(
        profile,
        resolved_profile.source,
        origin.binding_check(),
    ) {
        Ok(server) => server,
        Err(err) => {
            report_build_failure(&err, &resolved_profile.name, protected);
            std::process::exit(1);
        }
    };

    #[cfg(feature = "test-helpers")]
    for registration in inventory::iter::<stellar_agent_core::policy::McpToolRegistration>() {
        stellar_agent_core::test_trace::record(&format!("tool:{}", registration.name));
    }

    let result = transport::serve_until(server, shutdown_signal()).await;

    // Rows that `profile halt` or `profile resume` queued while this server
    // held the writer must reach the log now: a halted profile can see no
    // other keyed command for a long time. A writer that stays busy keeps its
    // rows, and a failed drain leaves the exit code unchanged. The wait for a
    // busy writer is bounded to two seconds per writer, but the drain's file and
    // keyring work is not bounded. It runs on a blocking thread so that a second
    // shutdown event still ends it.
    let drained = match tokio::task::spawn_blocking(
        stellar_agent_core::audit_log::AuditWriterRegistry::drain_cached_outboxes,
    )
    .await
    {
        Ok(drained) => drained,
        Err(error) => {
            tracing::warn!(
                error = %error,
                "stellar-agent-mcp: the exit drain did not finish; undrained audit rows stay \
                 queued for the next draining writer"
            );
            0
        }
    };
    tracing::info!(
        writers = drained,
        "stellar-agent-mcp: drained cached audit outboxes at exit"
    );

    if let Err(err) = result {
        tracing::error!(error = %err, "stellar-agent-mcp: server error");
        std::process::exit(1);
    }

    // Dropping the runtime would wait for the blocking read of `stdin`, which
    // cannot be canceled while the client holds the pipe open.
    std::process::exit(0);
}

/// Logs a failed server construction, with recovery guidance when there is any.
fn report_build_failure(
    err: &stellar_agent_core::policy::BuildRegistryError,
    profile_name: &str,
    protected: bool,
) {
    match build_failure_next_step(err, profile_name, protected) {
        Some(next_step) => tracing::error!(
            profile = %profile_name,
            "stellar-agent-mcp: cannot start the server for profile '{profile_name}': {err}; \
             {next_step}"
        ),
        None => tracing::error!(
            profile = %profile_name,
            "stellar-agent-mcp: cannot start the server for profile '{profile_name}': {err}"
        ),
    }
}

/// Returns the step that clears a failed server construction, or `None` when
/// the error text is the guidance.
///
/// A policy file with a wrong body gets no hint, because signing it again does
/// not clear the error. A file that does not match its owner signature gets
/// none, because the error names the step itself.
fn build_failure_next_step(
    err: &stellar_agent_core::policy::BuildRegistryError,
    profile_name: &str,
    protected: bool,
) -> Option<String> {
    use stellar_agent_core::policy::BuildRegistryError as E;
    use stellar_agent_core::policy::PolicyError;
    match err {
        E::OwnerKeyAbsent { .. } => Some(format!(
            "enrol the policy owner key with `{}`, then sign the policy file with `{}`; to run \
             without rules, create a profile under another name with \
             `stellar-agent profile init --profile NEW_NAME --engine noop`",
            enroll_owner_key_command(profile_name),
            first_signature_command(profile_name, protected)
        )),
        // The start only warns about a missing keyring backend, so a profile
        // with policy rules fails here.
        E::OwnerKeyringEntryUnreadable { .. } => {
            let mut step =
                "start the server in a desktop session with an unlocked keyring".to_owned();
            if !protected {
                step.push_str(
                    "; a testnet wallet without a desktop can use STELLAR_AGENT_KEYRING_BACKEND=headless-env \
                     with STELLAR_AGENT_HEADLESS_KEYRING_KEY, or headless-dpapi on Windows",
                );
            }
            Some(step)
        }
        E::OwnerKeyOlderForm { profile } => Some(format!(
            "re-enrol the owner public key with `{} --force`",
            enroll_owner_key_command(profile)
        )),
        E::OwnerKeyDecodeFailed { .. } => Some(format!(
            "the stored owner key is not a usable ed25519 public key; re-enrol it with \
             `{} --force`",
            enroll_owner_key_command(profile_name)
        )),
        E::PolicyFileLoadFailed {
            source: PolicyError::PolicyFileLoadFailed { .. },
            ..
        } => Some(format!(
            "the policy file could not be read; create it if it is missing, then sign it with \
             `{}`",
            first_signature_command(profile_name, protected)
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use stellar_agent_core::policy::{BuildRegistryError, PolicyError};

    use super::{ArgvError, Invocation, build_failure_next_step, parse_argv};

    fn policy_load_failure(source: PolicyError) -> BuildRegistryError {
        BuildRegistryError::PolicyFileLoadFailed {
            profile: "alice".to_owned(),
            source,
        }
    }

    /// The refusal of a policy file that does not exist.
    fn unreadable_policy_file() -> PolicyError {
        PolicyError::PolicyFileLoadFailed {
            detail: "alice.toml: No such file or directory".to_owned(),
        }
    }

    /// A process that stays dumpable is refused with the `errno`, before the
    /// second flag is asked for. A missing no-new-privileges flag is not a
    /// refusal.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_failed_non_dumpable_flag_refuses() {
        use super::{ProcessFlag, harden_with};

        assert_eq!(
            harden_with(|flag| match flag {
                ProcessFlag::NonDumpable => Err(1),
                ProcessFlag::NoNewPrivileges => unreachable!("the refusal comes first"),
            }),
            Err(1)
        );
        assert_eq!(
            harden_with(|flag| match flag {
                ProcessFlag::NonDumpable => Ok(()),
                ProcessFlag::NoNewPrivileges => Err(2),
            }),
            Ok(())
        );
    }

    #[test]
    fn unreadable_owner_entry_offers_headless_only_for_standard_profiles() {
        let err = BuildRegistryError::OwnerKeyringEntryUnreadable {
            profile: "alice".to_owned(),
            detail: "store unavailable".to_owned(),
        };
        let desktop = "start the server in a desktop session with an unlocked keyring";
        assert_eq!(
            build_failure_next_step(&err, "alice", true).as_deref(),
            Some(desktop)
        );
        assert_eq!(
            build_failure_next_step(&err, "alice", false),
            Some(format!(
                "{desktop}; a testnet wallet without a desktop can use {}=headless-env \
                 with {}, or headless-dpapi on Windows",
                stellar_agent_headless_keyring::BACKEND_ENV_VAR,
                stellar_agent_headless_keyring::ENV_KEY_VAR,
            ))
        );
    }

    /// A missing owner key points at the enrollment and the signature. The way
    /// to run without rules names another profile, because `profile init`
    /// refuses an existing one.
    #[test]
    fn missing_owner_key_hint_names_another_profile_to_run_without_rules() {
        let err = BuildRegistryError::OwnerKeyAbsent {
            profile: "alice".to_owned(),
            detail: "no entry".to_owned(),
        };
        for (protected, command) in [(false, "sign-policy"), (true, "enable-protections")] {
            assert_eq!(
                build_failure_next_step(&err, "alice", protected),
                Some(format!(
                    "enrol the policy owner key with `stellar-agent profile enroll-owner-key \
                 --profile alice --secret-env OWNER_KEY`, then sign the policy file with \
                 `stellar-agent profile {command} --profile alice --secret-env OWNER_KEY`; to run without rules, create a profile under \
                 another name with `stellar-agent profile init --profile NEW_NAME --engine \
                 noop`"
                ))
            );
        }
    }

    /// A policy file that fails a body check, such as an unknown key, gets no
    /// hint, because re-signing does not clear it. One that does not match its
    /// owner signature gets none, because its error names the step.
    #[test]
    fn policy_parse_and_signature_failures_get_no_hint() {
        for source in [
            PolicyError::PolicyFileParseFailed {
                detail: "rule[0]: unknown key; a rule accepts match, criteria, decision, reason, \
                         ttl_secs, allow_opaque_signing"
                    .to_owned(),
            },
            PolicyError::OwnerSignatureInvalid {
                profile: "alice".to_owned(),
            },
        ] {
            let err = policy_load_failure(source);
            assert_eq!(build_failure_next_step(&err, "alice", false), None, "{err}");
        }
    }

    /// A policy file that cannot be read points at creating it if missing,
    /// then signing it.
    #[test]
    #[serial_test::serial]
    fn unreadable_policy_file_hint_asks_to_create_and_sign_it() -> std::io::Result<()> {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new()?;
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let err = policy_load_failure(unreadable_policy_file());
        let profile = stellar_agent_core::profile::schema::Profile::builder_mainnet_named(
            "alice",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .build();
        let protected = profile.protection_requirements().is_protected();
        for (flag, command) in [(false, "sign-policy"), (protected, "enable-protections")] {
            let output = stellar_agent_test_support::with_captured_logs(|| {
                super::report_build_failure(&err, "alice", flag);
            });
            let expected = format!(
                "the policy file could not be read; create it if it is missing, \
                 then sign it with `stellar-agent profile {command} --profile alice --secret-env OWNER_KEY`"
            );
            assert!(output.contains(&expected), "{output}");
        }
        Ok(())
    }

    /// Every hint that prints a command writes the profile name as one shell
    /// argument, and an unusable owner key is replaced with `--force`.
    #[test]
    #[allow(clippy::unwrap_used, reason = "test assertions")]
    fn printed_commands_quote_the_profile_name() {
        use stellar_agent_test_support::command_text::{
            NAME_TO_QUOTE, assert_commands_quote_the_name,
        };
        let profile = || NAME_TO_QUOTE.to_owned();
        let detail = || "detail".to_owned();
        for err in [
            BuildRegistryError::OwnerKeyAbsent {
                profile: profile(),
                detail: detail(),
            },
            policy_load_failure(PolicyError::PolicyFileLoadFailed { detail: detail() }),
        ] {
            assert_commands_quote_the_name(
                &build_failure_next_step(&err, NAME_TO_QUOTE, false).unwrap(),
            );
        }
        for (err, hint) in [
            (
                BuildRegistryError::OwnerKeyOlderForm { profile: profile() },
                "re-enrol the owner public key with `stellar-agent profile enroll-owner-key \
                 --profile 'it'\"'\"'s mine' --secret-env OWNER_KEY --force`",
            ),
            (
                BuildRegistryError::OwnerKeyDecodeFailed {
                    profile: profile(),
                    detail: detail(),
                },
                "the stored owner key is not a usable ed25519 public key; re-enrol it with \
                 `stellar-agent profile enroll-owner-key --profile 'it'\"'\"'s mine' \
                 --secret-env OWNER_KEY --force`",
            ),
        ] {
            assert_eq!(
                build_failure_next_step(&err, NAME_TO_QUOTE, false).as_deref(),
                Some(hint)
            );
        }
    }

    /// Parses a borrowed token list the way `std::env::args().skip(1)` yields
    /// argv.
    fn parse(tokens: &[&str]) -> Result<Invocation, ArgvError> {
        parse_argv(tokens.iter().map(|token| (*token).to_owned()))
    }

    fn serve_with(profile: Option<&str>) -> Invocation {
        Invocation::Serve {
            profile: profile.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn empty_argv_serves_without_a_named_profile() {
        assert_eq!(parse(&[]), Ok(serve_with(None)));
    }

    #[test]
    fn profile_flag_two_token_form() {
        assert_eq!(
            parse(&["--profile", "alice"]),
            Ok(serve_with(Some("alice")))
        );
    }

    #[test]
    fn profile_flag_equals_form() {
        assert_eq!(parse(&["--profile=alice"]), Ok(serve_with(Some("alice"))));
    }

    #[test]
    fn profile_flag_is_read_anywhere_in_argv() {
        // The flag is honored at any argv position and the last occurrence wins.
        assert_eq!(
            parse(&["--profile", "alice", "--profile=bob"]),
            Ok(serve_with(Some("bob"))),
            "the last occurrence wins"
        );
    }

    #[test]
    fn profile_flag_without_a_value_is_an_error() {
        assert_eq!(parse(&["--profile"]), Err(ArgvError::ProfileValueMissing));
    }

    #[test]
    fn profile_flag_followed_by_a_flag_is_a_missing_value() {
        assert_eq!(
            parse(&["--profile", "--help"]),
            Err(ArgvError::ProfileValueMissing),
            "`--help` is a mistyped invocation, not a profile name"
        );
    }

    #[test]
    fn empty_profile_value_is_an_error() {
        assert_eq!(parse(&["--profile", ""]), Err(ArgvError::ProfileValueEmpty));
        assert_eq!(parse(&["--profile="]), Err(ArgvError::ProfileValueEmpty));
    }

    #[test]
    fn unknown_flag_is_rejected() {
        // The likeliest failure mode this rejection exists for: a typo in an
        // unreviewed MCP client config must not start a server on `default`.
        assert_eq!(
            parse(&["--profil", "mainnet-prod"]),
            Err(ArgvError::Unrecognised)
        );
    }

    #[test]
    fn unknown_positional_token_is_rejected() {
        assert_eq!(parse(&["mainnet-prod"]), Err(ArgvError::Unrecognised));
    }

    #[test]
    fn version_and_help_are_honoured_after_other_flags() {
        assert_eq!(
            parse(&["--profile", "alice", "--help"]),
            Ok(Invocation::Help)
        );
        assert_eq!(parse(&["--profile=alice", "-h"]), Ok(Invocation::Help));
        assert_eq!(
            parse(&["--profile", "alice", "--version"]),
            Ok(Invocation::Version)
        );
        assert_eq!(parse(&["-V"]), Ok(Invocation::Version));
    }

    #[test]
    fn traversal_profile_names_parse_and_are_refused_by_validation() {
        // The parser is not the traversal guard: it accepts the token, and
        // `validate_path_component_ascii_safe` refuses it at step 0 (and the
        // loader refuses it again at the join).
        assert_eq!(
            parse(&["--profile", "../../etc/passwd"]),
            Ok(serve_with(Some("../../etc/passwd")))
        );
        assert!(
            stellar_agent_core::profile::name::validate_path_component_ascii_safe(
                "../../etc/passwd"
            )
            .is_err()
        );
    }

    /// The startup error holds the message of the policy error once, so a
    /// command in it is printed once. It also holds the wire code when the
    /// message starts with it, and the next step when there is one.
    #[test]
    #[allow(clippy::unwrap_used, reason = "test assertions")]
    fn startup_error_prints_the_policy_error_once() {
        let startup_output = |error: PolicyError| {
            let message = error.to_string();
            let err = policy_load_failure(error);
            let output = stellar_agent_test_support::with_captured_logs(|| {
                super::report_build_failure(&err, "alice", false);
            });
            assert_eq!(output.matches(&message).count(), 1, "{message}: {output}");
            (output, build_failure_next_step(&err, "alice", false))
        };
        for error in [
            PolicyError::SequenceRollback,
            PolicyError::SequenceFork,
            PolicyError::StateLockBusy,
            PolicyError::StateLockIo {
                kind: std::io::ErrorKind::PermissionDenied,
            },
            PolicyError::ProtectionsUnbound,
            PolicyError::ProtectionsTableOnStandard,
            PolicyError::ProtectedMinimumUnmet {
                requirement: "scope",
                rule: None,
            },
        ] {
            let code = error.wire_code();
            let (output, _) = startup_output(error);
            assert!(output.contains(code), "{code}: {output}");
        }
        startup_output(PolicyError::OwnerSignatureInvalid {
            profile: "alice".to_owned(),
        });
        let (output, next_step) = startup_output(unreadable_policy_file());
        let next_step = next_step.unwrap();
        assert!(output.contains(&next_step), "{next_step}: {output}");
    }
}
