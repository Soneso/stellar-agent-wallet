//! The `stellar-agent` binary: the CLI of the Stellar agent wallet and, in the server role, its MCP
//! server.
//!
//! `stellar-cli` finds the binary on `PATH` and offers it as `stellar agent`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
#[path = "../tests/cli/acceptance_storage.rs"]
mod acceptance_child_fixture;
#[cfg(all(test, feature = "live-platform-keyring"))]
use acceptance_child_fixture::route as acceptance_storage;
#[cfg(all(not(test), feature = "live-platform-keyring"))]
mod acceptance_storage;
mod advisory;
mod commands;
mod common;
mod process_hardening;
mod render;
mod role;
#[cfg(test)]
mod test_rpc;

use std::sync::{Arc, LazyLock, Mutex};

use clap::{Parser, Subcommand};
use stellar_agent_core::audit_log::AuditWriter;
use stellar_agent_core::observability;

use crate::common::resolve_profile_name;

/// The package version, then core's mainnet-write marker on its own line.
///
/// Built at run time because `concat!` accepts only literals.
static VERSION: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{}\n{}",
        env!("CARGO_PKG_VERSION"),
        stellar_agent_core::build_info::MAINNET_WRITE_MARKER
    )
});

/// Hold keys, set rules and move money on Stellar for your agent.
///
/// A profile holds the network, the endpoints, the keys and the rules of one wallet. Create one
/// with `profile init`. `--profile` selects it, else the variable `STELLAR_AGENT_PROFILE`, else the
/// profile named `default`. A command that selects it in another way says so.
///
/// A protected profile is one on mainnet, or one on testnet that you gave the same protections.
/// Every other profile is called standard testnet in this help.
///
/// On a protected profile, `pay`, `claim`, `trustline` and `accounts create` need `--profile` and
/// `--business-id`. They act only within rules that the owner signed, and wait for your passkey when
/// the rules ask for approval. They sign with the enrolled signer or, except `trustline`, with a
/// Ledger, and refuse the options marked standard testnet only. On mainnet they also need a build
/// that can write there; its `--version` ends with `MAINNET_WRITE=on`.
///
/// A command prints one line of JSON on stdout: `ok`, and `data` or an `error` with `code` and
/// `message`. Exit code 0 means done, 1 means refused or failed. The help of a command names other
/// output and, except for `mcp serve`, other exit codes: that command also uses 2 for wrong
/// arguments and 3 for a second stop signal. Questions appear on stderr, previews there or in the
/// output.
#[derive(Debug, Parser)]
#[command(name = "stellar-agent", author, version = VERSION.as_str())]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the MCP server that gives an agent access to this wallet.
    Mcp(commands::mcp::McpArgs),

    /// Approve one waiting payment or action.
    ///
    /// The wallet shows the action that `--id` names, then asks. On standard testnet you answer
    /// y or n in the terminal, unless you pass `--yes`. A protected profile asks for your
    /// passkey in the browser, or at the approval address that its signed rules name. Approving
    /// sends nothing by itself: afterwards let the agent continue, or run the command that
    /// asked again. When the result holds an `approval_attestation`, give it to the agent that
    /// asked.
    ///
    /// `approve list` shows what is waiting, and `approve serve` shows it in the browser.
    Approve(commands::approve::ApproveArgs),

    /// Look up sent transactions and close their records.
    Tx(commands::tx::TxArgs),

    /// Check and repair the audit log, the wallet's record of its actions.
    Audit(commands::audit::AuditArgs),

    /// Generate a key, create a Stellar account, or deploy a smart account.
    Accounts(commands::accounts::AccountsArgs),

    /// Show the XLM and asset balances of an account.
    ///
    /// The endpoint is `--rpc-url`, else the one of the profile that `--profile` or
    /// `STELLAR_AGENT_PROFILE` names, else the public testnet endpoint. A protected profile
    /// refuses `--rpc-url`. An asset that the account does not hold a trustline for is left out
    /// of the answer.
    Balances(commands::balances::BalancesArgs),

    /// Manage the stored identity files of the domains you pay.
    Counterparty(commands::counterparty::CounterpartyArgs),

    /// Fund a test account with free XLM from Friendbot.
    ///
    /// Works on testnet and futurenet and refuses mainnet. No profile is used. The command waits
    /// until the account is visible at the RPC endpoint.
    Friendbot(commands::friendbot::FriendbotArgs),

    /// Show what the network currently charges.
    Fees(commands::fees::FeesArgs),

    /// Send XLM or another asset to an address.
    ///
    /// Building and signing need `--source`. On standard testnet, signing also needs
    /// `--secret-env` or `--sign-with-ledger`. The recipient must accept the asset, and a G
    /// address that requires a memo is refused without one. A C address, which is a contract,
    /// takes no memo, and the network adds a resource fee to `--fee`.
    ///
    /// A protected profile needs `--business-id` and signs with the enrolled signer unless you
    /// choose the Ledger. When its rules ask for your approval, the command waits for your
    /// passkey and then sends. On standard testnet it refuses such a payment: let the agent make
    /// it.
    ///
    /// `--build-only`, `--sign-only` and `--submit-only` split the work into steps.
    /// `DESTINATION` and `AMOUNT` stay required for each step.
    Pay(Box<commands::pay::PayArgs>),

    /// Pay online services per request on testnet (Machine Payments Protocol).
    Mpp(commands::mpp::MppArgs),

    /// Manage extra accounts that send transactions in parallel.
    Pool(commands::pool::PoolArgs),

    /// Create, protect and maintain wallet profiles.
    Profile(commands::profile::ProfileArgs),

    /// WebAuthn passkey credential lifecycle.
    ///
    /// Provides:
    /// - `credentials add-passkey <name>` — register a new WebAuthn passkey
    ///   via browser handoff. Opens the OS default browser to the wallet-owned
    ///   bridge registration URL and polls until the ceremony completes.
    /// - `credentials list [--profile <name>]` — list registered passkeys.
    ///   Redacts `credential_id`.
    /// - `credentials delete <name> [--yes]` — delete a named passkey.
    /// - `credentials show <name>` — show credential metadata (no secret
    ///   material).
    #[command(after_help = commands::smart_account::SMART_ACCOUNT_STATUS)]
    Credentials(commands::credentials::CredentialsArgs),

    /// Deposit into a DeFindex vault or withdraw from it.
    Vault(commands::vault::VaultArgs),

    /// Swap one token for another on Soroswap.
    ///
    /// Works on standard testnet only and spends from your smart account. Before it signs, the
    /// wallet compares the exchange contract with the known one at two RPC endpoints and asks
    /// for the current price. The swap fails when it would return less than `--amount-out-min`.
    Trade(commands::trade::TradeArgs),

    /// Add, change or remove the trustline for an asset.
    ///
    /// The account must be the enrolled signer, on every network. The wallet shows what the
    /// issuer may do with the asset and refuses known imitations. When the issuer can take the
    /// asset back, the wallet needs your approval for that. Without a current one, it asks for
    /// it. If that works, it returns an approval ID with `ok: true` and exit code 1: approve it
    /// and run the command again. A limit of 0 removes the trustline; the balance must be 0 then.
    ///
    /// A protected profile also needs `--business-id`.
    Trustline(commands::trustline::TrustlineArgs),

    /// Claim a claimable balance into your account.
    ///
    /// The account must be one of the claimants, the claim must be open at this time, and an
    /// asset other than XLM needs a trustline first. On standard testnet, signing needs
    /// `--secret-env` or `--sign-with-ledger`.
    ///
    /// A protected profile needs `--business-id` and signs with the enrolled signer unless you
    /// choose the Ledger.
    ///
    /// `--build-only`, `--sign-only` and `--submit-only` split the work into steps.
    /// `BALANCE_ID` and `--source` stay required for each step.
    Claim(Box<commands::claim::ClaimArgs>),

    /// Pack, install, and manage signed toolsets for the agent.
    Toolsets(commands::toolsets::ToolsetsArgs),

    /// Smart-account administration (alias `sa`).
    ///
    /// Operates against a deployed OpenZeppelin smart-account contract:
    /// context-rule and signer-set lifecycle, multicall-router bundle
    /// submission, verifier deployment/migration, and upgrade-timelock
    /// operations.
    ///
    /// Verbs:
    /// - `smart-account rules <create | get | set-name | set-valid-until |
    ///   delete | add-policy | remove-policy | list>`: context-rule lifecycle.
    /// - `smart-account signers <list | refresh | add | remove |
    ///   set-threshold | batch-add | set-weighted-threshold |
    ///   set-signer-weight>`: signer-set lifecycle.
    /// - `smart-account multicall`: submit a batched invocation bundle.
    /// - `smart-account deploy-webauthn-verifier`: deploy the OZ
    ///   WebAuthn-verifier WASM and record its address.
    /// - `smart-account deploy-ed25519-verifier`: deploy the OZ
    ///   Ed25519-verifier WASM and record its address.
    /// - `smart-account deploy-spending-limit-policy`: deploy the OZ
    ///   spending-limit-policy WASM (per-network singleton) and record its
    ///   address.
    /// - `smart-account migrate-verifier`: plan/execute External-signer
    ///   verifier migration.
    /// - `smart-account list-verifiers`: enumerate the verifier allowlist.
    /// - `smart-account list-rules`: alias for `smart-account rules list`.
    /// - `smart-account register-multicall` / `unregister-multicall`: manage
    ///   the local multicall-router registry.
    /// - `smart-account timelock <schedule | cancel | execute | list-pending>`:
    ///   OZ upgrade-timelock operations.
    /// - `smart-account deploy-policy`, `list-intents`, and `execute`.
    ///
    /// Every subcommand that signs refuses mainnet. `signers list`,
    /// `signers refresh`, the read verbs, and the multicall registry verbs
    /// accept a mainnet profile.
    #[command(
        visible_alias = "sa",
        after_help = commands::smart_account::SMART_ACCOUNT_STATUS
    )]
    SmartAccount(commands::smart_account::SmartAccountArgs),
}

impl Commands {
    /// The profile name given to the subcommand: `--profile` or a positional name.
    ///
    /// The startup advisory resolves this value with [`resolve_profile_name`], as a command with a
    /// profile does. On `None` it falls back to the environment variable, then to `"default"`. It
    /// does so also for `balances` and `fees stats`, whose reads never fall back to `"default"`, and
    /// for `friendbot`, which uses no profile.
    fn profile_flag(&self) -> Option<&str> {
        match self {
            Self::Mcp(_) => None,
            Self::Approve(a) => a.profile_flag(),
            Self::Audit(a) => a.profile_flag(),
            Self::Tx(a) => a.profile_flag(),
            Self::Accounts(a) => a.profile_flag(),
            Self::Counterparty(a) => a.profile_flag(),
            Self::Fees(a) => a.profile_flag(),
            Self::Pay(a) => a.profile.as_deref(),
            Self::Mpp(a) => a.profile_flag(),
            Self::Pool(a) => a.profile_flag(),
            Self::Profile(a) => a.profile_flag(),
            Self::Credentials(a) => a.profile_flag(),
            Self::Vault(a) => a.profile_flag(),
            Self::Trade(a) => a.profile.as_deref(),
            Self::Trustline(a) => a.profile.as_deref(),
            Self::Claim(a) => a.profile.as_deref(),
            Self::Toolsets(a) => a.profile_flag(),
            Self::SmartAccount(a) => a.profile_flag(),
            Self::Balances(a) => a.profile.as_deref(),
            Self::Friendbot(_) => None,
        }
    }
}

/// Stack size in bytes of the thread that runs the body of either role.
///
/// The main thread has 1 MiB on Windows and 8 MiB by default on Linux and macOS. In a debug build,
/// parsing the command line and polling the command futures take more than 1 MiB. One fixed size
/// gives every platform and build profile the same stack. A unit test that needs more than a test
/// thread has runs its body on this size through `test_rpc::on_body_stack`.
pub(crate) const BODY_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Opens native storage only for the explicit live acceptance entry point.
#[cfg(feature = "live-platform-keyring")]
fn live_acceptance_entry(explicit: bool) -> Result<(), stellar_agent_core::error::WalletError> {
    use stellar_agent_network::keyring::live::{
        LivePlatformKeyring, init_platform_keyring_store_live,
    };
    let refusal = |detail: &str| {
        stellar_agent_core::error::WalletError::Auth(
            stellar_agent_core::error::AuthError::KeyringPlatformError {
                detail: format!("STELLAR_AGENT_TEST_STORAGE_ISOLATED: {detail}"),
            },
        )
    };
    acceptance_storage::dispatch(
        explicit,
        cfg!(feature = "live-platform-keyring"),
        std::env::var("STELLAR_AGENT_TEST_KEYRING").ok().as_deref(),
        std::env::var("STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING")
            .ok()
            .as_deref(),
        || {
            if explicit {
                Err(refusal(
                    "live child entry requires platform acceptance selection",
                ))
            } else {
                Ok(())
            }
        },
        || {
            init_platform_keyring_store_live(
                LivePlatformKeyring::acknowledge_real_platform_keyring(),
            )
        },
    )
    .map_err(refusal)?
}

/// Selects the process role, hardens the process, and runs the role's body on its own thread.
///
/// Both roles harden on the initial thread before another thread exists, because later threads
/// inherit no-new-privs from the thread that starts them. On Linux, both roles set non-dumpable and
/// exit with code 1 when that fails, and the server role also sets no-new-privs and starts with a
/// warning when that fails.
fn main() {
    #[allow(unused_mut)]
    let mut args = std::env::args_os().collect::<Vec<_>>();
    #[cfg(feature = "live-platform-keyring")]
    {
        let explicit = args
            .get(1)
            .is_some_and(|arg| arg == "--test-live-platform-keyring");
        if explicit {
            args.remove(1);
        }
        if let Err(error) = live_acceptance_entry(explicit) {
            common::render::render_json(&stellar_agent_core::envelope::Envelope::<()>::err_raw(
                "auth.keyring_platform_error",
                error.to_string(),
            ));
            std::process::exit(1);
        }
    }
    match role::select(&args, cfg!(windows)) {
        role::Role::Server { skip, display_name } => {
            #[allow(
                clippy::expect_used,
                reason = "no thread means no server, as no runtime does in run_server_process"
            )]
            let code = process_hardening::guarded_start(
                stellar_agent_mcp::entry::harden_process,
                |errno| process_hardening::report_server_refusal(&mut std::io::stderr(), errno),
                || {
                    on_body_thread(move || -> i32 {
                        #[cfg(not(feature = "live-platform-keyring"))]
                        let server_args = std::env::args().skip(skip);
                        #[cfg(feature = "live-platform-keyring")]
                        let server_args = args
                            .into_iter()
                            .skip(skip)
                            .map(|arg| arg.into_string().expect("Unicode argument"));
                        stellar_agent_mcp::entry::run_server_process(display_name, server_args)
                    })
                    .expect("Failed starting the server thread")
                },
            );
            std::process::exit(code)
        }
        role::Role::Tool => std::process::exit(process_hardening::guarded_start(
            process_hardening::harden_process,
            process_hardening::report_tool_refusal,
            || {
                on_body_thread(move || run(args))
                    .unwrap_or_else(|err| render_runtime_unavailable(&err))
            },
        )),
    }
}

/// Runs `body` on a thread with a [`BODY_STACK_SIZE`] stack and returns its result.
///
/// The thread is named `main`, so a panic or stack-overflow report reads as on the main thread. A
/// panic in `body` resumes on the calling thread without a second report, and the process ends with
/// the panic exit code.
///
/// # Errors
///
/// The operating system's error when the thread cannot be created. `body` did not run then.
fn on_body_thread<T: Send + 'static>(
    body: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<T> {
    let thread = std::thread::Builder::new()
        .name("main".to_owned())
        .stack_size(BODY_STACK_SIZE)
        .spawn(body)?;
    Ok(thread
        .join()
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload)))
}

fn render_runtime_unavailable(err: &dyn std::fmt::Display) -> i32 {
    common::render::render_json(&stellar_agent_core::envelope::Envelope::<()>::err_raw(
        "wallet.runtime_unavailable",
        format!("the async runtime could not be started ({err}); the command did not run"),
    ));
    1
}

/// Runs [`async_main`] on a multi-thread runtime and returns its exit code.
///
/// The runtime shuts down without waiting for its remaining tasks, so a task still blocked on a
/// terminal or socket read does not hold the exit.
fn run(args: Vec<std::ffi::OsString>) -> i32 {
    stellar_agent_core::test_trace::record("runtime");
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => {
            let exit_code = runtime.block_on(async_main(args));
            runtime.shutdown_background();
            exit_code
        }
        Err(err) => render_runtime_unavailable(&err),
    }
}

async fn async_main(args: Vec<std::ffi::OsString>) -> i32 {
    // First, so that later `tracing` events pass the redaction layer. When this fails, this call
    // did not install that layer.
    let init_result = observability::init_subscriber(None);

    if let Err(err) = &init_result {
        // Without a subscriber, `tracing::error!` would drop this event.
        #[allow(clippy::print_stderr)]
        {
            eprintln!("stellar-agent: subscriber init failed ({err}); continuing without logs");
        }
    }

    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => return report_parse_error(&error),
    };

    // A failed scan never stops the command.
    let _ = startup_advisory_for(&cli.command, |path, open_writer| {
        advisory::run_startup_advisory(path, open_writer)
    });

    match cli.command {
        Commands::Mcp(_) => {
            common::render::render_json(&stellar_agent_core::envelope::Envelope::<()>::err_raw(
                "validation.usage_error",
                "use stellar-agent mcp serve [--profile <NAME>]",
            ));
            1
        }
        Commands::Vault(args) => commands::vault::run(&args).await,
        Commands::Trade(args) => commands::trade::run(&args).await,
        Commands::Trustline(args) => commands::trustline::run(&args).await,
        Commands::Claim(args) => commands::claim::run(&args).await,
        Commands::Approve(args) => commands::approve::dispatch(args).await,
        Commands::Audit(args) => commands::audit::run(&args).await,
        Commands::Tx(args) => commands::tx::run(&args).await,
        Commands::Accounts(args) => commands::accounts::run(&args).await,
        Commands::Balances(args) => commands::balances::run(&args).await,
        Commands::Counterparty(args) => commands::counterparty::run(&args).await,
        Commands::Credentials(args) => commands::credentials::run(&args).await,
        Commands::Fees(args) => commands::fees::run(&args).await,
        Commands::Friendbot(args) => commands::friendbot::run(&args).await,
        Commands::Pay(args) => commands::pay::run(&args).await,
        Commands::Mpp(args) => commands::mpp::run(args).await,
        Commands::Pool(args) => commands::pool::run(&args).await,
        Commands::Profile(args) => commands::profile::run(&args).await,
        Commands::Toolsets(args) => commands::toolsets::run(&args).await,
        Commands::SmartAccount(args) => commands::smart_account::run(&args).await,
    }
}

/// Reports an argument-parsing outcome and returns the exit code.
///
/// `--help` and `--version` print to stdout and exit `0` here. Every other outcome is one
/// `validation.usage_error` envelope on stdout and exit code `1`, so a script reads a usage refusal
/// like every other refusal. `mcp serve` does not come here: the server role parses its own
/// arguments.
fn report_parse_error(error: &clap::Error) -> i32 {
    use clap::error::ErrorKind;
    match error.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => error.exit(),
        _ => {
            common::render::render_json(&usage_error_envelope(error));
            1
        }
    }
}

/// Builds a usage refusal from the error class and the argument names of the schema.
///
/// Rejected values and the text of an unknown error never enter the envelope, because a mistyped
/// command line can hold a secret. The accepted values come from the schema, and the text of
/// `OutputFormatInvalid` is fixed.
fn usage_error_envelope(error: &clap::Error) -> stellar_agent_core::envelope::Envelope<()> {
    use std::error::Error as _;

    use clap::CommandFactory;
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    use stellar_agent_core::error::ValidationError;

    // Even in the argument context, an unknown flag or subcommand is caller input. Only a name that
    // the schema defines passes.
    let reported = match error.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(name)) => vec![name.as_str()],
        Some(ContextValue::Strings(names)) => names.iter().map(String::as_str).collect(),
        _ => Vec::new(),
    };
    let mut command = Cli::command();
    command.build();
    let names: Vec<String> = reported
        .into_iter()
        .filter_map(|name| schema_argument_name(&command, name))
        .collect();
    let output_refusal = error
        .source()
        .and_then(|source| source.downcast_ref::<ValidationError>())
        .filter(|refusal| matches!(refusal, ValidationError::OutputFormatInvalid));
    let message = if names.is_empty() {
        "command-line arguments are not valid; run the command with --help for the accepted arguments".to_owned()
    } else if let Some(refusal) = output_refusal {
        format!("{}: {refusal}", names.join(", "))
    } else {
        let class = match error.kind() {
            ErrorKind::MissingRequiredArgument => "a required argument is missing",
            ErrorKind::ArgumentConflict => "arguments conflict",
            ErrorKind::TooManyValues => "too many values",
            ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
                "the number of values is not valid"
            }
            ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
                "the argument value is not valid"
            }
            _ => "command-line arguments are not valid",
        };
        // The list is empty when an option without fixed choices gets no value.
        let hint = match error.get(ContextKind::ValidValue) {
            Some(ContextValue::Strings(values)) if !values.is_empty() => {
                format!("accepted values: {}", values.join(", "))
            }
            _ => "run the command with --help for the accepted arguments".to_owned(),
        };
        format!("{class}: {}; {hint}", names.join(", "))
    };
    stellar_agent_core::envelope::Envelope::<()>::err_raw("validation.usage_error", message)
}

/// Returns the schema's own name for `reported`, never the supplied text.
fn schema_argument_name(command: &clap::Command, reported: &str) -> Option<String> {
    for argument in command.get_arguments() {
        if reported == argument.to_string()
            || (argument.is_positional()
                && argument.get_value_names().is_some_and(
                    |names| matches!(names, [name] if reported == format!("<{name}>")),
                ))
            || argument
                .get_long()
                .is_some_and(|long| reported == format!("--{long}"))
        {
            return Some(argument.get_long().map_or_else(
                || argument.get_id().as_str().to_owned(),
                |long| format!("--{long}"),
            ));
        }
    }
    command
        .get_subcommands()
        .find_map(|subcommand| schema_argument_name(subcommand, reported))
}

/// Loads the profile and passes its audit log path, with an opener for its writer, to `scan`.
///
/// A profile that does not load skips the advisory with a `debug!` event only. The subcommand owns
/// the refusal, and some commands run without a profile file.
fn run_profile_startup_advisory(
    profile_flag: Option<&str>,
    scan: impl FnOnce(
        &std::path::Path,
        Box<dyn FnOnce() -> Result<Arc<Mutex<AuditWriter>>, String> + '_>,
    ) -> advisory::AdvisoryResult,
) -> advisory::AdvisoryResult {
    let resolved = resolve_profile_name(profile_flag);
    match common::profile_access::load_profile_reconciled(&resolved) {
        Ok(profile) => scan(
            &profile.audit_log_path,
            Box::new(|| {
                stellar_agent_network::audit_acquisition::open_unregistered(
                    &profile,
                    &resolved.name,
                    common::profile_access::ProfileOrigin::Persisted,
                )
                .map(|writer| Arc::new(Mutex::new(writer)))
                .map_err(|error| error.to_string())
            }),
        ),
        Err(error) => {
            tracing::debug!(
                code = error.code(),
                "startup advisory: profile not loaded; advisory skipped"
            );
            advisory::AdvisoryResult::default()
        }
    }
}

/// Whether `command` skips the startup advisory.
///
/// Profile creation, signing, enablement, and policy edits show a preview before writing.
/// Policy usage must leave the audit log untouched.
/// Profile deletion asks for confirmation. The advisory can append an audit row
/// and write to stderr, so it would come before that preview or question.
/// `accounts generate-key` and `toolsets pack` must never touch a profile, even through
/// the environment.
fn defers_startup_advisory(command: &Commands) -> bool {
    matches!(command, Commands::Accounts(args) if args.generates_key_offline())
        || matches!(command, Commands::Toolsets(args) if args.packs_offline())
        || matches!(
            command,
            Commands::Profile(args)
                if matches!(
                    args.subcommand,
                    commands::profile::ProfileSubcommand::Init(_)
                        | commands::profile::ProfileSubcommand::SignPolicy(_)
                        | commands::profile::ProfileSubcommand::Delete(_)
                        | commands::profile::ProfileSubcommand::EnableProtections(_)
                        | commands::profile::ProfileSubcommand::Policy(_)
                )
        )
}

fn startup_advisory_for(
    command: &Commands,
    scan: impl FnOnce(
        &std::path::Path,
        Box<dyn FnOnce() -> Result<Arc<Mutex<AuditWriter>>, String> + '_>,
    ) -> advisory::AdvisoryResult,
) -> advisory::AdvisoryResult {
    if defers_startup_advisory(command) {
        return advisory::AdvisoryResult::default();
    }
    run_profile_startup_advisory(command.profile_flag(), scan)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, reason = "test-only")]

    use super::*;

    #[cfg(feature = "live-platform-keyring")]
    #[test]
    #[serial_test::serial]
    fn live_acceptance_entry_requires_its_named_permit() {
        use stellar_agent_test_support::env_guard::ScopedEnvVar;
        let _selection = ScopedEnvVar::new(
            "STELLAR_AGENT_TEST_KEYRING",
            Some(std::ffi::OsStr::new("platform")),
        );
        for permit in [None, Some(std::ffi::OsStr::new("invalid"))] {
            let _env = ScopedEnvVar::new("STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING", permit);
            let error = live_acceptance_entry(true).expect_err("missing live permit must refuse");
            assert!(error.to_string().contains("exact permit"));
            assert!(
                error
                    .to_string()
                    .contains("STELLAR_AGENT_TEST_STORAGE_ISOLATED")
            );
        }
    }

    /// The release proof matrix, read from beside its checker.
    const PROOF_MATRIX: &str = include_str!("../../../.github/scripts/proof-matrix.toml");

    /// Every CLI name of the release proof matrix, a row's verb or an excluded
    /// entry's, is a subcommand path of the CLI's definition.
    #[test]
    fn every_proof_matrix_cli_name_is_a_subcommand() {
        use clap::CommandFactory as _;

        let matrix: toml::Table = toml::from_str(PROOF_MATRIX).expect("the matrix parses");
        let mut names = Vec::new();
        for table in ["row", "excluded"] {
            let entries = matrix
                .get(table)
                .and_then(toml::Value::as_array)
                .expect("the matrix holds the table");
            for entry in entries {
                if entry.get("surface").and_then(toml::Value::as_str) == Some("cli") {
                    let name = entry.get("name").and_then(toml::Value::as_str);
                    names.push(name.expect("a CLI entry has a name").to_owned());
                }
            }
        }
        assert!(!names.is_empty(), "the matrix names CLI entries");
        let cli = Cli::command();
        let unknown: Vec<&String> = names
            .iter()
            .filter(|name| {
                let mut command = &cli;
                for word in name.split(' ') {
                    match command.find_subcommand(word) {
                        Some(subcommand) => command = subcommand,
                        None => return true,
                    }
                }
                false
            })
            .collect();
        assert!(
            unknown.is_empty(),
            "matrix CLI names that are no subcommand: {unknown:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn startup_refusal_log_omits_the_requested_profile() {
        use stellar_agent_test_support::log_capture::{CaptureWriter, inert_dispatcher};
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("test home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let _inert = inert_dispatcher();
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            run_profile_startup_advisory(Some("CREDMARKER7"), |_, _| {
                unreachable!("an absent profile cannot be scanned")
            });
        });
        let logs = capture.captured_str();
        assert!(logs.contains("startup advisory: profile not loaded; advisory skipped"));
        assert!(logs.contains("code="));
        assert!(!logs.contains("CREDMARKER7"));
        assert!(!logs.contains("profile="));
    }

    #[test]
    fn startup_advisory_writer_failure_keeps_stderr() {
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "advisory::tests::advisory_writer_open_failure_warns_once_and_keeps_findings",
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .expect("run advisory failure fixture");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("test result: ok. 1 passed"), "{stdout}");
        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 2, "{stderr}");
        for (line, byte) in lines.iter().zip(["ab", "cd"]) {
            assert_eq!(
                *line,
                format!(
                    "[advisory] rule 4 references revoked verifier {}; \
                     run 'stellar-agent smart-account migrate-verifier' to remediate",
                    byte.repeat(32),
                )
            );
        }
    }

    #[test]
    fn startup_advisory_production_writer_failure_keeps_stderr() {
        let output = common::test_support::child_command(
            "advisory::tests::startup_advisory_production_open_failure_warns_once_and_keeps_findings",
            &[],
        )
            .arg("--exact")
            .output()
            .expect("run production advisory failure fixture");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("test result: ok. 1 passed"), "{stdout}");
        assert_eq!(
            stderr.trim_end(),
            format!(
                "[advisory] rule 4 references revoked verifier {}; \
                 run 'stellar-agent smart-account migrate-verifier' to remediate",
                "ab".repeat(32),
            ),
        );
    }

    /// Parses an argument vector the way `main` does and returns the profile
    /// the startup advisory would scan.
    fn advisory_profile_flag(argv: &[&str]) -> Option<String> {
        let cli = Cli::try_parse_from(argv).expect("argv must parse");
        cli.command.profile_flag().map(str::to_owned)
    }

    /// `profile policy add-counterparty` requires its flag and reports it.
    #[test]
    fn profile_policy_reports_its_flag() {
        assert_eq!(
            advisory_profile_flag(&[
                "stellar-agent",
                "profile",
                "policy",
                "add-counterparty",
                "--profile",
                "alice",
                "--recipient",
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
            ]),
            Some("alice".to_owned())
        );
    }

    /// A verb that resolves the environment variable reports no flag when none
    /// was given, so the advisory falls through exactly as the command does.
    #[test]
    fn a_resolving_verb_reports_its_flag_or_nothing() {
        assert_eq!(
            advisory_profile_flag(&[
                "stellar-agent",
                "trustline",
                "--from",
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
                "--asset",
                "USDC",
            ]),
            None,
            "no flag means fall through to STELLAR_AGENT_PROFILE, then \"default\""
        );
        assert_eq!(
            advisory_profile_flag(&[
                "stellar-agent",
                "trustline",
                "--from",
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
                "--asset",
                "USDC",
                "--profile",
                "alice",
            ]),
            Some("alice".to_owned())
        );
    }

    /// The value-moving verbs report no flag when none was given, so the
    /// advisory falls through to `STELLAR_AGENT_PROFILE` exactly as they do.
    ///
    /// No CLI verb carries a clap default on its profile selector
    /// (`tests/cli/profile_flag_discipline.rs` enforces that), so a `Some(..)`
    /// here would mean the advisory scans a different profile's audit log
    /// than the command it precedes.
    #[test]
    fn the_value_moving_verbs_report_their_flag_or_nothing() {
        let pay_without_flag = &[
            "stellar-agent",
            "pay",
            "--source",
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
            "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
            "1",
        ];
        assert_eq!(
            advisory_profile_flag(pay_without_flag),
            None,
            "`pay` resolves the environment variable, so an absent flag must fall through"
        );
        assert_eq!(
            advisory_profile_flag(&[
                "stellar-agent",
                "pay",
                "--profile",
                "alice",
                "--source",
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
                "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
                "1",
            ]),
            Some("alice".to_owned())
        );
        assert_eq!(
            advisory_profile_flag(&[
                "stellar-agent",
                "claim",
                "--source",
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
                &"0".repeat(72),
            ]),
            None,
            "`claim` resolves the environment variable, so an absent flag must fall through"
        );
        assert_eq!(
            advisory_profile_flag(&[
                "stellar-agent",
                "accounts",
                "create",
                "--fund-with-friendbot",
                "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
            ]),
            None,
            "`accounts create` resolves the environment variable, so an absent flag must \
             fall through"
        );
    }

    /// A positional-or-flag verb reports the name it was given in either form.
    #[test]
    fn a_positional_verb_reports_its_effective_name() {
        assert_eq!(
            advisory_profile_flag(&["stellar-agent", "profile", "show", "alice"]),
            Some("alice".to_owned())
        );
        assert_eq!(
            advisory_profile_flag(&["stellar-agent", "profile", "show", "--profile", "alice"]),
            Some("alice".to_owned())
        );
    }

    /// `balances` reports its flag. Without the flag it reports nothing, because
    /// its read never falls back to `"default"`.
    #[test]
    fn balances_reports_its_flag_or_nothing() {
        let argv = [
            "stellar-agent",
            "balances",
            "--account",
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
        ];
        assert_eq!(advisory_profile_flag(&argv), None);
        assert_eq!(
            advisory_profile_flag(&[&argv[..], &["--profile", "alice"]].concat()),
            Some("alice".to_owned())
        );
    }

    /// A verb with no profile selector reports none rather than a literal.
    #[test]
    fn a_profile_less_verb_reports_nothing() {
        assert_eq!(
            advisory_profile_flag(&[
                "stellar-agent",
                "friendbot",
                "--account",
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
            ]),
            None
        );
    }

    /// A trailing `--` guards its operands: a value after it is a positional of
    /// the subcommand, never the advisory's profile.
    #[test]
    fn an_operand_after_the_separator_is_not_a_profile_name() {
        assert_eq!(
            advisory_profile_flag(&["stellar-agent", "profile", "show", "--", "alice"]),
            Some("alice".to_owned()),
            "`alice` here is the positional NAME, which IS the profile"
        );
        assert_eq!(
            advisory_profile_flag(&["stellar-agent", "counterparty", "evict", "--", "circle.com",]),
            None,
            "an operand that is not a profile selector must not be read as one"
        );
    }
}
