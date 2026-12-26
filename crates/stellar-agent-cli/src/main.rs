//! CLI binary for the Stellar agent wallet.
//!
//! Installed as `stellar-agent` on PATH; discovered as `stellar agent ...` by
//! the incumbent `stellar-cli` via the external-binary plugin convention.
//!
//! # Subcommands
//!
//! Run `stellar-agent --help` for the current authoritative subcommand list.
//!
//! # Non-goals
//!
//! - Command-line parsing internals: see `crate::commands` submodules.
//! - Rendering internals: see `crate::render` submodules.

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

/// Version value clap prints after the binary name: the package version, then
/// core's build-state marker on its own line. Built once at runtime because
/// clap takes a `&'static str` and `concat!` accepts only literals.
static VERSION: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{}\n{}",
        env!("CARGO_PKG_VERSION"),
        stellar_agent_core::build_info::MAINNET_WRITE_MARKER
    )
});

/// Stellar agent wallet command-line interface.
///
/// A self-custodial, autonomous Stellar wallet that operates without a
/// central server. Outputs JSON by default for scripting.
#[derive(Debug, Parser)]
#[command(
    name = "stellar-agent",
    author,
    version = VERSION.as_str(),
    about = "Self-custodial Stellar agent wallet CLI",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the MCP stdio server.
    Mcp(commands::mcp::McpArgs),

    /// Approve a pending approval: a terminal prompt on standard testnet, a pinned passkey with mainnet protections.
    ///
    /// Provides:
    /// - `approve --id <nonce> --profile <name>`: read a pending approval from the store,
    ///   render a wallet-controlled summary, and record the approval. A standard
    ///   testnet profile prompts y/n at the terminal. A mainnet or protected
    ///   testnet profile approves with a passkey, in the local browser or at the
    ///   signed approval origin.
    /// - `approve --id <nonce> --profile <name> --yes`: approves without a prompt
    ///   on standard testnet. Mainnet refuses it with
    ///   `approve.yes_refused_on_mainnet`, and protected testnet with
    ///   `approval.presence_required`.
    /// - Subcommands: `revoke`, `gc`, `list`, `status`, `serve`, `operator`, and
    ///   `credential`.
    Approve(commands::approve::ApproveArgs),

    /// Submission-record subcommand group.
    ///
    /// Provides:
    /// - `tx status <HASH>`: reconcile one submitted transaction against the
    ///   chain and, for an ordinary testnet exposure, record a reported
    ///   success. This is the way out of `submission.tx_timeout`.
    /// - `tx receipt clear <ENVELOPE_HASH> --acknowledge`: close a submission
    ///   record after reconciling it against the chain.
    Tx(commands::tx::TxArgs),

    /// Audit-log management subcommand group.
    ///
    /// Provides:
    /// - `audit verify <log-path>` — walk the hash-chained audit log at
    ///   `<log-path>` and verify the chain integrity from the oldest rotated
    ///   file to the current active file.
    /// - `audit reanchor`, `audit acknowledge-outbox-loss`, and
    ///   `audit bind-carriers`.
    Audit(commands::audit::AuditArgs),

    /// Account-management subcommand group.
    ///
    /// Provides:
    /// - `accounts create` — create a new Stellar account on-chain via
    ///   sponsored `CreateAccount` op or Friendbot (standard testnet only).
    /// - `accounts deploy-c` — deploy a new OZ smart-account (C-account)
    ///   contract instance via Soroban `CreateContractV2`.
    Accounts(commands::accounts::AccountsArgs),

    /// Display native XLM and trustline balances for an account.
    ///
    /// Uses the Stellar RPC endpoint (not Horizon).
    Balances(commands::balances::BalancesArgs),

    /// Counterparty-resolution cache management.
    ///
    /// Provides:
    /// - `counterparty list [--profile <name>]` — list cached stellar.toml
    ///   bindings for the profile (home domain + expiry timestamps).
    /// - `counterparty refresh <home-domain> [--profile <name>]` — force-fetch
    ///   `https://<home-domain>/.well-known/stellar.toml`, HMAC-protect it, and
    ///   write to the per-profile cache.
    /// - `counterparty evict`, `counterparty warm-up`, and
    ///   `counterparty rotate-hmac-key`.
    Counterparty(commands::counterparty::CounterpartyArgs),

    /// Fund a testnet or futurenet account via the Stellar Friendbot endpoint.
    ///
    /// Structurally refuses mainnet (returns error
    /// `network.friendbot_mainnet_forbidden` before any HTTP call is issued).
    Friendbot(commands::friendbot::FriendbotArgs),

    /// Fee statistics and classic fee selection helpers.
    Fees(commands::fees::FeesArgs),

    /// Send a payment from source to destination.
    ///
    /// Enforces SEP-29 memo-required destinations. With mainnet
    /// protections only the full pipeline runs, under the checked authorization.
    /// On mainnet the staged modes, and every run of a build without
    /// `mainnet-write`, refuse with `network.mainnet_write_forbidden` before any
    /// RPC call. Protected testnet
    /// refuses the staged modes with `profile.protected_writes_unavailable`.
    /// Supports three-stage pipeline: `--build-only`, `--sign-only <xdr>`,
    /// `--submit-only <xdr>`. Default: build → sign → submit atomically.
    Pay(Box<commands::pay::PayArgs>),

    /// Testnet-only sponsored Machine Payments Protocol charges.
    Mpp(commands::mpp::MppArgs),

    /// Channel-account pool subcommand group.
    ///
    /// Provides:
    /// - `pool init --size N [--profile P]` — fund N channel accounts via
    ///   one CAP-33 sponsored-reserve sandwich. `--size` must be 1..=19.
    /// - `pool list [--profile P]` — list channels and their on-chain sequence numbers.
    /// - `pool status [--profile P]` — utilisation: free / in-flight / total.
    Pool(commands::pool::PoolArgs),

    /// Profile-management subcommand group.
    ///
    /// Provides:
    /// - `profile list` — list known profile names.
    /// - `profile init` — write a profile, create the keys only the wallet
    ///   uses, and enroll the signer.
    /// - `profile show <name>` — print a profile's resolved configuration.
    /// - `profile migrate <name>` — migrate a profile schema to the current
    ///   version.
    /// - `profile enroll-signer` — import the MCP signer seed into the
    ///   profile's keyring entry.
    /// - `profile enroll-owner-key` — enroll the policy-file owner ed25519
    ///   PUBLIC key into the profile's keyring entry.
    /// - `profile sign-policy` — sign a V1 policy file with the owner key.
    /// - `profile rotate-nonce-key <name>` — rotate the HMAC nonce key.
    /// - `profile rotate-attestation-key <name>` — rotate the approval-spine
    ///   attestation HMAC key.
    /// - `profile rotate-audit-key <name>` — rotate the hash-chain audit-log
    ///   chain-root HMAC key.
    /// - `profile rotate-counterparty-key <name>` — rotate the stellar.toml
    ///   cache-integrity HMAC key.
    /// - `profile policy`, `policy-check`, `apply-fragment`,
    ///   `bind-signer`, `enable-mainnet`, `enroll-rpc-credential`,
    ///   `add-counterparty`, `rotate-policy-state-key`, `reset-window-state`,
    ///   `reset-mpp-state`, `halt`, and `resume`.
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
    Credentials(commands::credentials::CredentialsArgs),

    /// Deposit or withdraw from a DeFindex vault.
    ///
    /// Enforces the ordered trust gate: vault WASM-hash pin, role
    /// disclosure, upgradable-flag check.  Signs and submits via the wallet's
    /// smart-account. Standard testnet only. A mainnet profile refuses with
    /// `network.mainnet_write_forbidden` and a protected testnet profile with
    /// `profile.protected_writes_unavailable`, before any key access or RPC
    /// request.
    Vault(commands::vault::VaultArgs),

    /// Swap tokens via the Soroswap ROUTER-DIRECT path.
    ///
    /// Enforces the ordered trust gate: venue allowlist, router WASM-hash pin,
    /// on-chain slippage re-verify.  Requires absolute `amount_out_min` (not a
    /// percent). Signs via the wallet's smart account on standard testnet.
    /// Mainnet returns `network.mainnet_write_forbidden` and protected testnet
    /// returns `profile.protected_writes_unavailable` before key access or RPC.
    Trade(commands::trade::TradeArgs),

    /// Create or remove a Stellar classic trustline (`ChangeTrust`).
    ///
    /// Enforces the full ordered trust gate before signing:
    /// operator policy evaluation, denomination resolver (USDT refusal +
    /// known-lookalike denylist + pinned-issuer-mismatch + unpinned-bare-code),
    /// live issuer-flag fetch (an issuer read error refuses),
    /// wallet-controlled clawback opt-in check, and preview disclosure.
    Trustline(commands::trustline::TrustlineArgs),

    /// Claim a Stellar claimable balance (`ClaimClaimableBalance`).
    ///
    /// By default, build, sign and submit. Full and build modes prepare
    /// a preview and evaluate policy before checking claimant membership,
    /// predicate, trustline, fee cap and spendable XLM. Only standard testnet
    /// accepts `--build-only`, `--sign-only <xdr>` and `--submit-only <xdr>`.
    /// Mainnet stages and builds without `mainnet-write` on mainnet refuse
    /// with `network.mainnet_write_forbidden`. Protected testnet refuses these stages with
    /// `profile.protected_writes_unavailable`.
    Claim(Box<commands::claim::ClaimArgs>),

    /// Toolset install, uninstall, list, and capability check (`toolsets run`).
    ///
    /// Provides:
    /// - `toolsets install <pkg>@<version> --file <path> --shasum <hex>
    ///   --signature <hex> --publisher <G-strkey> [--force] [--allow-downgrade]`
    ///   — install a toolset from a signed `.tar.gz` package with cryptographic
    ///   provenance verification (hash + ed25519 signature + trust set).
    /// - `toolsets uninstall <pkg>` — remove an installed toolset.
    /// - `toolsets list` and `toolsets run`.
    ///
    /// No MCP tool or capability registration at install time.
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
    #[command(visible_alias = "sa")]
    SmartAccount(commands::smart_account::SmartAccountArgs),
}

impl Commands {
    /// The profile name the selected subcommand operates on, before the
    /// environment-variable and `"default"` fall-through.
    ///
    /// `Some(name)` is a name the subcommand itself will use: an explicit
    /// `--profile` or a positional `<NAME>`. `None` means the subcommand
    /// supplied nothing, so [`resolve_profile_name`] falls through exactly as
    /// the subcommand does.
    ///
    /// Feeding this to [`resolve_profile_name`] is what makes the startup
    /// advisory's profile equal the command's own: both sides consume the same
    /// parsed value through the same resolver.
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
            // No profile selector: `balances` targets an account through
            // `--rpc-url`, `friendbot` funds one through a funding endpoint.
            Self::Balances(_) | Self::Friendbot(_) => None,
        }
    }
}

/// Stack size of the thread that runs the body of either role.
///
/// The main thread's stack is set by the platform: 1 MiB on Windows, 8 MiB on
/// Linux and macOS. Parsing the command line and polling the command futures
/// take more than 1 MiB in a debug build, whose frames and future state
/// machines are not compacted. Each role therefore runs on a thread with this
/// stack, the size the Linux and macOS main thread provides, so every
/// platform and build profile runs the body with the same stack. A unit test
/// whose command body needs more than the test thread's stack runs it on a
/// thread of this size through `test_rpc::on_body_stack`.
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

/// Selects the process role before either role initializes its runtime.
///
/// Both roles harden on the initial thread before spawning any other thread.
/// The tool role sets non-dumpable and exits on failure; the server role sets
/// non-dumpable and no-new-privs so every server thread inherits both.
/// Each role's body then runs on a thread of [`BODY_STACK_SIZE`] bytes.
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
            stellar_agent_mcp::entry::harden_process();
            #[allow(
                clippy::expect_used,
                reason = "no thread means no server, as no runtime does in run_server_process"
            )]
            let code = on_body_thread(move || -> i32 {
                #[cfg(not(feature = "live-platform-keyring"))]
                let server_args = std::env::args().skip(skip);
                #[cfg(feature = "live-platform-keyring")]
                let server_args = args
                    .into_iter()
                    .skip(skip)
                    .map(|arg| arg.into_string().expect("Unicode argument"));
                stellar_agent_mcp::entry::run_server_process(display_name, server_args)
            })
            .expect("Failed starting the server thread");
            std::process::exit(code)
        }
        role::Role::Tool => std::process::exit(process_hardening::guarded_start(
            process_hardening::harden_process,
            || {
                on_body_thread(move || run(args))
                    .unwrap_or_else(|err| render_runtime_unavailable(&err))
            },
        )),
    }
}

/// Runs `body` on a thread with a [`BODY_STACK_SIZE`] stack and returns its
/// result once the thread ends.
///
/// The thread is named `main`, so a panic or stack-overflow report names the
/// thread as it would on the main thread. A panic in `body` resumes on the
/// calling thread without a second report, and the process ends with the
/// panic exit code. A `std::process::exit` inside `body` ends the process
/// directly.
///
/// # Errors
///
/// The operating system's error when the thread cannot be created.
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

/// Renders the refusal for a command whose runtime could not be started and
/// returns the exit code `1`.
fn render_runtime_unavailable(err: &dyn std::fmt::Display) -> i32 {
    common::render::render_json(&stellar_agent_core::envelope::Envelope::<()>::err_raw(
        "wallet.runtime_unavailable",
        format!("the async runtime could not be started ({err}); the command did not run"),
    ));
    1
}

/// Builds the multi-thread runtime and runs [`async_main`] on it, returning
/// the command's exit code.
///
/// The runtime is shut down without waiting for its remaining tasks, so a
/// task still blocked on a terminal or socket read does not hold the exit.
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

/// Runs the parsed command and returns its exit code.
async fn async_main(args: Vec<std::ffi::OsString>) -> i32 {
    // Install the subscriber first so any subsequent `tracing::*` call
    // participates in the redaction pipeline.
    let init_result = observability::init_subscriber(None);

    if let Err(err) = &init_result {
        // Subscriber install failed; emit a plain fallback to stderr, then
        // parse and run the command without logs. Using `eprintln!` here
        // rather than `tracing::error!` is deliberate: without an installed
        // subscriber, `tracing::error!` would silently drop the event.
        #[allow(clippy::print_stderr)]
        {
            eprintln!("stellar-agent: subscriber init failed ({err}); continuing without logs");
        }
    }

    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => return report_parse_error(&error),
    };

    // ── Startup advisory ────────────────────────────────────────────────────
    //
    // Scans the local audit log for context rules referencing revoked or retired
    // verifier wasm hashes (VERIFIER_ALLOWLIST). Non-fatal: errors are logged
    // at warn level; CLI startup is never aborted.
    //
    // Profile name: the name the parsed subcommand itself operates on, run
    // through the same resolver the subcommand uses. The advisory therefore
    // scans the audit log of the profile the command uses.
    //
    // `profile init`, `profile enable-protections` (alias `enable-mainnet`)
    // and the `profile policy` verbs skip the scan (see
    // `defers_startup_advisory`). Each shows its spending preview on stderr
    // before its first write. The scan may append an audit row and write to
    // stderr ahead of that preview.
    //
    // `run_startup_advisory` accepts no `StellarRpcClient`: the advisory scan is
    // strictly local and issues no network calls.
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

/// Reports an argument-parsing outcome that ends the process and returns the
/// exit code.
///
/// `--help` and `--version` print their text to stdout through clap and exit
/// `0`. Every other parse failure prints one `validation.usage_error` error
/// envelope on stdout and exits `1`, the code of every other error, so a
/// script sees one envelope for every invocation and nothing on stderr.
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

/// Builds a usage refusal from the error class and schema-defined argument names.
/// Parser renderings and rejected values never enter the envelope.
fn usage_error_envelope(error: &clap::Error) -> stellar_agent_core::envelope::Envelope<()> {
    use clap::CommandFactory;
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    // Match the parser's argument context against the schema before using it.
    // Unknown flags and subcommands are caller input, even in this context.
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
    let message = if names.is_empty() {
        "command-line arguments are not valid; run the command with --help for the accepted arguments".to_owned()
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
        format!(
            "{class}: {}; run the command with --help for the accepted arguments",
            names.join(", ")
        )
    };
    stellar_agent_core::envelope::Envelope::<()>::err_raw("validation.usage_error", message)
}

/// Returns only a name defined by the command schema, never the supplied text.
fn schema_argument_name(command: &clap::Command, reported: &str) -> Option<String> {
    for argument in command.get_arguments() {
        if reported == argument.to_string()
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

/// Loads the selected profile locally before scanning its configured audit log.
///
/// A profile-load failure skips the advisory silently: subcommand dispatch
/// owns every refusal, and the commands that need no profile (`profile init`
/// on a fresh installation, the vault verbs) run without a profile on disk.
/// The skip is recorded at `debug!` only, so stderr carries one report per
/// failure and none for a profile that does not exist yet.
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
/// `profile init`, `profile enable-protections` (alias `enable-mainnet`), and policy verbs
/// show a spending preview before writing. `profile delete` confirms before any write.
/// These commands defer the advisory because it can write audit rows and stderr text.
fn defers_startup_advisory(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Profile(args)
            if matches!(
                args.subcommand,
                commands::profile::ProfileSubcommand::Init(_)
                    | commands::profile::ProfileSubcommand::Delete(_)
                    | commands::profile::ProfileSubcommand::EnableProtections(_)
                    | commands::profile::ProfileSubcommand::Policy(_)
            )
    )
}

/// Runs the startup advisory for `command`: nothing for a command that
/// defers it (see [`defers_startup_advisory`]), and otherwise the scan of the
/// audit log of the profile the command operates on.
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

    /// A verb with no profile selector reports none rather than a literal.
    #[test]
    fn a_profile_less_verb_reports_nothing() {
        assert_eq!(
            advisory_profile_flag(&[
                "stellar-agent",
                "balances",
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
