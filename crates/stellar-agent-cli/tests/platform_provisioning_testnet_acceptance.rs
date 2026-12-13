//! Live protected Testnet installation and current readiness; no transaction execution.
#![allow(
    clippy::panic,
    clippy::print_stdout,
    reason = "fixed refusal diagnostics and sanitized acceptance evidence"
)]

mod acceptance;
#[path = "../src/acceptance_storage.rs"]
mod acceptance_storage;

use acceptance::{
    platform::{self, Adapter, refused},
    providers::{Environment, RealFactory, Refusal},
};
use std::{
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use stellar_agent_core::profile::{Profile, schema::ProviderRole};
use stellar_agent_network::{
    StellarRpcClient,
    keyring::live::{LivePlatformKeyring, init_platform_keyring_store_live},
};

struct Process;
impl Environment for Process {
    fn get(&self, name: &str) -> Result<String, std::env::VarError> {
        std::env::var(name)
    }
    fn present(&self, name: &str) -> bool {
        std::env::var_os(name).is_some()
    }
}
struct Native(Arc<AtomicBool>);
impl Adapter for Native {
    fn initialize(&self) -> Result<(), Refusal> {
        if std::env::consts::OS != "linux" || keyring_core::get_default_store().is_some() {
            return Err(refused("native", "fresh_linux_process_required"));
        }
        init_platform_keyring_store_live(LivePlatformKeyring::acknowledge_real_platform_keyring())
            .map_err(|_| refused("native", "initialization_failed"))
    }
    fn command(&self, binary: &Path, home: &Path) -> Result<Command, Refusal> {
        let mut command = stellar_agent_test_support::cli_child::cli_command(binary, home)
            .map_err(|_| refused("child", "isolation_failed"))?;
        let argument = acceptance_storage::child_argument(
            true,
            Some("platform"),
            Some("real-platform-keyring"),
        )
        .map_err(|_| refused("child", "grant_failed"))?
        .ok_or_else(|| refused("child", "grant_missing"))?;
        command
            .arg(argument)
            .env("STELLAR_AGENT_TEST_KEYRING", "platform")
            .env(
                "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
                "real-platform-keyring",
            );
        Ok(command)
    }
    fn primary(&self, profile: &Profile) -> Result<StellarRpcClient, Refusal> {
        stellar_agent_network::rpc_endpoint::profile_rpc_client(
            profile,
            ProviderRole::Primary,
            &profile.rpc_url,
        )
        .map_err(|_| refused("readiness", "client_failed"))
    }
    fn grant(&self) -> &str {
        "--test-live-platform-keyring"
    }
    fn cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
            || std::env::var_os("STELLAR_AGENT_HOME")
                .is_some_and(|home| Path::new(&home).join("cancel-request").exists())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protected_testnet_platform_provisioning_is_ready() {
    // Every underlying panic is reported through the fixed attempt protocol.
    std::panic::set_hook(Box::new(|_| {}));
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let signal = tokio::spawn(async move {
        #[cfg(unix)]
        {
            let terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
            let hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup());
            match (terminate, hangup) {
                (Ok(mut terminate), Ok(mut hangup)) => {
                    tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {}, _ = hangup.recv() => {} }
                }
                _ => {
                    // A missing cancellation listener cannot permit provisioning.
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        flag.store(true, Ordering::SeqCst);
    });
    let result = platform::entry(
        &Process,
        &RealFactory,
        &Native(cancelled),
        Path::new(env!("CARGO_BIN_EXE_stellar-agent")),
        true,
    )
    .await;
    signal.abort();
    let _ = signal.await;
    match result {
        Ok(result) if std::env::var_os(platform::WORKER).is_some() => {
            println!("\nPLATFORM_OBSERVATION {result}")
        }
        Ok(mut result) => {
            result["evidence"] = "protected-testnet-platform-ready".into();
            println!("{result}");
        }
        Err(error) => {
            if std::env::var(platform::WORKER).as_deref() == Ok("fresh-owned-home")
                && let Some(home) = std::env::var_os("STELLAR_AGENT_HOME")
                && let Ok(bytes) = serde_json::to_vec(&error)
            {
                let _ = std::fs::write(std::path::Path::new(&home).join("failure.json"), bytes);
            }
            println!(
                "platform prerequisite failed: role={} field={} code={} cleanup_failed={}",
                error.role, error.field, error.category, error.cleanup_failed
            );
            panic!("platform prerequisite failed");
        }
    }
}
