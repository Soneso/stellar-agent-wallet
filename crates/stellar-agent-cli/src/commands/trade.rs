//! `stellar-agent trade` subcommand: Soroswap swap adapter.
//!
//! # What this command does
//!
//! Submits a `swap_exact_tokens_for_tokens` call to the Soroswap ROUTER-DIRECT
//! path through the wallet's smart-account.  Enforces the ordered trust gate:
//!
//! 1. Venue allowlist: Soroswap router for the network (fail-closed).
//! 2. Router WASM-hash pin: two-RPC check against pinned value.
//! 3. Slippage re-verify: on-chain `router_get_amounts_out` re-fetch
//!    immediately before signing.
//!
//! All gate steps run inside `DexSwapAdapter::submit` (no inline duplication).
//!
//! # Operator policy evaluation
//!
//! Loads the operator-signed `PolicyEngineV1` (if `profile.policy.engine == V1`)
//! or a permissive `NoopPolicyEngine` (if `Noop`) and evaluates before submit,
//! value-carrying via `evaluate_with_value`, mirroring the MCP
//! `stellar_dex_trade` twin's `dispatch_gate_with_value` mechanism. The debit
//! leg is built from the SAME `amount_in` / canonicalised path later placed
//! into `DexTradeArgs` (the single-decode invariant). Fail-closed on build
//! failures.
//!
//! # Audit pre-flight (fail-closed)
//!
//! Before the signer is loaded or the swap is submitted, requires the
//! profile's audit chain-root HMAC key to be acquirable via
//! [`crate::commands::value_audit::require_value_audit_writer`], refusing
//! with `audit.chain_key_unavailable` if not. The acquired writer is reused
//! (not re-acquired) for `DefiAdapterCtx::audit_writer`.
//!
//! # Output
//!
//! JSON by default.  Returns `0` on success, `1` on error.

use clap::Args;
use serde_json::json;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::policy::v1::ValueEffects;
use stellar_agent_core::profile::loader as profile_loader;
use stellar_agent_core::profile::schema::Profile;

use stellar_agent_defi::adapter::DefiAdapterCtx;

use super::submission_record::{DefiOperation, defi_entry, defi_rpcs};
use crate::common::network::EndpointUrlFlag;
use crate::common::profile_access::injected_profile_load;
use crate::common::render::render_json;
use stellar_agent_dex::{
    abi::TradeArgs as DexTradeArgs,
    adapter::{DexSwapAdapter, validate_trade_args},
    pins::router_contract_pin,
    sac::canonicalise_path,
    value::dex_trade_value_leg,
};
use stellar_agent_network::init_platform_keyring_store;

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Successful `trade` operation result.
#[derive(Debug, serde::Serialize)]
struct TradeResult {
    /// Human-readable summary of the swap.
    summary: String,
    /// Redacted router address (first-5-last-5).
    router_address_redacted: String,
}

/// Arguments for the `stellar-agent trade` subcommand.
#[derive(Debug, Args)]
pub(crate) struct TradeArgs {
    /// Profile name to load (default: `STELLAR_AGENT_PROFILE` env var, then `"default"`).
    #[arg(long = "profile", value_name = "NAME")]
    pub(crate) profile: Option<String>,

    /// Wallet smart-account address submitting the swap (C-strkey).
    #[arg(long)]
    from: String,

    /// Exact input token amount in the asset's native base unit (7-decimal i128).
    #[arg(long)]
    amount_in: i128,

    /// Minimum output token amount (absolute floor; NOT a percent).
    #[arg(long)]
    amount_out_min: i128,

    /// Swap path (repeatable): first is the input token, last is the output token.
    ///
    /// Each value is a C-strkey, `native`, or `CODE:ISSUER` classic asset.
    /// Supply 2 to 5 elements.
    #[arg(long = "path", num_args = 1)]
    path: Vec<String>,

    /// Swap deadline as a Unix timestamp (seconds).
    ///
    /// Supply a time 1 to 3600 seconds ahead. After settling open reservations, the wallet defaults to 300 seconds ahead.
    #[arg(long)]
    deadline: Option<u64>,

    /// The secondary endpoint comes from the profile when absent.
    /// Standard testnet requires a secondary on a different host.
    /// Protected profiles refuse the operation before applying overrides.
    /// URL credentials are refused.
    #[arg(long, value_parser = EndpointUrlFlag)]
    secondary_rpc_url: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Run
// ─────────────────────────────────────────────────────────────────────────────

/// Dispatches the `trade` subcommand.
///
/// Returns `0` on success, `1` on error.
pub(crate) async fn run(args: &TradeArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store).await
}

/// Testable core of [`run`] with the profile loader and the platform-keyring
/// initialiser injected.
///
/// Production callers use [`run`], which supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory profile and a
/// spy initialiser to assert the keyring store is registered before signer
/// resolution without touching the OS keychain.
async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &TradeArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, profile_loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let (profile, profile_name, context) = match defi_entry(
        args.profile.as_deref(),
        args.secondary_rpc_url.as_deref(),
        load_profile,
    ) {
        Ok(entry) => entry,
        Err(e) => {
            render_json(&e);
            return 1;
        }
    };
    // ── Resolve network settings ──────────────────────────────────────────────
    let network_passphrase = context.network_passphrase();
    let chain_id = context.chain_id.caip2_str();

    let router_pin = match router_contract_pin(chain_id) {
        Ok(pin) => pin,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw("dex.submit_failed", e.to_string()));
            return 1;
        }
    };
    let router_address = router_pin.contract_address.as_str();

    let (primary_rpc, secondary_rpc) = match defi_rpcs(&context) {
        Ok(pair) => pair,
        Err(e) => {
            render_json(&e);
            return 1;
        }
    };
    let mut trade_args = DexTradeArgs {
        from_address: args.from.clone(),
        amount_in: args.amount_in,
        amount_out_min: args.amount_out_min,
        path: args.path.clone(),
        deadline: args.deadline,
    };
    let ctx = DefiAdapterCtx::for_profile(
        &router_pin,
        &primary_rpc,
        secondary_rpc.as_ref(),
        &context,
        &profile,
    );
    if let Err(e) = validate_trade_args(&trade_args) {
        return crate::commands::submission_record::render_defi_submit_error(
            &e.into(),
            "trade",
            "dex.submit_failed",
        );
    }
    trade_args.path = match canonicalise_path(&trade_args.path, network_passphrase) {
        Ok(path) => path,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(
                "dex.canonicalisation_failed",
                e.to_string(),
            ));
            return 1;
        }
    };
    if let Err(e) = stellar_agent_defi::adapter::refuse_request(&ctx) {
        return crate::commands::submission_record::render_defi_submit_error(
            &e,
            "trade",
            "dex.submit_failed",
        );
    }
    if let Err(e) = init_keyring() {
        render_json(&Envelope::<()>::err(&e));
        return 1;
    }

    let value_leg = dex_trade_value_leg(trade_args.amount_in, &trade_args.path, router_address);
    let policy_args = json!({
        "from_address": args.from,
        "amount_in": args.amount_in.to_string(),
    });
    let operation = DefiOperation {
        profile: &profile,
        profile_name,
        ctx,
        adapter: &DexSwapAdapter::new(),
        tool: "stellar_dex_trade",
        verb: "trade",
        effects: ValueEffects::new(vec![value_leg]),
    };
    let now_ms = match operation.evaluate(&policy_args).await {
        Ok(now) => now,
        Err(e) => {
            render_json(&e);
            return 1;
        }
    };

    match operation.submit_defi(&trade_args, now_ms).await {
        Ok(()) => {
            let router_redacted =
                stellar_agent_core::observability::redact_strkey_first5_last5(router_address);
            render_json(&Envelope::ok(TradeResult {
                summary: format!(
                    "Swap {} (min out: {}) via Soroswap ({}-hop) on {}",
                    args.amount_in,
                    args.amount_out_min,
                    args.path.len().saturating_sub(1),
                    chain_id,
                ),
                router_address_redacted: router_redacted,
            }));
            0
        }
        Err(e) => {
            render_json(&e);
            1
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use stellar_agent_core::error::AuthError;

    use super::*;

    // ── entry refusals ahead of the keyring and the endpoint ─────────────────

    fn swap_args(profile: &str) -> TradeArgs {
        TradeArgs {
            profile: Some(profile.to_owned()),
            from: "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned(),
            amount_in: 1,
            amount_out_min: 0,
            path: vec!["native".to_owned(), "native".to_owned()],
            deadline: None,
            secondary_rpc_url: None,
        }
    }

    /// A mainnet profile is refused with exit 1 before the keyring
    /// initialiser, which panics if called, and before any request reaches
    /// the profile's endpoint.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_refuses_mainnet_before_keyring_and_any_request() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        crate::common::render::take_rendered_for_test();
        let rpc = wiremock::MockServer::start().await;
        for profile in [
            Profile::builder_mainnet_named("trade-mainnet", rpc.uri(), "s", "default", "n", "a")
                .build(),
            Profile::builder_testnet_named("trade-mainnet", "s", "default", "n", "a")
                .rpc_url(format!("{}/pubnet", rpc.uri()))
                .build(),
        ] {
            let code = run_with_dependencies(
                &TradeArgs {
                    secondary_rpc_url: Some(stellar_agent_test_support::second_loopback_host(
                        &rpc.uri(),
                    )),
                    ..swap_args("trade-mainnet")
                },
                |_| Ok(profile.clone()),
                || panic!("a mainnet target must not initialise the keyring"),
            )
            .await;
            assert_eq!(code, 1);
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(rendered.len(), 1, "{rendered:?}");
            assert_eq!(
                rendered[0]["error"]["code"],
                "network.mainnet_write_forbidden"
            );
        }
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn the_profile_timeout_bounds_the_router_pin() {
        use std::time::Duration;
        let (home, _guard) = crate::commands::submission_record::intent_gate_fixture::home();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let name = "trade-timeout";
        let mut profile = crate::test_rpc::witness_profile(name, &url, None, home.path());
        profile.submit_timeout_seconds = Some(1);
        let seed = [0x99; 32];
        profile.mcp_signer_default.account =
            stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        stellar_agent_network::keyring::write_keyring_string(
            &profile.mcp_signer_default,
            &stellar_strkey::ed25519::PrivateKey(seed)
                .as_unredacted()
                .to_string(),
        )
        .unwrap();
        crate::common::identity_fixture::store_signer_identity_of_seed(name, &profile, seed);
        let mut args = swap_args(name);
        args.secondary_rpc_url = Some(stellar_agent_test_support::second_loopback_host(&url));
        let run = run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()));
        let code = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .expect("the profile timeout ends the pin check");
        let envelope = crate::test_rpc::last_rendered();
        assert_eq!(code, 1, "{envelope}");
        let message = envelope["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("budget of 1s elapsed") && message.contains("dex_pin"),
            "{message}"
        );
    }

    /// A loaded protected profile refuses before the keyring initialiser and
    /// any request, although the stored file reads standard by then.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_keeps_loaded_protection_over_a_downgraded_file() {
        let mut fixture =
            crate::common::selection_fixture::TestnetFixture::new("trade-downgraded", true).await;
        let loaded = fixture.profile.clone();
        fixture.set_protected(false);
        let code = run_with_dependencies(
            &swap_args(&fixture.name),
            |_| Ok(loaded.clone()),
            || panic!("a refused trade must not initialise the keyring"),
        )
        .await;
        let envelope = crate::test_rpc::last_rendered();
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "profile.protected_writes_unavailable",
            "{envelope}"
        );
        assert_eq!(fixture.requests().await, Vec::<String>::new());
    }

    // ── keyring store initialisation ordering ─────────────────────────────────

    #[tokio::test]
    #[serial_test::serial]
    async fn run_initialises_keyring_store_before_signer_resolution() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        // The keyring initialiser must be invoked on the run() path, after the
        // profile load and before the signer is resolved from the keyring.
        // Injected dependencies refuse initialization before signer resolution.
        // The marked home isolates state lookups before that refusal.
        let profile_loaded = Arc::new(AtomicBool::new(false));
        let init_invoked = Arc::new(AtomicBool::new(false));

        let loaded_writer = Arc::clone(&profile_loaded);
        let loaded_reader = Arc::clone(&profile_loaded);
        let init_writer = Arc::clone(&init_invoked);

        let rpc = wiremock::MockServer::start().await;
        let mut args = swap_args("keyring-order-test");
        let other_host = stellar_agent_test_support::second_loopback_host(&rpc.uri());
        let profile =
            Profile::builder_testnet_named("keyring-order-test", "s", "default", "n", "a")
                .rpc_url(rpc.uri())
                .build();
        for (case, expected) in [
            ("source", "from_address"),
            ("amount", "must be positive"),
            ("minimum", "must be >= 0"),
            ("short", "path length"),
            ("long", "path length"),
            ("past", "in the past"),
            ("future", "too far"),
            ("missing", "no secondary"),
            ("same", "on a host other"),
        ] {
            let mut invalid = swap_args("keyring-order-test");
            invalid.secondary_rpc_url = Some(other_host.clone());
            match case {
                "source" => invalid.from.clear(),
                "amount" => invalid.amount_in = 0,
                "minimum" => invalid.amount_out_min = -1,
                "short" => invalid.path.truncate(1),
                "long" => invalid.path = vec!["native".into(); 6],
                "past" => invalid.deadline = Some(0),
                "future" => invalid.deadline = Some(u64::MAX),
                "missing" => invalid.secondary_rpc_url = None,
                _ => invalid.secondary_rpc_url = Some(rpc.uri()),
            }
            assert_eq!(
                run_with_dependencies(
                    &invalid,
                    |_| Ok(profile.clone()),
                    || panic!("keyring for {case}")
                )
                .await,
                1
            );
            let error = &crate::test_rpc::last_rendered()["error"];
            let code = if matches!(case, "missing" | "same") {
                "smart_account.ledger_witness_unavailable"
            } else {
                "dex.submit_failed"
            };
            assert_eq!(error["code"], code, "{case}: {error}");
            assert!(
                error["message"].as_str().unwrap().contains(expected),
                "{case}: {error}"
            );
        }
        assert!(rpc.received_requests().await.unwrap().is_empty());
        args.secondary_rpc_url = Some(other_host);
        let code = run_with_dependencies(
            &args,
            move |_name| {
                loaded_writer.store(true, Ordering::SeqCst);
                Ok(profile.clone())
            },
            move || {
                assert!(
                    loaded_reader.load(Ordering::SeqCst),
                    "profile must be loaded before the keyring store is initialised"
                );
                init_writer.store(true, Ordering::SeqCst);
                Err(WalletError::Auth(AuthError::KeyringNotFound {
                    cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                }))
            },
        )
        .await;

        assert!(
            init_invoked.load(Ordering::SeqCst),
            "run must initialise the keyring store before resolving the signer"
        );
        assert_eq!(
            code, 1,
            "run must surface the keyring init failure instead of reaching signer resolution"
        );
    }
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn early_observation_precedes_window_gate() {
        use crate::commands::submission_record::intent_gate_fixture::{IntentGateState, home};
        let (_home, _guard) = home();
        let primary = wiremock::MockServer::start().await;
        let name = "intent-trade";
        let mut profile = Profile::builder_testnet_named(name, "signer", "account", "nonce", name)
            .rpc_url(primary.uri())
            .build();
        let state = IntentGateState::seed(name, &mut profile).await;
        let args = TradeArgs {
            profile: Some(name.into()),
            from: stellar_strkey::Contract([1; 32]).to_string().to_string(),
            amount_in: 1,
            amount_out_min: 1,
            path: vec![
                stellar_strkey::Contract([2; 32]).to_string().to_string(),
                stellar_strkey::Contract([3; 32]).to_string().to_string(),
            ],
            deadline: None,
            secondary_rpc_url: Some(stellar_agent_test_support::second_loopback_host(
                &primary.uri(),
            )),
        };
        for after in [false, false, true] {
            if after {
                state.after_retention();
            }
            let before = state.bytes();
            crate::common::render::take_rendered_for_test();
            assert_eq!(
                run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(())).await,
                1
            );
            assert_eq!(
                crate::test_rpc::last_rendered()["error"]["code"],
                if after {
                    "audit.chain_key_unavailable"
                } else {
                    "policy.deny.rate_limit_exceeded"
                }
            );
            state.assert_closed(&profile, u32::from(!after)).await;
            if after {
                assert_eq!(state.bytes(), before);
            }
        }
    }
}
