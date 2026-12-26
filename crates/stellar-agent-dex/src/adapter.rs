//! Soroswap `trade` verb adapter implementing [`DefiAdapter`].
//!
//! # What this module does
//!
//! Implements `stellar_agent_defi::adapter::DefiAdapter` for the Soroswap
//! ROUTER-DIRECT swap path, exposing the `trade` verb through the dispatch seam.
//!
//! Preview and submit both start with these steps, which send no request:
//!
//! 1. Validate [`TradeArgs`] and resolve the swap deadline.
//! 2. Canonicalise token addresses to SEP-41/SAC C-strkeys.
//! 3. Check the venue allowlist (Soroswap only), then refuse a mainnet
//!    passphrase or endpoint.
//!
//! Preview then fetches the on-chain quote and builds a typed
//! [`SwapPreview`](crate::preview::SwapPreview). It does not verify the router pin.
//!
//! Submit continues with the ordered trust gate:
//!
//! 4. Require a signer, matching chain and passphrase, and a distinct witness host.
//! 5. Pin-verify the router WASM, before any other on-chain read.
//! 6. Re-verify the slippage against a new quote.
//! 7. Simulate the swap and refuse unless exactly 1 root auth entry is the wallet's.
//! 8. Sign and send via `submit_signed_invoke` (ROUTER-DIRECT).
//!
//! # ROUTER-DIRECT submit pattern
//!
//! The swap is invoked as `InvokeContract(router,
//! "swap_exact_tokens_for_tokens", [amount_in, amount_out_min, path,
//! to=wallet, deadline])`.  The router calls `to.require_auth()` directly
//! (`soroswap-core contracts/router/src/lib.rs`), producing
//! exactly 1 wallet-credentialled root auth context in simulate.  The SAC
//! `transfer(from=wallet)` is a sub-invocation COVERED by that
//! single root entry.  Because the router creates a
//! `SorobanCredentials::Address` entry for the wallet C-address,
//! `submit_signed_invoke` requires exactly 1 rule ID:
//! `.auth_rule_ids(&[ContextRuleId::new(0)])`, where `0` is the OZ bootstrap
//! rule installed at deploy time.
//!
//! # Ordered trust gate of submit (load-bearing invariant)
//!
//! ```text
//! 1. check_venue_allowed(router, network)?         // venue allowlist
//! 2. refuse_mainnet_write(passphrase, url)?        // before the first request
//! 3. refuse_request(ctx)?                         // chain and witness host
//! 4. verify_soroswap_router_wasm(network, ...)?    // pin-verify FIRST
//! 5. reverify_slippage(...)?                       // on-chain re-fetch
//! 6. submit_signed_invoke(router, fn, args)        // swap execution (ROUTER-DIRECT)
//! ```
//!
//! Enforced by `?`-early-return sequencing.
//!
//! # Behavior summary
//!
//! Slippage is explicit (absolute `amount_out_min`) and re-verified on-chain
//! before signing; token paths are canonicalised; deadlines are bounded; the
//! swap path is explicit; the venue is allowlisted; the router WASM is
//! pin-verified; and the `trade` verb is exposed through the dispatch seam.

use std::any::Any;
use std::time::Duration;
use stellar_agent_core::timefmt::now_unix_ms;

use async_trait::async_trait;
use tracing::info;

use stellar_agent_core::ContextRuleId;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::rpc_budget::{SequentialRpcBudget, bound_stage};
use stellar_agent_defi::adapter::{
    DefiAdapter, DefiAdapterCtx, DefiAdapterError, DefiPreview, extract_submit_ctx, phase_timeout,
    refuse_request,
};

use stellar_agent_defi::dispatch::SubmitWitness;
use stellar_agent_defi::scval::contract_strkey_to_sc_address;
use stellar_agent_network::refuse_mainnet_write;
use stellar_agent_smart_account::submit::{
    DeclaredSubInvocations, DeclaredTransfer, SubmitInvokeArgs, submit_signed_invoke,
};

use crate::abi::{
    DEFAULT_DEADLINE_OFFSET_SECS, MAX_DEADLINE_OFFSET_SECS, MAX_PATH_LEN, MIN_PATH_LEN, SWAP_FN,
    TradeArgs,
};
use crate::auth_guard::{AuthGuardError, count_wallet_auth_entries};
use crate::pins::{passphrase_for_network, pinned_router_for_network, verify_soroswap_router_wasm};
use crate::preview::build_swap_preview;
use crate::quote::{QuoteError, fetch_quote, reverify_slippage};
use crate::sac::canonicalise_path;
use crate::scval::encode_swap_args;
use crate::venue::check_venue_allowed;

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// Operation label for `submit_signed_invoke` observability logs.
const DEX_SUBMIT_OP_LABEL: &str = "dex_swap";

// ─────────────────────────────────────────────────────────────────────────────
// DexSwapAdapter
// ─────────────────────────────────────────────────────────────────────────────

/// Soroswap `trade` verb adapter implementing [`DefiAdapter`].
///
/// Exposes the `"trade"` verb through the DeFi dispatch seam.
///
/// # Behavior summary
///
/// Slippage is explicit (absolute `amount_out_min`) and re-verified on-chain
/// before signing; token paths are canonicalised; deadlines are bounded; the
/// swap path is explicit; the venue is allowlisted; the router WASM is
/// pin-verified; and the `trade` verb is exposed through the dispatch seam.
#[derive(Debug)]
pub struct DexSwapAdapter;

impl DexSwapAdapter {
    /// Constructs a new `DexSwapAdapter`.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Default for DexSwapAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DefiAdapter for DexSwapAdapter {
    fn verb(&self) -> &'static str {
        "trade"
    }

    /// Produces a typed [`DefiPreview`] for a Soroswap swap.
    ///
    /// # Preview flow
    ///
    /// 1. Fail-closed downcast to [`TradeArgs`].
    /// 2. Validate the source, `amount_in > 0`, `amount_out_min >= 0`, the path
    ///    length and the deadline. An omitted deadline defaults to 300 seconds ahead.
    /// 3. Canonicalise token path to SEP-41/SAC addresses.
    /// 4. Refuse an unsupported network, a router outside the venue allowlist,
    ///    and a mainnet passphrase or endpoint.
    /// 5. Bound the quote by the phase timeout and remaining swap lifetime.
    /// 6. Fetch on-chain quote via `router_get_amounts_out` to populate
    ///    `expected_out` in the preview (route + expected-output disclosure).
    /// 7. Build preview with the fetched `expected_out`.
    ///
    /// # Errors
    ///
    /// Returns [`DefiAdapterError`] when one of the steps 1 to 5 refuses. No
    /// request has been sent at that point. `submit` runs steps 2 to 5 as well
    /// and refuses with the same error.
    /// A quote-fetch failure is non-fatal at preview time (the preview is
    /// returned with `expected_out: None`); the pre-sign re-verify gate in
    /// `submit` is the fail-closed enforcement point.
    async fn preview(
        &self,
        args: &(dyn Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<DefiPreview, DefiAdapterError> {
        let trade_args =
            args.downcast_ref::<TradeArgs>()
                .ok_or_else(|| DefiAdapterError::InvalidArguments {
                    reason: "expected TradeArgs; downcast failed (programmer error)".to_owned(),
                })?;

        let trade = prepare_trade(trade_args, ctx)?;

        // ── Fetch on-chain quote for expected-output disclosure ──────────────
        // Non-fatal at preview time: a quote failure is surfaced as
        // `expected_out: None` so the agent can see the route.  The fail-closed
        // re-verify gate in `submit` is the enforcement point.
        // Pin-verify is intentionally skipped at preview time (submit-only).
        let expected_out = bound_stage(
            SequentialRpcBudget::new(swap_timeout(phase_timeout(ctx), trade.deadline)?),
            "dex_preview",
            fetch_quote(
                trade.router_address,
                trade_args.amount_in,
                &trade.canonical_path,
                ctx.primary_rpc.url(),
                trade.network_passphrase,
            ),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|q| q.expected_out());

        // ── Build preview ────────────────────────────────────────────────────
        let (_, defi_preview) = build_swap_preview(
            trade_args,
            trade.router_address,
            &trade.canonical_path,
            trade.deadline,
            trade.chain_id,
            expected_out,
        );

        Ok(defi_preview)
    }

    /// Executes the Soroswap `swap_exact_tokens_for_tokens` call via
    /// `submit_signed_invoke` (ROUTER-DIRECT), consuming the [`SubmitWitness`].
    ///
    /// # Submit flow
    ///
    /// 1. Refuse a context without a submission recorder, then downcast to
    ///    [`TradeArgs`] (fail-closed).
    /// 2. Validate the arguments and canonicalise the path.
    /// 3. Refuse an unsupported network, a router outside the venue allowlist,
    ///    and a mainnet passphrase or endpoint.
    /// 4. Require a signer, matching chain and passphrase, and a usable
    ///    secondary on another host. Steps 5 to 8 share one read budget.
    ///    The remaining swap lifetime caps this budget and the submission timeout.
    /// 5. **Pin-verify router WASM FIRST** (ordered trust gate).
    /// 6. **Slippage re-verify**: re-fetch on-chain quote.
    /// 7. Encode `ScVal` args for `swap_exact_tokens_for_tokens`.
    /// 8. **Multi-auth-entry guard**: simulate and
    ///    count wallet-credentialled root auth entries (must be exactly 1).
    /// 9. Build `HostFunction::InvokeContract(router, fn, args)` (ROUTER-DIRECT).
    /// 10. Call `submit_signed_invoke` with `.target_contract(router)`,
    ///     `.auth_address(wallet)`, and `.auth_rule_ids(&[ContextRuleId::new(0)])`.
    /// 11. Drop witness after submit completes.
    ///
    /// # ROUTER-DIRECT auth model
    ///
    /// The router calls `to.require_auth()` at
    /// `soroswap-core contracts/router/src/lib.rs`.
    /// The SAC `transfer(from=wallet, to=pair, amount_in)` is
    /// a sub-invocation COVERED by that single root auth entry (confirmed
    /// empirically: exactly 1 wallet-credentialled root auth
    /// context is produced in simulate).
    ///
    /// The `submit_signed_invoke` call convention for external contracts:
    /// - `.target_contract(router)`: the contract to invoke; the auth digest
    ///   is computed over `router.swap_exact_tokens_for_tokens(...)`, matching
    ///   what on-chain `__check_auth` expects.
    /// - `.auth_address(wallet)`: the credential address; used by
    ///   `locate_smart_account_auth_entry` to find the wallet's auth entry.
    /// - `.auth_rule_ids(&[ContextRuleId::new(0)])`: the OZ bootstrap rule
    ///   (installed at deploy) that authorises all operations.
    /// - `.sub_invocations(TokenTransfers(..))`: transfers of the input token
    ///   (`path[0]`) from the wallet, totaling at most `amount_in`, to
    ///   recipients the router chooses.
    ///
    /// Rule 0 accepts any context, so the declaration is what bounds the
    /// signed tree: `submit_signed_invoke` refuses a simulated root other than
    /// the router call this adapter built, and any sub-invocation outside that
    /// declaration, before anything is signed.
    ///
    /// # Errors
    ///
    /// Returns [`DefiAdapterError`] on any failure: [`DefiAdapterError::Network`] when
    /// the endpoint gives no usable quote or authorization simulation, and
    /// [`DefiAdapterError::InvalidArguments`] when its quote is below the minimum or
    /// the authorization has another shape. A mainnet passphrase or
    /// endpoint returns [`DefiAdapterError::MainnetWriteForbidden`] before the
    /// first request.
    ///
    /// # Behavior summary
    ///
    /// Encodes an absolute `amount_out_min` (explicit slippage), re-fetches the
    /// on-chain quote before signing, uses a canonicalised path, encodes a
    /// bounded deadline, checks the venue allowlist and refuses a mainnet target
    /// before pin-verify, and pin-verifies the router WASM FIRST before any state
    /// read.
    ///
    /// # Note on `timeBounds.maxTime`
    ///
    /// `submit_signed_invoke` does not set `timeBounds.maxTime`. For Soroswap,
    /// the on-chain `ensure_deadline` check in
    /// `soroswap-core contracts/router/src/lib.rs` enforces the deadline.
    async fn submit(
        &self,
        args: &(dyn Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
        witness: SubmitWitness,
    ) -> Result<(), DefiAdapterError> {
        let recorder = ctx.submission_recorder.ok_or_else(|| {
            DefiAdapterError::from(
                &stellar_agent_smart_account::SaError::IntentRecordUnavailable {
                    class: "missing_recorder",
                },
            )
        })?;

        // ── Fail-closed downcast ──────────────────────────────────────────
        let trade_args =
            args.downcast_ref::<TradeArgs>()
                .ok_or_else(|| DefiAdapterError::InvalidArguments {
                    reason: "expected TradeArgs in submit; downcast failed".to_owned(),
                })?;

        let PreparedTrade {
            canonical_path,
            router_address,
            deadline,
            ..
        } = prepare_trade(trade_args, ctx)?;

        let (signer, network_passphrase, chain_id, timeout) = extract_submit_ctx(ctx)?;
        refuse_request(ctx)?;
        let budget = SequentialRpcBudget::new(swap_timeout(timeout, deadline)?);
        let elapsed = |e: stellar_agent_core::rpc_budget::SequentialRpcBudgetElapsed| {
            DefiAdapterError::Network {
                reason: e.to_string(),
            }
        };

        // ── Pin-verify router WASM FIRST (ordered trust gate) ───────────
        // `?`-early-return: nothing is read from the router until pin passes.
        bound_stage(
            budget,
            "dex_pin",
            verify_soroswap_router_wasm(chain_id, ctx.primary_rpc, ctx.secondary_rpc),
        )
        .await
        .map_err(elapsed)?
        .map_err(|e| DefiAdapterError::PinFailed {
            reason: format!("router WASM pin-verify failed: {e}"),
        })?;

        // ── Slippage re-verify (pre-sign on-chain quote re-fetch) ─────────
        let expected_out = bound_stage(
            budget,
            "dex_quote",
            reverify_slippage(
                router_address,
                trade_args.amount_in,
                trade_args.amount_out_min,
                &canonical_path,
                ctx.primary_rpc.url(),
                network_passphrase,
            ),
        )
        .await
        .map_err(elapsed)?
        .map_err(|e| {
            let reason = format!("slippage re-verify failed: {e}");
            match e {
                QuoteError::SimulateFailed { .. }
                | QuoteError::NoResult
                | QuoteError::DecodeFailed { .. }
                | QuoteError::AmountsLengthMismatch { .. } => DefiAdapterError::Network { reason },
                QuoteError::ArgEncoding { .. }
                | QuoteError::TxBuildFailed { .. }
                | QuoteError::SlippageExceeded => DefiAdapterError::InvalidArguments { reason },
            }
        })?;

        // ── Encode ScVal args for swap_exact_tokens_for_tokens ────────────
        // Arg order: [amount_in, amount_out_min, path, to, deadline].
        // Cited: soroswap-core contracts/router/src/lib.rs.
        let scval_args = encode_swap_args(
            trade_args.amount_in,
            trade_args.amount_out_min,
            &canonical_path,
            &trade_args.from_address, // to = from_address (wallet smart-account)
            deadline,
        )
        .map_err(|e| DefiAdapterError::InvalidArguments {
            reason: format!("ScVal encoding failed: {e}"),
        })?;

        // ── Multi-auth-entry guard ───────────────────────────────────────
        // Simulate the ROUTER-DIRECT swap and count wallet-credentialled root
        // auth entries.  The Soroswap router calls `to.require_auth()` in
        // `soroswap-core contracts/router/src/lib.rs`; the SAC
        // `transfer(from=wallet)` is a sub-invocation covered by
        // that single root entry.  Count must be exactly 1.
        bound_stage(
            budget,
            "dex_auth",
            count_wallet_auth_entries(
                &trade_args.from_address,
                router_address,
                &scval_args,
                ctx.primary_rpc.url(),
            ),
        )
        .await
        .map_err(elapsed)?
        .map_err(|e| {
            let reason = format!("multi-auth-entry guard failed: {e}");
            match e {
                AuthGuardError::SimulateFailed { .. } => DefiAdapterError::Network { reason },
                AuthGuardError::InvalidWalletAddress { .. }
                | AuthGuardError::InvalidRouterAddress { .. }
                | AuthGuardError::NoWalletEntry
                | AuthGuardError::UnexpectedMultipleEntries { .. } => {
                    DefiAdapterError::InvalidArguments { reason }
                }
            }
        })?;

        // ── Log intent before submit ──────────────────────────────────────
        info!(
            verb = self.verb(),
            router_redacted = redact_strkey_first5_last5(router_address),
            from_redacted = redact_strkey_first5_last5(&trade_args.from_address),
            amount_in = trade_args.amount_in,
            amount_out_min = trade_args.amount_out_min,
            expected_out,
            request_id = witness.request_id(),
            "Soroswap trade: submitting ROUTER-DIRECT via submit_signed_invoke"
        );

        // ── Build HostFunction::InvokeContract(router, fn, args) ──────────
        //
        // ROUTER-DIRECT pattern: call the router contract directly with
        // `to = wallet_c`.  The router calls `to.require_auth()`,
        // producing exactly 1 wallet-credentialled root auth entry.  The SAC
        // `transfer(from=wallet)` is a sub-invocation covered by
        // that single root entry.  This mirrors the DeFindex adapter
        // pattern exactly.
        //
        // Cited: soroswap-core contracts/router/src/lib.rs.
        use stellar_xdr::{HostFunction, InvokeContractArgs, ScSymbol, StringM, VecM};

        #[allow(
            clippy::expect_used,
            reason = "pinned_router_for_network returns a static verified C-strkey"
        )]
        let router_xdr_addr = contract_strkey_to_sc_address(router_address)
            .expect("pinned Soroswap router address is a valid C-strkey");

        #[allow(
            clippy::expect_used,
            reason = "SWAP_FN is a 28-byte ASCII constant within StringM<32>"
        )]
        let swap_fn_sym: StringM<32> = SWAP_FN.try_into().expect("SWAP_FN fits within StringM<32>");

        #[allow(
            clippy::expect_used,
            reason = "encode_swap_args returns a fixed 5-element Vec within VecM bounds"
        )]
        let swap_args_vecm: VecM<stellar_xdr::ScVal> =
            scval_args.try_into().expect("5 swap args fit within VecM");

        let host_function = HostFunction::InvokeContract(InvokeContractArgs {
            contract_address: router_xdr_addr,
            function_name: ScSymbol(swap_fn_sym),
            args: swap_args_vecm,
        });

        // ── Declared sub-invocation ───────────────────────────────────────
        // Any simulated subtree other than the router's transfer of the input
        // token is refused before signing.
        #[allow(
            clippy::expect_used,
            reason = "validate_trade_args checks path.len() >= MIN_PATH_LEN and canonicalise_path yields valid C-strkeys"
        )]
        let input_token = canonical_path
            .first()
            .map(|token| contract_strkey_to_sc_address(token))
            .expect("validated swap path has at least MIN_PATH_LEN entries")
            .expect("canonicalise_path yields valid C-strkeys");
        let declared_transfers = declared_input_transfer(input_token, trade_args.amount_in);

        // ── Determine secondary RPC URL ────────────────────────────────────
        let secondary_rpc_url = ctx
            .secondary_rpc
            .map(stellar_agent_network::StellarRpcClient::url);

        // ── Submit via submit_signed_invoke (ROUTER-DIRECT) ───────────────
        //
        // ROUTER-DIRECT invocation produces exactly 1 wallet-credentialled
        // root auth entry, confirmed by on-chain simulate via
        // count_wallet_auth_entries above.
        //
        // The Soroswap router calls `to.require_auth()` in
        // `soroswap-core contracts/router/src/lib.rs`,
        // creating a SorobanCredentials::Address entry for the wallet.
        // the smart-account submit path locates this entry
        // by scanning for `SorobanCredentials::Address` matching the wallet.
        //
        // CALLER CONVENTION for external-contract calls:
        // - `target_contract = router_address`: the contract being invoked;
        //   used for re-simulate + envelope build (invoke.contract_address).
        // - `auth_address = wallet_address`: the credential address that
        //   needs to sign; used by `locate_smart_account_auth_entry` to find
        //   the auth entry.
        //
        // `submit_signed_invoke` computes the auth digest over
        // `router.swap_exact_tokens_for_tokens(...)`, which matches what the
        // on-chain `__check_auth` expects (the invocation that called
        // `to.require_auth()` is the router, not the wallet).
        //
        // `ContextRuleId::new(0)` is the OZ bootstrap rule installed at
        // smart-account deploy time that authorises all operations.
        let submit_result = submit_signed_invoke(
            SubmitInvokeArgs::builder()
                .target_contract(router_address)
                .auth_address(&trade_args.from_address)
                // Rule 0 only: the bootstrap rule has no pins, so the
                // submission carries no pinned-hash drift check (`pin_check`
                // stays `None`); any other rule would be refused without one.
                .auth_rule_ids(&[ContextRuleId::new(0)])
                .host_function(host_function)
                .sub_invocations(DeclaredSubInvocations::TokenTransfers(&declared_transfers))
                .signer(signer)
                .primary_rpc_url(ctx.primary_rpc.url())
                .maybe_secondary_rpc_url(secondary_rpc_url)
                .network_passphrase(network_passphrase)
                .chain_id(chain_id)
                .timeout(swap_timeout(timeout, deadline)?)
                .op_label(DEX_SUBMIT_OP_LABEL)
                .emit_observability_logs(true)
                .maybe_sequence_floor(ctx.sequence_floor)
                .admission(stellar_agent_network::SigningAdmission::Recorded(recorder))
                .build(),
        )
        .await;

        // ── Consume witness AFTER submit completes ────────────────────────
        let request_id = witness.request_id().to_owned();
        drop(witness); // consumed here; gate ran before this point

        if let Err(e) = submit_result {
            // Caller-side Err-arm discipline: record the failure as a
            // SaRawInvocation row (non-fatal, no-op unless a writer was
            // threaded in).
            if let Some(writer) = ctx.audit_writer.as_ref() {
                let smart_account_redacted =
                    stellar_agent_core::observability::redact_strkey_first5_last5(
                        &trade_args.from_address,
                    );
                stellar_agent_smart_account::submit::emit_sa_raw_invocation_failure(
                    writer,
                    &smart_account_redacted,
                    &e,
                    1,
                    ctx.chain_id,
                    &request_id,
                );
            }
            return Err(DefiAdapterError::from(&e));
        }

        // The recorder wrote the pending row before the send; a reported
        // success writes no further row.
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Validation helpers
// ─────────────────────────────────────────────────────────────────────────────

/// The transfers a swap authorizes under the router call.
///
/// The router moves the input token with `transfer(from = wallet, to = pair,
/// amount_in)`. The pair is the router's choice, so the recipient stays open;
/// the token is `canonical_path[0]`, and the transfers of it total at most the
/// trade's `amount_in`.
fn declared_input_transfer(
    token: stellar_xdr::ScAddress,
    amount_in: i128,
) -> [DeclaredTransfer; 1] {
    [DeclaredTransfer {
        token,
        to: None,
        max_amount: amount_in,
    }]
}

/// Recompute the time left before handing off to the signing flow. Once a
/// send starts, that flow owns confirmation and unresolved-outcome reporting.
fn swap_timeout(timeout: Duration, deadline: u64) -> Result<Duration, DefiAdapterError> {
    let now = Duration::from_millis(now_unix_ms().map_err(TradeArgError::from)?);
    let remaining = Duration::from_secs(deadline).saturating_sub(now);
    if remaining.is_zero() {
        return Err(TradeArgError::Expired.into());
    }
    Ok(timeout.min(remaining))
}

/// Local trade refusals. The MCP client has a distinct source diagnostic.
#[derive(Debug, thiserror::Error)]
pub enum TradeArgError {
    /// The wallet could not check the deadline.
    #[error(transparent)]
    Clock(#[from] stellar_agent_core::wallet::WalletLifecycleError),
    /// The wallet must be a contract.
    #[error("from_address must be a C-strkey (contract address); G-strkeys are not supported")]
    Source,
    /// The input must be positive.
    #[error("amount_in must be positive")]
    Input,
    /// Zero accepts any output.
    #[error("amount_out_min must be >= 0")]
    Minimum,
    /// The number of tokens in the supplied path.
    #[error("path length {0} is out of range [{MIN_PATH_LEN}, {MAX_PATH_LEN}]")]
    Path(usize),
    /// The router requires a strictly future deadline.
    #[error("deadline is in the past or at current time")]
    Expired,
    /// The wallet bounds how long a swap can remain valid.
    #[error("deadline is too far in the future (max +{MAX_DEADLINE_OFFSET_SECS}s)")]
    TooFar,
}

impl From<TradeArgError> for DefiAdapterError {
    fn from(error: TradeArgError) -> Self {
        if let TradeArgError::Clock(e) = error {
            return Self::SigningRefusal {
                wire_code: "wallet.clock_error",
                message: e.to_string(),
            };
        }
        Self::InvalidArguments {
            reason: error.to_string(),
        }
    }
}

/// Checks the common input of a quote and a swap.
///
/// # Errors
/// Refuses a nonpositive input or fewer than two tokens.
pub fn validate_quote_args(amount_in: i128, path_len: usize) -> Result<(), TradeArgError> {
    if amount_in <= 0 {
        return Err(TradeArgError::Input);
    }
    if path_len < MIN_PATH_LEN {
        return Err(TradeArgError::Path(path_len));
    }
    Ok(())
}

/// Checks the supplied arguments without starting the default deadline.
///
/// # Errors
/// Refuses an invalid source, amount, minimum, path length or deadline.
pub fn validate_trade_args(args: &TradeArgs) -> Result<(), TradeArgError> {
    stellar_strkey::Contract::from_string(&args.from_address).map_err(|_| TradeArgError::Source)?;
    validate_quote_args(args.amount_in, args.path.len())?;
    if args.amount_out_min < 0 {
        return Err(TradeArgError::Minimum);
    }
    if args.path.len() > MAX_PATH_LEN {
        return Err(TradeArgError::Path(args.path.len()));
    }
    let Some(deadline) = args.deadline else {
        return Ok(());
    };
    let now = now_unix_ms()? / 1000;
    if deadline <= now {
        return Err(TradeArgError::Expired);
    }
    if deadline > now + MAX_DEADLINE_OFFSET_SECS {
        return Err(TradeArgError::TooFar);
    }
    Ok(())
}

/// Keeps the supplied deadline or starts the default after settlement.
///
/// # Errors
/// Returns the clock error if the default cannot be computed.
pub fn resolve_deadline(deadline: Option<u64>) -> Result<u64, TradeArgError> {
    match deadline {
        Some(value) => Ok(value),
        None => Ok(now_unix_ms()? / 1000 + DEFAULT_DEADLINE_OFFSET_SECS),
    }
}

/// The values that `preview` and `submit` resolve before the first request.
struct PreparedTrade<'a> {
    chain_id: &'a str,
    network_passphrase: &'a str,
    canonical_path: Vec<String>,
    router_address: &'static str,
    deadline: u64,
}

/// Validates a trade and resolves its canonical path, router and deadline.
///
/// The function sends no request. The chain id and the passphrase come from the
/// submit context. If the context has none, the pin supplies the chain id and
/// the chain id determines the passphrase. SAC canonicalisation derives contract
/// ids from the passphrase, not from the CAIP-2 id, and runs before the venue
/// check. An omitted deadline becomes `now + DEFAULT_DEADLINE_OFFSET_SECS`.
fn prepare_trade<'a>(
    args: &TradeArgs,
    ctx: &DefiAdapterCtx<'a>,
) -> Result<PreparedTrade<'a>, DefiAdapterError> {
    validate_trade_args(args)?;
    let deadline = resolve_deadline(args.deadline)?;

    let chain_id = ctx.chain_id.unwrap_or(&ctx.pin.network);
    let unrecognised = |e| DefiAdapterError::InvalidArguments {
        reason: format!("network not recognised for Soroswap: {e}"),
    };
    let network_passphrase = match ctx.network_passphrase {
        Some(passphrase) => passphrase,
        None => passphrase_for_network(chain_id).map_err(unrecognised)?,
    };
    let canonical_path = canonicalise_path(&args.path, network_passphrase).map_err(|e| {
        DefiAdapterError::InvalidArguments {
            reason: format!("token canonicalisation failed: {e}"),
        }
    })?;

    let (router_address, _) = pinned_router_for_network(chain_id).map_err(unrecognised)?;
    check_venue_allowed(router_address, chain_id).map_err(|e| {
        DefiAdapterError::InvalidArguments {
            reason: format!("venue allowlist check failed: {e}"),
        }
    })?;
    refuse_mainnet_write(network_passphrase, ctx.primary_rpc.url())
        .map_err(|_| DefiAdapterError::MainnetWriteForbidden)?;

    Ok(PreparedTrade {
        chain_id,
        network_passphrase,
        canonical_path,
        router_address,
        deadline,
    })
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
        reason = "test-only fixture construction"
    )]

    use super::*;

    #[tokio::test]
    async fn submitting_without_a_recorder_refuses_before_network_io() {
        use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};
        let adapter = DexSwapAdapter::new();
        let pin = stellar_agent_defi::pins::DefiContractPin::new(
            "trade",
            "v1",
            "default",
            "stellar:testnet",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            [0; 32],
            "fixture",
        );
        let rpc = stellar_agent_network::StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        let GateOutcome::Allow(witness) = dispatch_gate("trade", "no-recorder").unwrap();
        let error = adapter.submit(&(), &ctx, witness).await.unwrap_err();
        assert!(matches!(
            error,
            DefiAdapterError::SigningRefusal {
                wire_code: "submission.intent_record_unavailable",
                ..
            }
        ));
    }

    fn test_pin(chain_id: &str) -> stellar_agent_defi::pins::DefiContractPin {
        stellar_agent_defi::pins::DefiContractPin::new(
            "soroswap",
            "v1",
            "default",
            chain_id,
            crate::pins::SOROSWAP_ROUTER_ADDRESS_TESTNET,
            crate::pins::SOROSWAP_ROUTER_WASM_HASH_TESTNET,
            "soroswap-router",
        )
    }

    fn make_valid_trade_args() -> TradeArgs {
        let now = now_unix_ms().unwrap() / 1000;
        TradeArgs {
            from_address: "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD".to_owned(),
            amount_in: 1_000_000_000,
            amount_out_min: 990_000_000,
            path: vec![
                "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC".to_owned(),
                "CB3TLW74NBIOT3BUWOZ3TUM6RFDF6A4GVIRUQRQZABG5KPOUL4JJOV2F".to_owned(),
            ],
            deadline: Some(now + 300),
        }
    }

    #[test]
    fn the_swap_declares_the_input_token_transfer_bounded_by_amount_in() {
        let input_token = contract_strkey_to_sc_address(
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
        )
        .unwrap();
        let [declared] = declared_input_transfer(input_token.clone(), 1_234);
        assert_eq!(
            declared.token, input_token,
            "the input token is the path's first entry"
        );
        assert_eq!(declared.to, None, "the router chooses the pair");
        assert_eq!(declared.max_amount, 1_234);
    }

    #[test]
    fn validate_trade_args_valid() {
        let args = make_valid_trade_args();
        assert!(validate_trade_args(&args).is_ok());
    }

    #[test]
    fn validate_trade_args_zero_amount_out_min_allowed() {
        let mut args = make_valid_trade_args();
        args.amount_out_min = 0; // zero is allowed (accept any output)
        assert!(validate_trade_args(&args).is_ok());
    }

    /// Every refusal the wallet can decide alone leaves the endpoint untouched,
    /// with one text for the preview and the submission.
    #[tokio::test]
    async fn a_refusal_the_wallet_decides_alone_precedes_the_first_request() {
        use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};

        type Target = (&'static str, Option<&'static str>, &'static str);
        const TESTNET: Target = ("stellar:testnet", Some(TESTNET_PASSPHRASE), "");
        const MAINNET_REFUSAL: &str = "this mainnet write is structurally refused";
        const PATH_REFUSAL: &str = "invalid adapter arguments: path length";
        const AMOUNT_IN_REFUSAL: &str = "invalid adapter arguments: amount_in must be positive";
        type Case = (Target, fn(&mut TradeArgs), &'static str);
        let cases: [Case; 14] = [
            (
                ("stellar:futurenet", Some(TESTNET_PASSPHRASE), ""),
                |_| {},
                "invalid adapter arguments: network not recognised for Soroswap: unrecognised \
                 network for Soroswap pin selection: stellar:futurenet",
            ),
            (
                ("stellar:pubnet", Some(MAINNET_PASSPHRASE), ""),
                |_| {},
                MAINNET_REFUSAL,
            ),
            // Without a passphrase in the context, the chain id determines it.
            (("stellar:pubnet", None, ""), |_| {}, MAINNET_REFUSAL),
            (
                ("stellar:testnet", Some(MAINNET_PASSPHRASE), ""),
                |_| {},
                MAINNET_REFUSAL,
            ),
            (
                ("stellar:testnet", Some(TESTNET_PASSPHRASE), "/pubnet"),
                |_| {},
                MAINNET_REFUSAL,
            ),
            (
                TESTNET,
                |args| {
                    args.from_address =
                        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned()
                },
                "invalid adapter arguments: from_address must be a C-strkey (contract address); \
                 G-strkeys are not supported",
            ),
            (TESTNET, |args| args.amount_in = 0, AMOUNT_IN_REFUSAL),
            (TESTNET, |args| args.amount_in = -1, AMOUNT_IN_REFUSAL),
            (
                TESTNET,
                |args| args.amount_out_min = -1,
                "invalid adapter arguments: amount_out_min must be >= 0",
            ),
            (TESTNET, |args| args.path.truncate(1), PATH_REFUSAL),
            (
                TESTNET,
                |args| args.path = vec![args.path[0].clone(); MAX_PATH_LEN + 1],
                PATH_REFUSAL,
            ),
            (
                TESTNET,
                |args| args.path[0] = "USDC".to_owned(),
                "invalid adapter arguments: token canonicalisation failed: ",
            ),
            (
                TESTNET,
                |args| args.deadline = Some(1_000_000),
                "invalid adapter arguments: deadline is in the past or at current time",
            ),
            (
                TESTNET,
                |args| args.deadline = args.deadline.map(|at| at + MAX_DEADLINE_OFFSET_SECS),
                "invalid adapter arguments: deadline is too far in the future (max +3600s)",
            ),
        ];

        let endpoint = stellar_agent_test_support::ConnectionCounter::start().unwrap();
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
        for ((chain_id, passphrase, url_suffix), edit, text) in cases {
            let pin = test_pin(chain_id);
            let url = format!("{}{url_suffix}", endpoint.https_uri());
            let rpc = stellar_agent_network::StellarRpcClient::new(&url).unwrap();
            let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
                &pin,
                &rpc,
                Some(&signer),
                passphrase,
                Some(chain_id),
                None,
                None,
            );
            ctx.submission_recorder =
                Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);
            let mut args = make_valid_trade_args();
            edit(&mut args);

            let adapter = DexSwapAdapter::new();
            let GateOutcome::Allow(witness) = dispatch_gate("trade", "early-refusal").unwrap();
            let previewed = adapter.preview(&args, &ctx).await.unwrap_err().to_string();
            let submitted = adapter
                .submit(&args, &ctx, witness)
                .await
                .unwrap_err()
                .to_string();
            assert!(submitted.starts_with(text), "{submitted}");
            assert_eq!(previewed, submitted);
            assert_eq!(endpoint.accepted().unwrap(), 0, "no request: {text}");
        }

        let pin = test_pin("stellar:testnet");
        let primary = stellar_agent_network::StellarRpcClient::new(&endpoint.https_uri()).unwrap();
        let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
            &pin,
            &primary,
            Some(&signer),
            Some(TESTNET_PASSPHRASE),
            Some("stellar:testnet"),
            None,
            None,
        );
        ctx.submission_recorder =
            Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);
        for (chain, secondary, expected) in [
            ("stellar:pubnet", None, "chain_id does not belong"),
            (
                "stellar:testnet",
                None,
                "no secondary RPC endpoint is configured",
            ),
            (
                "stellar:testnet",
                Some(&primary),
                "on a host other than the primary's",
            ),
        ] {
            ctx.chain_id = Some(chain);
            ctx.secondary_rpc = secondary;
            let GateOutcome::Allow(witness) = dispatch_gate("trade", "early-refusal").unwrap();
            let error = DexSwapAdapter
                .submit(&make_valid_trade_args(), &ctx, witness)
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(endpoint.accepted().unwrap(), 0);
        }
    }

    /// The supplied deadline passes through; an omitted one is 300 seconds from
    /// now.
    #[test]
    fn a_prepared_trade_carries_its_deadline() {
        let pin = test_pin("stellar:testnet");
        let rpc = stellar_agent_network::StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        let mut args = make_valid_trade_args();
        let supplied = args.deadline.unwrap();
        assert!(swap_timeout(Duration::MAX, supplied).unwrap() <= Duration::from_secs(300));
        assert!(swap_timeout(Duration::MAX, 1).is_err());
        assert_eq!(prepare_trade(&args, &ctx).unwrap().deadline, supplied);

        args.deadline = None;
        let now = || now_unix_ms().unwrap() / 1000;
        let before = now();
        let resolved = prepare_trade(&args, &ctx).unwrap().deadline;
        assert!(
            (before + 300..=now() + 300).contains(&resolved),
            "{resolved}"
        );

        let _clock = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
            stellar_agent_core::timefmt::MockClock::new(|| {
                Err(
                    stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                        detail: "clock unavailable".into(),
                        source: None,
                    },
                )
            }),
        ));
        assert!(validate_trade_args(&args).is_ok());
        args.deadline = Some(supplied);
        for error in [
            DefiAdapterError::from(validate_trade_args(&args).unwrap_err()),
            swap_timeout(Duration::MAX, supplied).unwrap_err(),
        ] {
            assert!(matches!(
                error,
                DefiAdapterError::SigningRefusal {
                    wire_code: "wallet.clock_error",
                    ..
                }
            ));
        }
    }

    #[test]
    fn dex_swap_adapter_verb_is_trade() {
        assert_eq!(DexSwapAdapter::new().verb(), "trade");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn preview_checks_venue_allowlist_and_builds_swap_preview() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let adapter = DexSwapAdapter::new();
        let pin = test_pin("stellar:testnet");
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        let rpc = stellar_agent_network::StellarRpcClient::new(&url).unwrap();
        let secondary = stellar_agent_network::StellarRpcClient::new(
            &stellar_agent_test_support::second_loopback_host(&url),
        )
        .unwrap();
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
        let mut profile = stellar_agent_core::profile::Profile::builder_testnet_named(
            "swap", "s", "default", "n", "a",
        )
        .rpc_url(&url)
        .build();
        profile.submit_timeout_seconds = Some(1);
        let network = stellar_agent_network::NetworkContext::from_profile(&profile);
        let mut ctx = DefiAdapterCtx::for_profile(&pin, &rpc, Some(&secondary), &network, &profile);
        ctx.signer = Some(&signer);
        ctx.submission_recorder =
            Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);
        let args = make_valid_trade_args();

        use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};
        let limit = std::time::Duration::from_secs(3);
        let GateOutcome::Allow(witness) = dispatch_gate("trade", "budget").unwrap();
        let error = tokio::time::timeout(limit, adapter.submit(&args, &ctx, witness))
            .await
            .expect("pin timeout")
            .unwrap_err();
        assert!(error.to_string().contains("dex_pin"), "{error}");
        let preview = tokio::time::timeout(limit, adapter.preview(&args, &ctx))
            .await
            .expect("preview timeout")
            .unwrap();
        assert_eq!(preview.protocol, "soroswap");
        assert_eq!(preview.verb, "trade");
    }
}
