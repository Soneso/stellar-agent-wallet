//! The `trade` verb: checks, signs and submits a swap through the Soroswap
//! router.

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

const DEX_SUBMIT_OP_LABEL: &str = "dex_swap";

/// The adapter of the `trade` verb.
#[derive(Debug)]
pub struct DexSwapAdapter;

impl DexSwapAdapter {
    /// Creates the adapter.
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

    /// Describes a swap. `args` must be a [`TradeArgs`].
    ///
    /// The router's code is not checked against its pin here. A quote that fails
    /// does not fail the preview.
    ///
    /// # Errors
    ///
    /// Refuses invalid arguments, an unknown network, a router that is not allowed
    /// and a mainnet passphrase or primary endpoint, all before any request. Only
    /// `submit` checks the chain id against the passphrase, the secondary endpoint
    /// and the router's code.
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

    /// Signs and submits a swap. `args` must be a [`TradeArgs`].
    ///
    /// The order of the checks matters:
    ///
    /// 1. The checks that need no request come first: the recorder, the arguments,
    ///    the router, a mainnet target, the chain id and the secondary endpoint.
    /// 2. The router's code is compared with its pin. Until then no answer of
    ///    the router is trusted.
    /// 3. A new quote must reach `amount_out_min`.
    /// 4. A simulation must ask for exactly one authorization of the wallet.
    ///
    /// Steps 2 to 4 share one time limit. The swap's deadline shortens it, and
    /// also the time limit of the submission. The transaction itself has no time
    /// bound. The router enforces the deadline on the ledger.
    ///
    /// # Errors
    ///
    /// - [`DefiAdapterError::MainnetWriteForbidden`] for a mainnet passphrase or a
    ///   recognized mainnet endpoint, before the first request.
    /// - [`DefiAdapterError::PinFailed`] when the router does not run the pinned
    ///   code or its code cannot be read.
    /// - [`DefiAdapterError::Network`] when the endpoint gives no usable quote or no
    ///   simulation, or when the time limit of steps 2 to 4 runs out.
    /// - [`DefiAdapterError::InvalidArguments`] when the arguments or the context
    ///   are refused, a check finds the swap's deadline expired, the quote is below
    ///   the minimum, or the swap does not ask for exactly one authorization of the
    ///   wallet.
    /// - Another [`DefiAdapterError`] when the recorder or the secondary endpoint is
    ///   refused, or when the submission fails. If its outcome is unknown, the swap
    ///   can still execute.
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

        let scval_args = encode_swap_args(
            trade_args.amount_in,
            trade_args.amount_out_min,
            &canonical_path,
            &trade_args.from_address,
            deadline,
        )
        .map_err(|e| DefiAdapterError::InvalidArguments {
            reason: format!("ScVal encoding failed: {e}"),
        })?;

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

        let secondary_rpc_url = ctx
            .secondary_rpc
            .map(stellar_agent_network::StellarRpcClient::url);

        // Rule 0 accepts any context, so the declared transfers are what limits
        // the signed tree. `submit_signed_invoke` refuses any other root call or
        // sub-invocation before it signs.
        let submit_result = submit_signed_invoke(
            SubmitInvokeArgs::builder()
                .target_contract(router_address)
                .auth_address(&trade_args.from_address)
                // Rule 0 pins no code, so no pin check is passed. Any other rule
                // would be refused without one.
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

        let request_id = witness.request_id().to_owned();
        drop(witness);

        if let Err(e) = submit_result {
            // A failure can happen before the recorder has a row, so it gets a
            // row of its own.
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

        // The recorder has written the rows of a confirmed swap.
        Ok(())
    }
}

/// Declares the transfers that the swap may authorize: from the wallet, in the
/// input token, together at most `amount_in`.
///
/// The router chooses the pair that receives the input token, so the recipient
/// stays open. [`DeclaredSubInvocations::TokenTransfers`] states how the limit is
/// enforced.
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

fn swap_timeout(timeout: Duration, deadline: u64) -> Result<Duration, DefiAdapterError> {
    let now = Duration::from_millis(now_unix_ms().map_err(TradeArgError::from)?);
    let remaining = Duration::from_secs(deadline).saturating_sub(now);
    if remaining.is_zero() {
        return Err(TradeArgError::Expired.into());
    }
    Ok(timeout.min(remaining))
}

/// Refusal of the arguments of a swap or a quote.
#[derive(Debug, thiserror::Error)]
pub enum TradeArgError {
    /// The system clock could not be read.
    #[error(transparent)]
    Clock(#[from] stellar_agent_core::wallet::WalletLifecycleError),
    /// The smart-account address is not a `C...` address.
    #[error("from_address must be a C-strkey (contract address); G-strkeys are not supported")]
    Source,
    /// The input amount is not positive.
    #[error("amount_in must be positive")]
    Input,
    /// The minimum output is negative.
    #[error("amount_out_min must be >= 0")]
    Minimum,
    /// The path has this many tokens, which is outside the limits.
    #[error("path length {0} is out of range [{MIN_PATH_LEN}, {MAX_PATH_LEN}]")]
    Path(usize),
    /// The deadline has passed.
    #[error("deadline is in the past or at current time")]
    Expired,
    /// The deadline is more than [`MAX_DEADLINE_OFFSET_SECS`] ahead.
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

/// Checks the arguments that a quote and a swap have in common.
///
/// The maximum path length is not checked here, only in
/// [`validate_trade_args`].
///
/// # Errors
///
/// Refuses an input amount that is not positive, and fewer than two tokens.
pub fn validate_quote_args(amount_in: i128, path_len: usize) -> Result<(), TradeArgError> {
    if amount_in <= 0 {
        return Err(TradeArgError::Input);
    }
    if path_len < MIN_PATH_LEN {
        return Err(TradeArgError::Path(path_len));
    }
    Ok(())
}

/// Checks the arguments of a swap without a request.
///
/// It does not check the form of the tokens. See
/// [`crate::sac::canonicalise_path`].
///
/// # Errors
///
/// [`TradeArgError`] names the argument that is refused.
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

/// Returns the given deadline, or the default counted from now.
///
/// Call it after the policy gate, so that the gate does not use up the swap's
/// lifetime. It does not check a given deadline.
///
/// # Errors
///
/// [`TradeArgError::Clock`] when the default is needed and the clock cannot be
/// read.
pub fn resolve_deadline(deadline: Option<u64>) -> Result<u64, TradeArgError> {
    match deadline {
        Some(value) => Ok(value),
        None => Ok(now_unix_ms()? / 1000 + DEFAULT_DEADLINE_OFFSET_SECS),
    }
}

struct PreparedTrade<'a> {
    chain_id: &'a str,
    network_passphrase: &'a str,
    canonical_path: Vec<String>,
    router_address: &'static str,
    deadline: u64,
}

/// Checks and resolves everything about a swap that needs no request.
///
/// A missing chain id is the network of the pin. A missing passphrase follows from
/// that chain id.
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
                ("stellar:testnet", Some(TESTNET_PASSPHRASE), "pubnet."),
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
        for ((chain_id, passphrase, host_prefix), edit, text) in cases {
            let pin = test_pin(chain_id);
            let host = format!("{host_prefix}localhost");
            let url = endpoint.https_uri().replace("127.0.0.1", &host);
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
