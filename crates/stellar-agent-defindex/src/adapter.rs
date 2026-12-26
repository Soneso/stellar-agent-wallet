//! The `vault` verb: checks, signs and submits a deposit or a withdrawal.

use std::any::Any;

use async_trait::async_trait;

use stellar_agent_core::ContextRuleId;
use stellar_agent_core::rpc_budget::SequentialRpcBudget;
use stellar_agent_defi::adapter::{
    DefiAdapter, DefiAdapterCtx, DefiAdapterError, DefiPreview, extract_submit_ctx,
};
use stellar_agent_defi::dispatch::SubmitWitness;
use stellar_agent_defi::scval::contract_strkey_to_sc_address;
use stellar_agent_network::{StellarRpcClient, refuse_mainnet_write};
use stellar_agent_smart_account::submit::{
    DeclaredSubInvocations, DeclaredTransfer, SubmitInvokeArgs, submit_signed_invoke,
};

use crate::abi::{VaultCall, VaultDepositArgs, VaultWithdrawArgs, WalletAssetStrategySet};
use crate::criteria::upgradable::UpgradableEvalExt;
use crate::inspection::read_vault;
use crate::scval::{
    VaultScValError, args_to_vecm, encode_c_strkey_address, encode_vault_deposit_args,
    encode_vault_withdraw_args,
};

const DEFINDEX_DEPOSIT_FN: &str = "deposit";

const DEFINDEX_WITHDRAW_FN: &str = "withdraw";

const DEFINDEX_SUBMIT_OP_LABEL: &str = "defindex_vault";

/// The adapter of the `vault` verb.
#[derive(Debug)]
pub struct DefindexVaultAdapter<'a> {
    previewed_assets: &'a [WalletAssetStrategySet],
}

impl<'a> DefindexVaultAdapter<'a> {
    /// Creates the adapter for one call. `previewed_assets` are the assets that
    /// [`crate::inspection::inspect_vault`] returned for it.
    ///
    /// `submit` reads the vault again and refuses one that now reports other
    /// assets. An empty slice therefore refuses every submission.
    #[must_use]
    pub const fn new(previewed_assets: &'a [WalletAssetStrategySet]) -> Self {
        Self { previewed_assets }
    }
}

#[async_trait]
impl DefiAdapter for DefindexVaultAdapter<'_> {
    fn verb(&self) -> &'static str {
        "vault"
    }

    /// Describes a call without a request. `args` must be a [`VaultDepositArgs`] or
    /// a [`VaultWithdrawArgs`].
    ///
    /// The vault and the network in the text come from the pin of `ctx`, which must
    /// name the vault of `args`. The preview with roles and strategies comes from
    /// [`VaultCall::preview`].
    ///
    /// # Errors
    ///
    /// [`DefiAdapterError::InvalidArguments`] for invalid arguments or a pin of
    /// another vault, and [`DefiAdapterError::MainnetWriteForbidden`] for a mainnet
    /// target.
    async fn preview(
        &self,
        args: &(dyn Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<DefiPreview, DefiAdapterError> {
        if let Some(deposit_args) = args.downcast_ref::<VaultDepositArgs>() {
            return self.preview_deposit(deposit_args, ctx).await;
        }
        if let Some(withdraw_args) = args.downcast_ref::<VaultWithdrawArgs>() {
            return self.preview_withdraw(withdraw_args, ctx).await;
        }
        Err(DefiAdapterError::InvalidArguments {
            reason:
                "expected VaultDepositArgs or VaultWithdrawArgs; downcast failed (programmer error)"
                    .to_owned(),
        })
    }

    /// Signs and submits a call. `args` must be a [`VaultDepositArgs`] or a
    /// [`VaultWithdrawArgs`].
    ///
    /// The order of the checks matters:
    ///
    /// 1. The recorder, the arguments, the vault of the pin, the submission context
    ///    and what [`refuse_request`] refuses are checked before any request.
    /// 2. The vault is read again, and its code is compared with the pin before
    ///    any of its values is used.
    /// 3. The assets must be the previewed ones, in the same order.
    /// 4. [`UpgradableEvalExt::evaluate`] judges the vault that was just read.
    ///
    /// # Errors
    ///
    /// [`DefiAdapterError`] when a check refuses, before anything is signed, or
    /// when the submission fails. After a failure of the submission the call can
    /// still execute if its outcome is unknown.
    async fn submit(
        &self,
        args: &(dyn Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
        witness: SubmitWitness,
    ) -> Result<(), DefiAdapterError> {
        if let Some(deposit_args) = args.downcast_ref::<VaultDepositArgs>() {
            return self
                .submit_call(deposit_args, encode_deposit, ctx, witness)
                .await;
        }
        if let Some(withdraw_args) = args.downcast_ref::<VaultWithdrawArgs>() {
            return self
                .submit_call(withdraw_args, encode_withdraw, ctx, witness)
                .await;
        }
        drop(witness);
        Err(DefiAdapterError::InvalidArguments {
            reason: "expected VaultDepositArgs or VaultWithdrawArgs in submit; downcast failed"
                .to_owned(),
        })
    }
}

impl DefindexVaultAdapter<'_> {
    async fn preview_deposit(
        &self,
        deposit_args: &VaultDepositArgs,
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<DefiPreview, DefiAdapterError> {
        deposit_args
            .validate_structure()
            .map_err(|e| DefiAdapterError::InvalidArguments {
                reason: format!("deposit args invalid: {e}"),
            })?;
        refuse_foreign_pin(deposit_args, ctx)?;
        refuse_target(&deposit_args.from_address, ctx)?;

        let network = ctx.pin.network.clone();
        let vault_redacted = ctx.pin.redacted_address();
        let summary = format!(
            "vault=deposit vault={vault_redacted} network={network} amounts={:?} min={:?} invest={}",
            deposit_args.amounts_desired, deposit_args.amounts_min, deposit_args.invest
        );

        Ok(DefiPreview::new(
            "defindex",
            self.verb(),
            network.as_str(),
            vault_redacted,
            summary,
        ))
    }

    async fn preview_withdraw(
        &self,
        withdraw_args: &VaultWithdrawArgs,
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<DefiPreview, DefiAdapterError> {
        withdraw_args
            .validate_structure()
            .map_err(|e| DefiAdapterError::InvalidArguments {
                reason: format!("withdraw args invalid: {e}"),
            })?;
        refuse_foreign_pin(withdraw_args, ctx)?;
        refuse_target(&withdraw_args.from_address, ctx)?;

        let network = ctx.pin.network.clone();
        let vault_redacted = ctx.pin.redacted_address();
        let summary = format!(
            "vault=withdraw vault={vault_redacted} network={network} shares={} min_out={:?}",
            withdraw_args.withdraw_shares, withdraw_args.min_amounts_out
        );

        Ok(DefiPreview::new(
            "defindex",
            self.verb(),
            network.as_str(),
            vault_redacted,
            summary,
        ))
    }
}

/// The contract function, its arguments, and the transfers that the wallet
/// authorizes. `None` authorizes no call below the vault call.
type EncodedCall = (
    &'static str,
    Vec<stellar_xdr::ScVal>,
    Option<Vec<DeclaredTransfer>>,
);

type EncodeCall<C> = fn(
    &C,
    &stellar_xdr::ScAddress,
    &[WalletAssetStrategySet],
) -> Result<EncodedCall, DefiAdapterError>;

impl DefindexVaultAdapter<'_> {
    async fn submit_call<C: VaultCall>(
        &self,
        call: &C,
        encode: EncodeCall<C>,
        ctx: &DefiAdapterCtx<'_>,
        witness: SubmitWitness,
    ) -> Result<(), DefiAdapterError> {
        let recorder = require_recorder(ctx)?;
        call.validate_structure()
            .map_err(|e| DefiAdapterError::InvalidArguments {
                reason: format!("{} args invalid at submit: {e}", C::ACTION),
            })?;
        refuse_foreign_pin(call, ctx)?;
        let (signer, network_passphrase, chain_id, timeout) = extract_submit_ctx(ctx)?;
        refuse_request(call.source_address(), ctx)?;

        let inspection = read_vault(call, ctx, SequentialRpcBudget::new(timeout)).await?;
        // The amounts are positional. After a change of the assets, an amount
        // would apply to another asset than the user saw.
        if !inspection
            .assets
            .iter()
            .map(|asset| &asset.address)
            .eq(self.previewed_assets.iter().map(|asset| &asset.address))
        {
            let reported: Vec<_> = inspection
                .assets
                .iter()
                .map(|asset| asset.address.as_str())
                .collect();
            return Err(DefiAdapterError::InvalidArguments {
                reason: format!(
                    "the assets of the vault changed since the preview; both endpoints now \
                     report, in order: {}",
                    reported.join(", ")
                ),
            });
        }
        UpgradableEvalExt::evaluate(
            inspection.is_upgradable,
            call.override_upgradable(),
            &inspection.management_mode,
        )
        .map_err(|denial| DefiAdapterError::InvalidArguments {
            reason: denial.to_string(),
        })?;
        tracing::debug!(
            verb = self.verb(),
            action = C::ACTION,
            vault_redacted = ctx.pin.redacted_address(),
            "DeFindex vault: ordered trust gate passed (pin/upgradable/roles/asset-count)"
        );

        let vault_sc_addr = contract_strkey_to_sc_address(call.vault_address()).map_err(|e| {
            DefiAdapterError::InvalidArguments {
                reason: format!("invalid vault_address: invalid address (not a C-strkey): {e}"),
            }
        })?;
        let (function, scvals, transfers) = encode(call, &vault_sc_addr, &inspection.assets)?;
        let invoke_args = build_invoke_contract_args(&vault_sc_addr, function, scvals)?;

        let from_redacted =
            stellar_agent_core::observability::redact_strkey_first5_last5(call.source_address());
        tracing::info!(
            verb = self.verb(),
            action = C::ACTION,
            vault_redacted = ctx.pin.redacted_address(),
            from_redacted,
            request_id = witness.request_id(),
            "DeFindex vault: submitting {} via smart-account submit path",
            C::ACTION
        );

        let submit_result = submit_signed_invoke(
            SubmitInvokeArgs::builder()
                .target_contract(call.vault_address())
                .auth_address(call.source_address())
                // Rule 0 pins no code, so no pin check is passed. Any other rule
                // would be refused without one. Rule 0 accepts any context, so
                // the declared transfers are what limits the signed tree.
                .auth_rule_ids(&[ContextRuleId::new(0)])
                .host_function(stellar_xdr::HostFunction::InvokeContract(invoke_args))
                .sub_invocations(
                    transfers
                        .as_deref()
                        .map_or(DeclaredSubInvocations::None, |transfers| {
                            DeclaredSubInvocations::TokenTransfers(transfers)
                        }),
                )
                .signer(signer)
                .primary_rpc_url(ctx.primary_rpc.url())
                .maybe_secondary_rpc_url(ctx.secondary_rpc.map(StellarRpcClient::url))
                .network_passphrase(network_passphrase)
                .chain_id(chain_id)
                .timeout(timeout)
                .op_label(DEFINDEX_SUBMIT_OP_LABEL)
                .emit_observability_logs(true)
                .maybe_sequence_floor(ctx.sequence_floor)
                .admission(stellar_agent_network::SigningAdmission::Recorded(recorder))
                .build(),
        )
        .await;

        let request_id = witness.request_id().to_owned();
        drop(witness);

        match submit_result {
            Ok(result) => {
                let tx_hash_redacted = stellar_agent_network::redact_tx_hash(&result.tx_hash);
                tracing::info!(
                    verb = self.verb(),
                    action = C::ACTION,
                    request_id = %request_id,
                    tx_hash_redacted = %tx_hash_redacted,
                    "DeFindex vault {}: submit succeeded",
                    C::ACTION
                );
                // The recorder has written the rows of a confirmed call.
                Ok(())
            }
            Err(e) => {
                if let Some(writer) = ctx.audit_writer.as_ref() {
                    stellar_agent_smart_account::submit::emit_sa_raw_invocation_failure(
                        writer,
                        &from_redacted,
                        &e,
                        1,
                        ctx.chain_id,
                        &request_id,
                    );
                }
                Err(DefiAdapterError::from(&e))
            }
        }
    }
}

fn encode_deposit(
    args: &VaultDepositArgs,
    vault: &stellar_xdr::ScAddress,
    assets: &[WalletAssetStrategySet],
) -> Result<EncodedCall, DefiAdapterError> {
    let scvals = encode_vault_deposit_args(args).map_err(|e| encoding_failed(&e))?;
    let transfers = declared_deposit_transfers(
        vault,
        assets
            .iter()
            .map(|a| a.address.as_str())
            .zip(args.amounts_desired.iter().copied()),
    )?;
    Ok((DEFINDEX_DEPOSIT_FN, scvals, Some(transfers)))
}

/// Declares no transfer: a withdrawal moves the vault's tokens, which the vault
/// itself authorizes.
fn encode_withdraw(
    args: &VaultWithdrawArgs,
    _vault: &stellar_xdr::ScAddress,
    _assets: &[WalletAssetStrategySet],
) -> Result<EncodedCall, DefiAdapterError> {
    let scvals = encode_vault_withdraw_args(args).map_err(|e| encoding_failed(&e))?;
    Ok((DEFINDEX_WITHDRAW_FN, scvals, None))
}

fn require_recorder<'a>(
    ctx: &'a DefiAdapterCtx<'_>,
) -> Result<&'a dyn stellar_agent_network::SubmissionRecorder, DefiAdapterError> {
    ctx.submission_recorder.ok_or_else(|| {
        DefiAdapterError::from(
            &stellar_agent_smart_account::SaError::IntentRecordUnavailable {
                class: "missing_recorder",
            },
        )
    })
}

/// Refuses a contract pin of another vault than the one the call names, because
/// the preview, the log and the code check name the vault of the pin.
fn refuse_foreign_pin<C: VaultCall>(
    call: &C,
    ctx: &DefiAdapterCtx<'_>,
) -> Result<(), DefiAdapterError> {
    if ctx.pin.contract_address == call.vault_address() {
        return Ok(());
    }
    Err(DefiAdapterError::InvalidArguments {
        reason: "the contract pin names another vault than the call".to_owned(),
    })
}

fn refuse_target(from_address: &str, ctx: &DefiAdapterCtx<'_>) -> Result<(), DefiAdapterError> {
    encode_c_strkey_address(from_address).map_err(|e| encoding_failed(&e))?;
    refuse_mainnet_write(
        ctx.network_passphrase.unwrap_or_default(),
        ctx.primary_rpc.url(),
    )
    .map_err(|_| DefiAdapterError::MainnetWriteForbidden)
}

/// Refuses a call that the wallet can judge without a request.
///
/// The callers run it before the policy gate and the inspection. `submit`
/// repeats it for the context that it gets.
///
/// # Errors
///
/// [`DefiAdapterError::InvalidArguments`] when `from_address` is not a `C...`
/// address, and the errors of [`stellar_agent_defi::adapter::refuse_request`].
pub fn refuse_request(
    from_address: &str,
    ctx: &DefiAdapterCtx<'_>,
) -> Result<(), DefiAdapterError> {
    encode_c_strkey_address(from_address).map_err(|e| encoding_failed(&e))?;
    stellar_agent_defi::adapter::refuse_request(ctx)
}

fn encoding_failed(error: &VaultScValError) -> DefiAdapterError {
    DefiAdapterError::InvalidArguments {
        reason: format!("ScVal encoding failed: {error}"),
    }
}

/// Returns the transfers that a deposit authorizes: for each asset, at most the
/// desired amount, and only to the vault.
fn declared_deposit_transfers<'a>(
    vault: &stellar_xdr::ScAddress,
    asset_amounts: impl IntoIterator<Item = (&'a str, i128)>,
) -> Result<Vec<DeclaredTransfer>, DefiAdapterError> {
    asset_amounts
        .into_iter()
        .map(|(asset_address, amount)| {
            Ok(DeclaredTransfer {
                token: contract_strkey_to_sc_address(asset_address).map_err(|e| {
                    DefiAdapterError::InvalidArguments {
                        reason: format!("invalid vault asset address: {e}"),
                    }
                })?,
                to: Some(vault.clone()),
                max_amount: amount,
            })
        })
        .collect()
}

fn build_invoke_contract_args(
    contract_sc_addr: &stellar_xdr::ScAddress,
    fn_name: &str,
    scval_args: Vec<stellar_xdr::ScVal>,
) -> Result<stellar_xdr::InvokeContractArgs, DefiAdapterError> {
    let fn_sym: stellar_xdr::StringM<32> =
        fn_name
            .try_into()
            .map_err(|_| DefiAdapterError::InvalidArguments {
                reason: format!("function name '{fn_name}' too long for ScSymbol"),
            })?;

    Ok(stellar_xdr::InvokeContractArgs {
        contract_address: contract_sc_addr.clone(),
        function_name: stellar_xdr::ScSymbol(fn_sym),
        args: args_to_vecm(scval_args),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use super::*;
    use crate::abi::{VaultDepositArgs, VaultWithdrawArgs};
    use stellar_agent_defi::pins::DefiContractPin;
    use stellar_agent_test_support::second_loopback_host;

    /// A deposit declares one transfer per vault asset, to the vault, bounded
    /// by the asset's desired amount, in vault-asset order.
    #[test]
    fn a_deposit_declares_one_bounded_transfer_per_vault_asset_to_the_vault() {
        let vault = "CCLV4H7WTLJQ7ATLHBBQV2WW3OINF3FOY5XZ7VPHZO7NH3D2ZS4GFSF6";
        let assets = [
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
            "CB3TLW74NBIOT3BUWOZ3TUM6RFDF6A4GVIRUQRQZABG5KPOUL4JJOV2F",
        ]
        .map(|address| WalletAssetStrategySet {
            address: address.to_owned(),
            strategies: Vec::new(),
        });
        let vault_address = contract_strkey_to_sc_address(vault).unwrap();
        let declared = declared_deposit_transfers(
            &vault_address,
            assets.iter().map(|a| a.address.as_str()).zip([70, 0]),
        )
        .unwrap();
        assert_eq!(declared.len(), 2);
        for (entry, (asset, amount)) in declared.iter().zip(assets.iter().zip([70, 0])) {
            assert_eq!(
                entry.token,
                contract_strkey_to_sc_address(&asset.address).unwrap()
            );
            assert_eq!(entry.to.as_ref(), Some(&vault_address));
            assert_eq!(entry.max_amount, amount);
        }
    }

    pub(crate) fn test_pin() -> DefiContractPin {
        DefiContractPin::new(
            "defindex",
            "v1",
            "default",
            "stellar:testnet",
            "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
            crate::pins::DEFINDEX_VAULT_WASM_HASH,
            "defindex-vault",
        )
    }

    fn test_rpc() -> StellarRpcClient {
        StellarRpcClient::new("https://soroban-testnet.stellar.org").expect("valid URL")
    }

    pub(crate) fn deposit_args() -> VaultDepositArgs {
        VaultDepositArgs {
            vault_address: "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN".to_owned(),
            amounts_desired: vec![1_000_000_000i128],
            amounts_min: vec![900_000_000i128],
            from_address: "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned(),
            invest: false,
            override_upgradable: false,
        }
    }

    fn withdraw_args() -> VaultWithdrawArgs {
        VaultWithdrawArgs {
            vault_address: "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN".to_owned(),
            withdraw_shares: 5_000_000i128,
            min_amounts_out: vec![4_500_000i128],
            from_address: "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned(),
            override_upgradable: false,
        }
    }

    /// Every refusal the wallet can decide alone leaves the endpoint untouched,
    /// in the preview and in the submission. Each case names both texts.
    #[tokio::test]
    async fn a_refusal_the_wallet_decides_alone_precedes_the_first_request() {
        use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};

        const TESTNET: Option<&str> = Some(TESTNET_PASSPHRASE);
        const MAINNET: [&str; 2] = ["this mainnet write is structurally refused"; 2];
        const SOURCE: [&str; 2] = ["invalid adapter arguments: ScVal encoding failed: invalid \
                                    address (not a C-strkey): ";
            2];
        const DEPOSIT: [&str; 2] = ["invalid adapter arguments: deposit args invalid"; 2];
        const WITHDRAW: [&str; 2] = ["invalid adapter arguments: withdraw args invalid"; 2];
        const G_STRKEY: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        type Case = (
            Box<dyn Any + Send + Sync>,
            Option<&'static str>,
            &'static str,
            [&'static str; 2],
        );
        let deposit = |edit: fn(&mut VaultDepositArgs)| {
            let mut args = deposit_args();
            edit(&mut args);
            Box::new(args) as Box<dyn Any + Send + Sync>
        };
        let withdraw = |edit: fn(&mut VaultWithdrawArgs)| {
            let mut args = withdraw_args();
            edit(&mut args);
            Box::new(args) as Box<dyn Any + Send + Sync>
        };
        const PIN: [&str; 2] =
            ["invalid adapter arguments: the contract pin names another vault than the call"; 2];
        const OTHER_VAULT: &str = "CCLV4H7WTLJQ7ATLHBBQV2WW3OINF3FOY5XZ7VPHZO7NH3D2ZS4GFSF6";
        let cases: [Case; 19] = [
            // The pin is compared before the source address and the network.
            (
                deposit(|args| {
                    args.vault_address = OTHER_VAULT.to_owned();
                    args.from_address = G_STRKEY.to_owned();
                }),
                Some(MAINNET_PASSPHRASE),
                "",
                PIN,
            ),
            (
                withdraw(|args| args.vault_address = OTHER_VAULT.to_owned()),
                TESTNET,
                "",
                PIN,
            ),
            (deposit(|_| {}), Some(MAINNET_PASSPHRASE), "", MAINNET),
            (withdraw(|_| {}), Some(MAINNET_PASSPHRASE), "", MAINNET),
            (deposit(|_| {}), TESTNET, "pubnet.", MAINNET),
            (withdraw(|_| {}), TESTNET, "pubnet.", MAINNET),
            (
                deposit(|_| {}),
                None,
                "pubnet.",
                [
                    MAINNET[0],
                    "invalid adapter arguments: submit ctx missing network_passphrase",
                ],
            ),
            (
                deposit(|args| args.from_address = G_STRKEY.to_owned()),
                TESTNET,
                "",
                SOURCE,
            ),
            (
                withdraw(|args| args.from_address = G_STRKEY.to_owned()),
                TESTNET,
                "",
                SOURCE,
            ),
            // With both faults, the source address is reported.
            (
                deposit(|args| args.from_address = G_STRKEY.to_owned()),
                Some(MAINNET_PASSPHRASE),
                "",
                SOURCE,
            ),
            (
                deposit(|args| args.amounts_desired.clear()),
                TESTNET,
                "",
                DEPOSIT,
            ),
            (
                deposit(|args| args.amounts_min.clear()),
                TESTNET,
                "",
                DEPOSIT,
            ),
            (
                deposit(|args| args.amounts_desired = vec![0]),
                TESTNET,
                "",
                DEPOSIT,
            ),
            (
                deposit(|args| args.amounts_desired = vec![-1]),
                TESTNET,
                "",
                DEPOSIT,
            ),
            (
                deposit(|args| args.amounts_min = vec![-1]),
                TESTNET,
                "",
                DEPOSIT,
            ),
            (
                withdraw(|args| args.min_amounts_out = vec![-1]),
                TESTNET,
                "",
                WITHDRAW,
            ),
            (
                withdraw(|args| args.withdraw_shares = -1),
                TESTNET,
                "",
                WITHDRAW,
            ),
            (
                withdraw(|args| args.withdraw_shares = 0),
                TESTNET,
                "",
                WITHDRAW,
            ),
            (
                withdraw(|args| args.min_amounts_out.clear()),
                TESTNET,
                "",
                WITHDRAW,
            ),
        ];

        let endpoint = stellar_agent_test_support::ConnectionCounter::start().unwrap();
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
        let pin = test_pin();
        for (args, passphrase, host_prefix, texts) in cases {
            let host = format!("{host_prefix}localhost");
            let url = endpoint.https_uri().replace("127.0.0.1", &host);
            let rpc = StellarRpcClient::new(&url).unwrap();
            let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
                &pin,
                &rpc,
                Some(&signer),
                passphrase,
                Some("stellar:testnet"),
                None,
                None,
            );
            ctx.submission_recorder =
                Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);

            let adapter = DefindexVaultAdapter::new(&[]);
            let Ok(GateOutcome::Allow(witness)) = dispatch_gate("vault", "early-refusal") else {
                panic!("the vault verb is registered")
            };
            let refusals = [
                adapter.preview(args.as_ref(), &ctx).await.map(drop),
                adapter.submit(args.as_ref(), &ctx, witness).await,
            ];
            for (refused, text) in refusals.into_iter().zip(texts) {
                let refusal = refused.unwrap_err().to_string();
                assert!(refusal.starts_with(text), "{refusal}");
            }
            assert_eq!(endpoint.accepted().unwrap(), 0, "no request: {texts:?}");
        }

        // `submit` alone needs a chain id and a secondary endpoint.
        const CHAIN: &str =
            "invalid adapter arguments: chain_id does not belong to the network passphrase";
        let primary = endpoint.https_uri();
        let other_host = StellarRpcClient::new("https://secondary.example.invalid").unwrap();
        let same_host = StellarRpcClient::new(&primary).unwrap();
        let mainnet = second_loopback_host(&primary).replace("localhost", "pubnet.localhost");
        let mainnet = StellarRpcClient::new(&mainnet).unwrap();
        let rpc = StellarRpcClient::new(&primary).unwrap();
        for (chain, secondary, text) in [
            ("stellar:mainnet", Some(&other_host), CHAIN),
            ("stellar:other", Some(&other_host), CHAIN),
            (
                "stellar:testnet",
                None,
                "no secondary RPC endpoint is configured",
            ),
            (
                "stellar:testnet",
                Some(&same_host),
                "no secondary RPC endpoint on a host other than the primary's is configured",
            ),
            ("stellar:testnet", Some(&mainnet), MAINNET[0]),
        ] {
            let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
                &pin,
                &rpc,
                Some(&signer),
                TESTNET,
                Some(chain),
                secondary,
                None,
            );
            ctx.submission_recorder =
                Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);
            let Ok(GateOutcome::Allow(witness)) = dispatch_gate("vault", "early-refusal") else {
                panic!("the vault verb is registered")
            };
            let refusal = DefindexVaultAdapter::new(&[])
                .submit(&deposit_args(), &ctx, witness)
                .await
                .unwrap_err();
            assert!(refusal.to_string().contains(text), "{refusal}");
            assert_eq!(endpoint.accepted().unwrap(), 0, "no request: {text}");
        }
    }

    /// A silent endpoint holds a read no longer than the timeout, and the timeout
    /// of a phase is capped.
    #[tokio::test]
    async fn the_timeout_bounds_the_reads_and_has_a_cap() {
        use std::time::Duration;
        use stellar_agent_core::profile::schema::DEFAULT_SUBMIT_TIMEOUT_SECS;
        use stellar_agent_defi::adapter::phase_timeout;
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc =
            StellarRpcClient::new(&format!("http://{}", silent.local_addr().unwrap())).unwrap();
        let pin = test_pin();
        let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
            &pin,
            &rpc,
            None,
            None,
            Some("stellar:testnet"),
            None,
            None,
        );
        ctx.timeout = Some(Duration::from_millis(100));
        let refusal = tokio::time::timeout(
            Duration::from_secs(30),
            crate::inspection::inspect_vault(&deposit_args(), &ctx),
        )
        .await
        .expect("the call's own timeout ends it")
        .unwrap_err();
        assert!(
            refusal.to_string().contains("during stage \"vault_pin\""),
            "{refusal}"
        );
        for (timeout, bound) in [
            (None, Duration::from_secs(DEFAULT_SUBMIT_TIMEOUT_SECS)),
            (Some(Duration::from_secs(15)), Duration::from_secs(15)),
            (Some(Duration::MAX), Duration::from_secs(500)),
        ] {
            ctx.timeout = timeout;
            assert_eq!(phase_timeout(&ctx), bound);
        }
    }

    // ── Verb identity ────────────────────────────────────────────────────────

    #[test]
    fn verb_is_vault() {
        let adapter = DefindexVaultAdapter::new(&[]);
        assert_eq!(adapter.verb(), "vault");
    }

    // ── Preview with valid deposit args ─────────────────────────────────────

    #[tokio::test]
    async fn preview_deposit_with_valid_args_succeeds() {
        let adapter = DefindexVaultAdapter::new(&[]);
        let pin = test_pin();
        let rpc = test_rpc();
        let ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        let args = deposit_args();

        let result = adapter
            .preview(&args as &(dyn Any + Send + Sync), &ctx)
            .await;
        assert!(result.is_ok(), "preview must succeed: {result:?}");
        let preview = result.unwrap();
        assert_eq!(preview.protocol, "defindex");
        assert_eq!(preview.verb, "vault");
    }

    // ── Preview with valid withdraw args ─────────────────────────────────────

    #[tokio::test]
    async fn preview_withdraw_with_valid_args_succeeds() {
        let adapter = DefindexVaultAdapter::new(&[]);
        let pin = test_pin();
        let rpc = test_rpc();
        let ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        let args = withdraw_args();

        let result = adapter
            .preview(&args as &(dyn Any + Send + Sync), &ctx)
            .await;
        assert!(result.is_ok(), "preview must succeed: {result:?}");
    }

    // ── Fail-closed downcast ──────────────────────────────────────────────────

    #[tokio::test]
    async fn preview_wrong_args_type_returns_invalid_arguments() {
        let adapter = DefindexVaultAdapter::new(&[]);
        let pin = test_pin();
        let rpc = test_rpc();
        let ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);

        let wrong_args = String::from("not vault args");
        let result = adapter
            .preview(&wrong_args as &(dyn Any + Send + Sync), &ctx)
            .await;
        assert!(
            matches!(result, Err(DefiAdapterError::InvalidArguments { .. })),
            "wrong type must return InvalidArguments; got {result:?}"
        );
    }

    // ── Submit returns InvalidArguments when signer absent ───────────────────

    #[tokio::test]
    async fn submit_deposit_without_signer_returns_invalid_arguments() {
        use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};

        let adapter = DefindexVaultAdapter::new(&[]);
        let pin = test_pin();
        let rpc = test_rpc();
        let mut ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        ctx.submission_recorder =
            Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);
        let args = deposit_args();

        let gate_result = dispatch_gate("vault", "test-req-1");
        let witness = match gate_result {
            Ok(GateOutcome::Allow(w)) => w,
            other => panic!("expected Allow; got {other:?}"),
        };

        let result = adapter
            .submit(&args as &(dyn Any + Send + Sync), &ctx, witness)
            .await;
        assert!(
            matches!(result, Err(DefiAdapterError::InvalidArguments { .. })),
            "missing signer must return InvalidArguments; got {result:?}"
        );
    }

    // ── Submit wrong type drops witness correctly ─────────────────────────────

    #[tokio::test]
    async fn submit_wrong_args_type_drops_witness_and_returns_error() {
        use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};

        let adapter = DefindexVaultAdapter::new(&[]);
        let pin = test_pin();
        let rpc = test_rpc();
        let mut ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        ctx.submission_recorder =
            Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);

        let gate_result = dispatch_gate("vault", "test-req-2");
        let witness = match gate_result {
            Ok(GateOutcome::Allow(w)) => w,
            other => panic!("expected Allow; got {other:?}"),
        };

        let wrong_args = 42u32;
        let result = adapter
            .submit(&wrong_args as &(dyn Any + Send + Sync), &ctx, witness)
            .await;
        assert!(
            matches!(result, Err(DefiAdapterError::InvalidArguments { .. })),
            "wrong type must return InvalidArguments on submit; got {result:?}"
        );
    }
}
