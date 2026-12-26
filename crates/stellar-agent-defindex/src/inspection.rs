//! The one inspection of a vault: code hash, upgradable flag, roles, assets.
//!
//! The callers of the `vault` verb run [`inspect_vault`] as the first inspection.
//! It supplies the preview and the assets that the policy sizes for a deposit; the
//! policy of a withdrawal sees only the shares.
//! [`crate::adapter::DefindexVaultAdapter`] reads the vault again before it signs,
//! because the vault's manager can change the vault between the two.
//!
//! One `getLedgerEntries` request returns the contract instance, so the flag,
//! the roles and the assets of one answer come from one ledger. Both endpoints
//! answer it, and both must report the same flag, roles, assets and strategies.
//! The code hash does not cover these values, because the instance storage is not
//! part of it. Each answer also names the code of the vault at its ledger, and only
//! an answer that names the pinned code gives values.

use std::time::Duration;

use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::protocol_consts::ESTIMATED_LEDGER_CLOSE_SECONDS;
use stellar_agent_core::rpc_budget::{SequentialRpcBudget, bound_stage};
use stellar_agent_defi::adapter::{DefiAdapterCtx, DefiAdapterError};
use stellar_agent_network::{StellarRpcClient, WasmHashFetch, fetch_contract_wasm_hash};

use crate::abi::{VaultAbiError, VaultCall, WalletAssetStrategySet};
use crate::criteria::upgradable::{UpgradableDenialReason, UpgradableEvalExt};
use crate::pins::{DefindexPinError, is_blend_strategy, verify_defindex_vault_wasm};
use crate::roles::{VaultManagementMode, VaultRolesSnapshot, read_vault_roles};
use crate::storage::{
    VaultStorageFetchError, fetch_vault_instance_storage, read_vault_assets,
    read_vault_upgradable_flag,
};
use stellar_agent_defi::adapter::phase_timeout;

/// The wire code of [`VaultInspectionError::Divergent`], the same at the preview
/// and before the signature.
pub const DIVERGENCE_CODE: &str = "vault.rpc_divergence";

/// What one inspection read from a vault that runs the pinned code.
#[derive(Debug, Clone)]
pub struct VaultInspection {
    /// The upgradable flag. An absent flag reads as `true`.
    pub is_upgradable: bool,
    /// The four role addresses.
    pub roles: VaultRolesSnapshot,
    /// The management mode of the call's source address under `roles`.
    pub management_mode: VaultManagementMode,
    /// The assets with their strategies, in the vault's order. Their count
    /// matches the call's amounts.
    pub assets: Vec<WalletAssetStrategySet>,
}

impl VaultInspection {
    /// Refuses a vault that `call` may not enter while it is upgradable.
    ///
    /// The callers run it after the policy gate. It logs nothing: the submission
    /// evaluates the vault it signs for and logs an accepted override there, once
    /// per call.
    ///
    /// # Errors
    ///
    /// Returns [`UpgradableDenialReason`] as [`UpgradableEvalExt::evaluate`] does.
    pub fn refuse_upgradable<C: VaultCall>(&self, call: &C) -> Result<(), UpgradableDenialReason> {
        if call.override_upgradable() {
            return Ok(());
        }
        UpgradableEvalExt::evaluate(self.is_upgradable, false, &self.management_mode)
    }
}

/// The step an inspection failed at.
#[derive(Debug, thiserror::Error)]
pub enum VaultInspectionError {
    /// The context names no chain, or one this wallet does not know.
    #[error(
        "chain_id must be stellar:testnet or stellar:mainnet; choose a profile of one of \
         these networks."
    )]
    UnknownChain,
    /// The code hash is not the pinned one, or could not be read.
    #[error("vault WASM pin-verify failed: {0}")]
    Pin(DefindexPinError),
    /// The contract instance could not be read, or its flag is malformed.
    #[error("vault upgradable-flag read failed: {0}")]
    UpgradableFlag(VaultStorageFetchError),
    /// A role value is malformed.
    #[error("vault roles read failed: {0}")]
    Roles(VaultStorageFetchError),
    /// The asset set is absent or malformed, or the time ended during the lookup
    /// of a strategy.
    #[error("vault assets read failed: {0}")]
    Assets(VaultStorageFetchError),
    /// The endpoints reported different values twice, one ledger apart. The text
    /// names the values that differ and gives the answer of neither endpoint.
    #[error("the two RPC endpoints disagree on this vault: {0}")]
    Divergent(String),
    /// The call's amounts do not match the vault's asset count.
    #[error("amounts length mismatch: {0}")]
    AssetCount(VaultAbiError),
}

impl From<VaultInspectionError> for DefiAdapterError {
    fn from(error: VaultInspectionError) -> Self {
        let reason = error.to_string();
        match error {
            VaultInspectionError::Pin(_) => Self::PinFailed { reason },
            VaultInspectionError::UnknownChain | VaultInspectionError::AssetCount(_) => {
                Self::InvalidArguments { reason }
            }
            VaultInspectionError::Divergent(_) => Self::SigningRefusal {
                wire_code: DIVERGENCE_CODE,
                message: reason,
            },
            VaultInspectionError::UpgradableFlag(_)
            | VaultInspectionError::Roles(_)
            | VaultInspectionError::Assets(_) => Self::Network { reason },
        }
    }
}

/// Inspects the vault of `call` for the caller's checks and the preview.
///
/// The timeout of `ctx` bounds the whole sequence of requests. Each strategy is
/// compared with the pinned Blend hash of the chain in `ctx`. A strategy whose lookup fails counts as no
/// Blend strategy. When the timeout elapses during a lookup, the inspection fails
/// with [`VaultInspectionError::Assets`], so the preview hides no strategy.
///
/// # Errors
///
/// [`VaultInspectionError::UnknownChain`] before any request when `ctx` names no
/// chain or an unknown one, otherwise [`VaultInspectionError`] for the first step
/// that fails.
pub async fn inspect_vault<C: VaultCall>(
    call: &C,
    ctx: &DefiAdapterCtx<'_>,
) -> Result<VaultInspection, VaultInspectionError> {
    let chain: Caip2 = ctx
        .chain_id
        .and_then(|chain_id| chain_id.parse().ok())
        .ok_or(VaultInspectionError::UnknownChain)?;
    let budget = SequentialRpcBudget::new(phase_timeout(ctx));
    let mut inspection = read_vault(call, ctx, budget).await?;
    for asset in &mut inspection.assets {
        for strategy in &mut asset.strategies {
            let lookup = bound_stage(
                budget,
                "vault_strategy",
                fetch_contract_wasm_hash(ctx.primary_rpc, ctx.secondary_rpc, &strategy.address),
            )
            .await
            .map_err(|elapsed| {
                VaultInspectionError::Assets(VaultStorageFetchError::LedgerFetchFailed {
                    reason: elapsed.to_string(),
                })
            })?;
            strategy.is_blend_strategy = matches!(
                lookup,
                Ok(WasmHashFetch::Wasm(hash)) if is_blend_strategy(&hash, chain)
            );
        }
    }
    Ok(inspection)
}

/// Confirms the vault's code hash, then reads its flag, roles and assets.
///
/// No storage value is read before the code hash matches the pin. The vault can be
/// upgraded after that request, so each answer that gives values must name the pinned
/// code too. The amounts of the call are compared with the asset count last, so a
/// count that only one endpoint reports is a disagreement.
pub(crate) async fn read_vault<C: VaultCall>(
    call: &C,
    ctx: &DefiAdapterCtx<'_>,
    budget: SequentialRpcBudget,
) -> Result<VaultInspection, VaultInspectionError> {
    bound_stage(
        budget,
        "vault_pin",
        verify_defindex_vault_wasm(call.vault_address(), ctx.primary_rpc, ctx.secondary_rpc),
    )
    .await
    .unwrap_or_else(|elapsed| {
        Err(DefindexPinError::FetchFailed {
            reason: elapsed.to_string(),
        })
    })
    .map_err(VaultInspectionError::Pin)?;
    let inspection = bound_stage(budget, "vault_instance", read_agreed_instance(call, ctx))
        .await
        .unwrap_or_else(|elapsed| {
            Err(VaultInspectionError::UpgradableFlag(
                VaultStorageFetchError::LedgerFetchFailed {
                    reason: elapsed.to_string(),
                },
            ))
        })?;
    call.validate_against_asset_count(inspection.assets.len())
        .map_err(VaultInspectionError::AssetCount)?;
    Ok(inspection)
}

/// Reads the instance from both endpoints and returns what they agree on.
///
/// Honest endpoints can stand at different ledgers, so a disagreement gets one
/// more pair of answers a ledger interval later. Without a secondary endpoint the
/// primary's answer stands.
async fn read_agreed_instance<C: VaultCall>(
    call: &C,
    ctx: &DefiAdapterCtx<'_>,
) -> Result<VaultInspection, VaultInspectionError> {
    let Some(secondary_rpc) = ctx.secondary_rpc else {
        return read_instance(call, ctx.primary_rpc).await;
    };
    let mut retried = false;
    loop {
        let (primary, secondary) = tokio::join!(
            read_instance(call, ctx.primary_rpc),
            read_instance(call, secondary_rpc),
        );
        let (primary, secondary) = (primary?, secondary?);
        let differing = differing_values(&primary, &secondary);
        if differing.is_empty() {
            return Ok(primary);
        }
        if retried {
            return Err(VaultInspectionError::Divergent(differing.join(", ")));
        }
        retried = true;
        tokio::time::sleep(Duration::from_secs(ESTIMATED_LEDGER_CLOSE_SECONDS.into())).await;
    }
}

/// Reads and decodes the instance as one endpoint reports it. An instance under
/// other code fails as the pin step does.
async fn read_instance<C: VaultCall>(
    call: &C,
    rpc: &StellarRpcClient,
) -> Result<VaultInspection, VaultInspectionError> {
    let storage = fetch_vault_instance_storage(call.vault_address(), rpc)
        .await
        .map_err(|error| match error {
            VaultStorageFetchError::Pin(pin) => VaultInspectionError::Pin(pin),
            other => VaultInspectionError::UpgradableFlag(other),
        })?;
    let is_upgradable =
        read_vault_upgradable_flag(&storage).map_err(VaultInspectionError::UpgradableFlag)?;
    let roles = read_vault_roles(&storage).map_err(VaultInspectionError::Roles)?;
    let assets = read_vault_assets(&storage).map_err(VaultInspectionError::Assets)?;
    Ok(VaultInspection {
        is_upgradable,
        management_mode: roles.management_mode(call.source_address()),
        roles,
        assets,
    })
}

/// Names the values that two answers for one vault report differently.
fn differing_values(primary: &VaultInspection, secondary: &VaultInspection) -> Vec<&'static str> {
    let (left, right) = (&primary.roles, &secondary.roles);
    [
        (
            "upgradable flag",
            primary.is_upgradable != secondary.is_upgradable,
        ),
        ("Manager", left.manager != right.manager),
        (
            "EmergencyManager",
            left.emergency_manager != right.emergency_manager,
        ),
        (
            "RebalanceManager",
            left.rebalance_manager != right.rebalance_manager,
        ),
        (
            "VaultFeeReceiver",
            left.vault_fee_receiver != right.vault_fee_receiver,
        ),
        ("assets or strategies", primary.assets != secondary.assets),
    ]
    .into_iter()
    .filter_map(|(name, differs)| differs.then_some(name))
    .collect()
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
    use crate::adapter::tests::{deposit_args, test_pin};
    use crate::pins::{
        BLEND_STRATEGY_WASM_HASH_PUBNET, BLEND_STRATEGY_WASM_HASH_TESTNET, DEFINDEX_VAULT_WASM_HASH,
    };
    use crate::scval::encode_c_strkey_address;
    use std::sync::{Mutex, mpsc};
    use stellar_agent_test_support::echo_id_responder::{
        KeyedLedgerEntriesResponder, rpc_request_count,
    };
    use stellar_agent_test_support::timing::{
        Probe, RpcAnswers, drive_call, let_io_run, wait_until,
    };
    use stellar_agent_test_support::xdr_fixtures::{
        contract_instance_ledger_entries_json, contract_instance_responder, defindex_asset_scval,
        defindex_strategy_scval, defindex_vault_storage, ledger_entry_from_response_json,
        with_defindex_value,
    };
    use stellar_xdr::{ScMap, ScMapEntry, ScVal};
    use tokio::time::Instant;
    use wiremock::{Mock, MockServer, Request, Respond as _};

    /// Two addresses with the same first five and last five characters, so their
    /// redacted forms are equal.
    const ROLE: &str = "CB3XO53XO53XO53XO53XOAAACAQXO53XO53XO53XO53XO53XO53XP5C3";
    const ROLE_LOOKALIKE: &str = "CB3XO53XO53XO53XO53XOAABAAAHO53XO53XO53XO53XO53XO53XP5C3";
    const ROLES: [&str; 4] = [
        "Manager",
        "EmergencyManager",
        "RebalanceManager",
        "VaultFeeReceiver",
    ];
    const USDC: &str = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
    const OTHER: &str = "CB3TLW74NBIOT3BUWOZ3TUM6RFDF6A4GVIRUQRQZABG5KPOUL4JJOV2F";
    const FIRST: &str = "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD";
    const SECOND: &str = "CCEBVDYM32YNYCVNRXQKDFFPISJJCV557CDZEIRBEE4NCV4KHPQ44HGF";
    const OTHER_CODE: [u8; 32] = [0xEE; 32];
    /// Longer than any test runs.
    const SILENT: Duration = Duration::from_secs(600);
    /// The first answers of both servers disagree: two requests to each server, four
    /// answers, and the retry five seconds after the start.
    const RETRY: Wake = (2, 4, 5);

    /// The requests each server has received, the answers the client has read, and the
    /// second after the start that then wakes the read.
    type Wake = (usize, usize, u64);

    /// The storage of a vault that is not upgradable, with `assets` and with
    /// [`ROLE`] in every role.
    fn storage(assets: &[(&str, &[&str])]) -> ScMap {
        ROLES
            .into_iter()
            .fold(defindex_vault_storage(Some(false), assets), |map, name| {
                with_defindex_value(map, name, Some(encode_c_strkey_address(ROLE).unwrap()))
            })
    }

    fn vault() -> ScMap {
        storage(&[(USDC, &[FIRST, SECOND]), (OTHER, &[])])
    }

    fn upgradable_vault() -> ScMap {
        with_defindex_value(vault(), "Upgradable", Some(ScVal::Bool(true)))
    }

    /// An endpoint that reports `storage` for the vault under `code`.
    fn runs(code: [u8; 32], storage: ScMap) -> KeyedLedgerEntriesResponder {
        contract_instance_responder(&deposit_args().vault_address, code, storage)
    }

    /// An endpoint that reports `storage` for the vault under the pinned code.
    fn reports(storage: ScMap) -> KeyedLedgerEntriesResponder {
        runs(DEFINDEX_VAULT_WASM_HASH, storage)
    }

    /// What one read did.
    struct Read {
        result: Result<VaultInspection, VaultInspectionError>,
        /// The requests each server received. The first one is the pin's.
        requests: [usize; 2],
        elapsed: Duration,
    }

    /// Reads the vault from two servers within `seconds`, for a deposit of
    /// `amounts` amounts, while the clock moves onto each of `wakes` in turn.
    async fn read(servers: [MockServer; 2], amounts: usize, seconds: u64, wakes: &[Wake]) -> Read {
        read_after(servers, amounts, seconds, wakes, async |_| {}).await
    }

    /// [`read`] with `before` run before the first of `wakes`.
    async fn read_after(
        servers: [MockServer; 2],
        amounts: usize,
        seconds: u64,
        wakes: &[Wake],
        before: impl AsyncFnOnce(&RpcAnswers),
    ) -> Read {
        let mut call = deposit_args();
        call.amounts_desired = vec![1; amounts];
        call.amounts_min = vec![0; amounts];
        let [primary, secondary] =
            [0, 1].map(|i| StellarRpcClient::new(&servers[i].uri()).unwrap());
        let pin = test_pin();
        let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
            &pin,
            &primary,
            None,
            None,
            None,
            Some(&secondary),
            None,
        );
        ctx.timeout = Some(Duration::from_secs(seconds));
        let (answers, _count) = RpcAnswers::count();
        let started = Instant::now();
        let budget = SequentialRpcBudget::new(phase_timeout(&ctx));
        let received = async || {
            let mut requests = [0; 2];
            for (count, server) in requests.iter_mut().zip(&servers) {
                *count = rpc_request_count(server, "getLedgerEntries").await;
            }
            requests
        };
        let result = drive_call(read_vault(&call, &ctx, budget), async |probe: Probe| {
            before(&answers).await;
            for &(requests, answered, second) in wakes {
                while !probe.finished() && received().await != [requests; 2] {
                    let_io_run(Duration::from_millis(2)).await;
                }
                let at = started + Duration::from_secs(second);
                answers
                    .wake_after(answered, &probe, at, &format!("second {second}"))
                    .await;
            }
        })
        .await;
        Read {
            result,
            elapsed: started.elapsed(),
            requests: received().await,
        }
    }

    /// A difference that stays is refused by name after one retry. The amounts
    /// match the assets of the second server, so a count check on the first answer
    /// would refuse a list of another length with another error.
    #[tokio::test(start_paused = true)]
    async fn a_difference_that_stays_is_refused_by_name() {
        let assets = "assets or strategies";
        let mut cases = vec![
            (upgradable_vault(), 2, "upgradable flag"),
            (
                storage(&[(FIRST, &[FIRST, SECOND]), (OTHER, &[])]),
                2,
                assets,
            ),
            (storage(&[(USDC, &[FIRST, OTHER]), (OTHER, &[])]), 2, assets),
            (
                storage(&[(USDC, &[SECOND, FIRST]), (OTHER, &[])]),
                2,
                assets,
            ),
            (
                storage(&[(OTHER, &[]), (USDC, &[FIRST, SECOND])]),
                2,
                assets,
            ),
            (storage(&[(USDC, &[FIRST, SECOND])]), 1, assets),
            (
                storage(&[(USDC, &[FIRST, SECOND]), (OTHER, &[]), (FIRST, &[])]),
                3,
                assets,
            ),
            (
                with_defindex_value(
                    with_defindex_value(storage(&[(USDC, &[])]), "Upgradable", None),
                    "RebalanceManager",
                    None,
                ),
                1,
                "upgradable flag, RebalanceManager, assets or strategies",
            ),
        ];
        for name in ROLES {
            let lookalike = encode_c_strkey_address(ROLE_LOOKALIKE).unwrap();
            for value in [None, Some(lookalike)] {
                cases.push((with_defindex_value(vault(), name, value), 2, name));
            }
        }
        for (other, amounts, differing) in cases {
            let servers = [reports(vault()).serve().await, reports(other).serve().await];
            let outcome = read(servers, amounts, 60, &[RETRY]).await;
            let error = outcome.result.expect_err(differing);
            assert!(
                matches!(error, VaultInspectionError::Divergent(_)),
                "{error:?}"
            );
            assert_eq!(
                error.to_string(),
                format!("the two RPC endpoints disagree on this vault: {differing}")
            );
            assert_eq!(outcome.requests, [3, 3], "{differing}");
        }
    }

    /// Two fresh answers that agree a ledger later are used: the value of the first
    /// server, the value of the second, and one that neither gave before.
    #[tokio::test(start_paused = true)]
    async fn a_difference_that_is_gone_on_the_second_read_passes() {
        let mut moved = storage(&[(OTHER, &[SECOND]), (USDC, &[])]);
        moved = with_defindex_value(moved, "VaultFeeReceiver", None);
        moved = with_defindex_value(
            moved,
            "Manager",
            Some(encode_c_strkey_address(ROLE_LOOKALIKE).unwrap()),
        );
        let same_assets = [(USDC, vec![FIRST, SECOND]), (OTHER, vec![])];
        for (agreed, is_upgradable, roles, assets) in [
            (vault(), false, [Some(ROLE); 4], same_assets.clone()),
            (upgradable_vault(), true, [Some(ROLE); 4], same_assets),
            (
                moved,
                false,
                [Some(ROLE_LOOKALIKE), Some(ROLE), Some(ROLE), None],
                [(OTHER, vec![SECOND]), (USDC, vec![])],
            ),
        ] {
            let servers = [
                reports(vault())
                    .serve_then(2, reports(agreed.clone()))
                    .await,
                reports(upgradable_vault())
                    .serve_then(2, reports(agreed))
                    .await,
            ];
            let outcome = read(servers, 2, 60, &[RETRY]).await;
            let inspection = outcome.result.unwrap();
            assert_eq!(inspection.is_upgradable, is_upgradable);
            let read_roles = &inspection.roles;
            assert_eq!(
                [
                    read_roles.manager.as_deref(),
                    read_roles.emergency_manager.as_deref(),
                    read_roles.rebalance_manager.as_deref(),
                    read_roles.vault_fee_receiver.as_deref(),
                ],
                roles
            );
            let read_assets: Vec<(&str, Vec<&str>)> = inspection
                .assets
                .iter()
                .map(|asset| {
                    let strategies = asset.strategies.iter().map(|s| s.address.as_str());
                    (asset.address.as_str(), strategies.collect())
                })
                .collect();
            assert_eq!(read_assets, assets);
            assert_eq!(outcome.requests, [3, 3]);
            assert_eq!(outcome.elapsed, Duration::from_secs(5));
        }
    }

    /// The code is checked in each answer that gives values. An upgrade between the two
    /// reads is refused although both servers then report the same values, and so is
    /// other code on the first read, without a retry.
    #[tokio::test(start_paused = true)]
    async fn an_answer_under_other_code_is_refused_as_the_pin_is() {
        let upgraded = || runs(OTHER_CODE, vault());
        for (primary, secondary, wakes, requests) in [
            (
                reports(vault()).serve_then(2, upgraded()).await,
                reports(upgradable_vault()).serve_then(2, upgraded()).await,
                &[RETRY][..],
                3,
            ),
            (
                reports(vault()).serve_then(1, upgraded()).await,
                reports(vault()).serve().await,
                &[],
                2,
            ),
            (
                reports(vault()).serve().await,
                reports(vault()).serve_then(1, upgraded()).await,
                &[],
                2,
            ),
        ] {
            let outcome = read([primary, secondary], 2, 60, wakes).await;
            let error = outcome.result.unwrap_err();
            assert!(
                matches!(
                    error,
                    VaultInspectionError::Pin(DefindexPinError::HashMismatch)
                ),
                "{error:?}"
            );
            assert_eq!(outcome.requests, [requests; 2]);
        }
    }

    /// An answer that is absent or cannot be decoded is refused with the same error
    /// from either server, without a retry.
    #[tokio::test(start_paused = true)]
    async fn an_unusable_answer_of_either_server_is_refused() {
        for (malformed, step) in [
            // The server fails after the pin.
            (None, "vault upgradable-flag read failed: "),
            (Some("Upgradable"), "vault upgradable-flag read failed: "),
            (Some("Manager"), "vault roles read failed: "),
            (Some("TotalAssets"), "vault assets read failed: "),
        ] {
            for unusable_first in [true, false] {
                let unusable = match malformed {
                    None => reports(vault()).answering(1, Duration::ZERO),
                    Some(name) => reports(with_defindex_value(vault(), name, Some(ScVal::Void))),
                };
                let mut servers = [
                    unusable.serve().await,
                    reports(upgradable_vault()).serve().await,
                ];
                if !unusable_first {
                    servers.reverse();
                }
                let outcome = read(servers, 2, 60, &[]).await;
                let error = outcome.result.unwrap_err().to_string();
                assert!(error.starts_with(step), "{error}");
                assert_eq!(outcome.requests, [2, 2], "{error}");
            }
        }
    }

    /// A second answer that cannot be decoded is refused as a first one is, not as a
    /// disagreement.
    #[tokio::test(start_paused = true)]
    async fn an_unusable_answer_to_the_retry_is_refused() {
        let malformed = with_defindex_value(vault(), "Manager", Some(ScVal::Void));
        let servers = [
            reports(vault()).serve().await,
            reports(upgradable_vault())
                .serve_then(2, reports(malformed))
                .await,
        ];
        let outcome = read(servers, 2, 60, &[RETRY]).await;
        let error = outcome.result.unwrap_err().to_string();
        assert!(error.starts_with("vault roles read failed: "), "{error}");
        assert_eq!(outcome.requests, [3, 3]);
    }

    /// The servers may differ in what the wallet does not show: the name of a
    /// strategy, its paused value and any other key.
    #[tokio::test(start_paused = true)]
    async fn other_values_of_the_instance_may_differ() {
        let mut entries = vault().0.into_vec();
        let plain = defindex_asset_scval(USDC, strategies(["", ""], false));
        entries
            .iter_mut()
            .find(|entry| entry.val == plain)
            .expect("the first asset")
            .val = defindex_asset_scval(USDC, strategies(["blend", "idle"], true));
        entries.push(ScMapEntry {
            key: ScVal::U32(7),
            val: ScVal::Void,
        });
        let other = ScMap(entries.try_into().unwrap());
        let servers = [reports(vault()).serve().await, reports(other).serve().await];
        let outcome = read(servers, 2, 60, &[]).await;
        assert!(!outcome.result.unwrap().is_upgradable);
        assert_eq!(outcome.requests, [2, 2]);
    }

    /// A strategy is a Blend strategy only under the hash pinned for the chain of the
    /// context. A context without a known chain is refused before any request.
    #[tokio::test]
    async fn the_chain_of_the_context_selects_the_blend_hash() {
        let runs_code = |address: &str, code: [u8; 32]| {
            ledger_entry_from_response_json(&contract_instance_ledger_entries_json(address, code))
        };
        let server = reports(storage(&[(USDC, &[FIRST, SECOND])]))
            .with_entry(runs_code(FIRST, BLEND_STRATEGY_WASM_HASH_TESTNET))
            .with_entry(runs_code(SECOND, BLEND_STRATEGY_WASM_HASH_PUBNET))
            .serve()
            .await;
        let rpc = StellarRpcClient::new(&server.uri()).unwrap();
        let pin = test_pin();
        let inspect = async |chain_id: Option<&str>| {
            let ctx =
                DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, chain_id, None, None);
            inspect_vault(&deposit_args(), &ctx).await
        };
        for chain_id in [None, Some("stellar:pubnet")] {
            let refused = inspect(chain_id).await.unwrap_err();
            assert!(
                matches!(refused, VaultInspectionError::UnknownChain),
                "{refused:?}"
            );
            assert!(matches!(
                DefiAdapterError::from(refused),
                DefiAdapterError::InvalidArguments { .. }
            ));
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 0);
        for (chain_id, blend) in [
            ("stellar:testnet", [true, false]),
            ("stellar:mainnet", [false, true]),
        ] {
            let inspection = inspect(Some(chain_id)).await.unwrap();
            let detected = inspection.assets[0]
                .strategies
                .iter()
                .map(|strategy| strategy.is_blend_strategy);
            assert!(detected.eq(blend), "{chain_id}");
        }
    }

    /// The strategies of the first asset of [`vault`].
    fn strategies(names: [&str; 2], paused: bool) -> Vec<ScVal> {
        [FIRST, SECOND]
            .into_iter()
            .zip(names)
            .map(|(strategy, name)| defindex_strategy_scval(strategy, name, paused))
            .collect()
    }

    /// Asserts that `outcome` is the elapsed budget of `seconds` during the instance
    /// read, at exactly that second, after `requests` requests to each server.
    fn assert_budget_ended(outcome: Read, seconds: u64, requests: usize) {
        let error = outcome.result.unwrap_err();
        let VaultInspectionError::UpgradableFlag(cause) = &error else {
            panic!("expected the elapsed budget, got {error:?}")
        };
        let cause = cause.to_string();
        assert!(
            cause.contains("vault_instance")
                && cause.contains(&format!("budget of {seconds}s elapsed")),
            "{cause}"
        );
        assert_eq!(outcome.elapsed, Duration::from_secs(seconds));
        assert_eq!(outcome.requests, [requests; 2]);
    }

    /// The budget of the phase ends a silent server, a silent retry and the wait for
    /// the retry. A silent first server does not hold back the second request.
    #[tokio::test(start_paused = true)]
    async fn the_budget_bounds_both_answers_the_wait_and_the_retry() {
        let plain = || reports(vault());
        let differs = || reports(upgradable_vault());
        for (primary, secondary, seconds, wakes, requests) in [
            (
                plain().answering(1, SILENT).serve().await,
                plain().serve().await,
                30,
                &[(2, 3, 30)][..],
                2,
            ),
            (
                plain().serve().await,
                plain().answering(1, SILENT).serve().await,
                30,
                &[(2, 3, 30)],
                2,
            ),
            (
                plain().serve().await,
                differs().serve_then(2, plain().answering(0, SILENT)).await,
                30,
                &[RETRY, (3, 5, 30)],
                3,
            ),
            (
                plain().serve().await,
                differs().serve().await,
                3,
                &[(2, 4, 3)],
                2,
            ),
        ] {
            let outcome = read([primary, secondary], 2, seconds, wakes).await;
            assert_budget_ended(outcome, seconds, requests);
        }
    }

    /// The time the pin step takes is gone for the instance: 20 seconds pass before the
    /// second server answers for the pin, and the budget still ends at second 30.
    #[tokio::test(start_paused = true)]
    async fn the_pin_step_uses_the_same_budget() {
        let (release, held) = mpsc::channel::<()>();
        let held = Mutex::new(held);
        let silent_after_the_pin = reports(vault()).answering(1, SILENT);
        let secondary = MockServer::start().await;
        Mock::given(wiremock::matchers::method("POST"))
            .respond_with(move |request: &Request| {
                // Fails at once when `release` is gone.
                let _ = held.lock().unwrap().recv();
                silent_after_the_pin.respond(request)
            })
            .mount(&secondary)
            .await;
        let servers = [reports(vault()).serve().await, secondary];
        let outcome = read_after(servers, 2, 30, &[(2, 3, 30)], async |answers| {
            wait_until("the first server's pin", || answers.read() == 1).await;
            tokio::time::advance(Duration::from_secs(20)).await;
            drop(release);
        })
        .await;
        assert_budget_ended(outcome, 30, 2);
    }
}
