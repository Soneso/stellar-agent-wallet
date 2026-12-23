//! The vault adapter's deposit submission signs the deposit call with the
//! transfers of the vault assets to the vault under it, each bounded by its
//! desired amount, and refuses a simulated transfer above that bound or to
//! another recipient before anything is signed.
//!
//! The mocked endpoint answers the whole adapter flow: the vault WASM pin
//! read, the read of the flag, the roles and the assets of the vault instance,
//! the wallet's authorized simulation, the signed re-simulation and the send.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "mock fixture construction and assertions"
)]

use std::any::Any;
use std::time::Duration;

use stellar_agent_defi::adapter::{DefiAdapter, DefiAdapterCtx, DefiAdapterError};
use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};
use stellar_agent_defi::pins::DefiContractPin;
use stellar_agent_defindex::abi::{VaultDepositArgs, VaultWithdrawArgs, WalletAssetStrategySet};
use stellar_agent_defindex::adapter::DefindexVaultAdapter;
use stellar_agent_defindex::inspection::VaultInspection;
use stellar_agent_defindex::pins::DEFINDEX_VAULT_WASM_HASH;
use stellar_agent_defindex::roles::{VaultManagementMode, read_vault_roles};
use stellar_agent_network::StellarRpcClient;
use stellar_agent_network::signing::test_doubles::CountingSigner;
use stellar_agent_test_support::auth_tree_rpc::{AuthTreeEndpoint, AuthTreeRpc};
use stellar_agent_test_support::second_loopback_host;
use stellar_agent_test_support::signed_auth::verified_smart_account_entry;
use stellar_agent_test_support::signed_envelope::{
    TESTNET_PASSPHRASE, account_id_for_seed, public_key_for_seed,
};
use stellar_agent_test_support::timing::{RpcAnswers, drive_call};
use stellar_agent_test_support::xdr_fixtures::defindex_vault_storage;
use stellar_xdr::{
    ContractExecutable, ContractId, Hash, HostFunction, Int128Parts, InvokeContractArgs,
    OperationBody, ScAddress, ScContractInstance, ScMap, ScSymbol, ScVal,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, TransactionEnvelope,
};

const SEED: [u8; 32] = [0x61; 32];
const DESIRED: i128 = 1_000_000;

fn contract(byte: u8) -> ScAddress {
    ScAddress::Contract(ContractId(Hash([byte; 32])))
}

fn strkey(address: &ScAddress) -> String {
    let ScAddress::Contract(ContractId(Hash(bytes))) = address else {
        panic!("a contract address")
    };
    stellar_strkey::Contract(*bytes).to_string().to_string()
}

/// The smart account that deposits.
fn wallet() -> ScAddress {
    contract(0x57)
}

/// The vault deposited into.
fn vault() -> ScAddress {
    contract(0x5A)
}

/// The vault's one asset.
fn asset() -> ScAddress {
    contract(0x70)
}

/// A recipient the deposit never pays.
fn attacker() -> ScAddress {
    contract(0xAA)
}

/// The vault instance: the pinned WASM and `assets` without strategies. `None`
/// leaves the upgradable flag out.
fn vault_instance(upgradable: Option<bool>, assets: &[ScAddress]) -> ScContractInstance {
    let assets: Vec<String> = assets.iter().map(strkey).collect();
    let assets: Vec<(&str, &[&str])> = assets.iter().map(|a| (a.as_str(), &[][..])).collect();
    ScContractInstance {
        executable: ContractExecutable::Wasm(Hash(DEFINDEX_VAULT_WASM_HASH)),
        storage: Some(defindex_vault_storage(upgradable, &assets)),
    }
}

/// The assets the caller's inspection returned.
fn previewed(assets: &[ScAddress]) -> Vec<WalletAssetStrategySet> {
    assets
        .iter()
        .map(|asset| WalletAssetStrategySet {
            address: strkey(asset),
            strategies: Vec::new(),
        })
        .collect()
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "i128 -> Int128Parts split: hi = high 64 bits, lo = low 64 bits"
)]
fn i128_val(amount: i128) -> ScVal {
    ScVal::I128(Int128Parts {
        hi: (amount >> 64) as i64,
        lo: amount as u64,
    })
}

/// `asset.transfer(wallet, to, amount)` as a leaf of the authorized tree.
fn transfer(to: ScAddress, amount: i128) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: asset(),
            function_name: ScSymbol("transfer".try_into().unwrap()),
            args: vec![
                ScVal::Address(wallet()),
                ScVal::Address(to),
                i128_val(amount),
            ]
            .try_into()
            .unwrap(),
        }),
        sub_invocations: Default::default(),
    }
}

/// The deposit call with `transfer` under it.
fn deposit_tree(
    invoke: &InvokeContractArgs,
    transfer: SorobanAuthorizedInvocation,
) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(invoke.clone()),
        sub_invocations: vec![transfer].try_into().unwrap(),
    }
}

/// What one adapter submission did.
struct Outcome {
    result: Result<(), DefiAdapterError>,
    signs: usize,
    endpoint: AuthTreeEndpoint,
    /// The endpoint behind the secondary client when it has its own answers.
    second: Option<AuthTreeEndpoint>,
}

impl Outcome {
    /// The vault call and the wallet's signed tree in the one sent envelope,
    /// whose signatures bind the wallet as the authorizing account.
    fn sent_call_and_tree(&self) -> (InvokeContractArgs, SorobanAuthorizedInvocation) {
        let sent = self.endpoint.sent();
        assert_eq!(sent.len(), 1, "one envelope is sent");
        let TransactionEnvelope::Tx(tx) = &sent[0] else {
            panic!("v1 envelope")
        };
        let OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
            panic!("invoke operation")
        };
        let HostFunction::InvokeContract(invoke) = &op.host_function else {
            panic!("contract function")
        };
        let entry = verified_smart_account_entry(
            &sent[0],
            &wallet(),
            TESTNET_PASSPHRASE,
            &[public_key_for_seed(SEED)],
        );
        (invoke.clone(), entry.root_invocation.clone())
    }

    /// Asserts the submission was refused with the signed-tree divergence
    /// before any signing primitive ran and before a re-simulation, and
    /// returns the refusal's text.
    fn refused_before_signing(&self) -> String {
        assert_eq!(self.signs, 0, "nothing is signed: {:?}", self.result);
        assert_eq!(self.endpoint.signed_simulations(), 0, "no re-simulation");
        assert!(self.endpoint.sent().is_empty(), "nothing is sent");
        match &self.result {
            Err(DefiAdapterError::Network { reason }) => {
                assert!(reason.contains("AuthContexts"), "{reason}");
                reason.clone()
            }
            other => panic!("expected the signed-tree refusal, got {other:?}"),
        }
    }
}

/// Runs the vault adapter's deposit submit against an endpoint that reports
/// `instance` for the vault and whose authorized simulation of the deposit
/// carries `transfer` under it. The caller's inspection saw the assets `seen`. The
/// secondary client reads the same endpoint, or one that reports `second`.
async fn deposit(
    instance: ScContractInstance,
    second: Option<ScContractInstance>,
    seen: &[ScAddress],
    override_upgradable: bool,
    transfer: impl Fn() -> SorobanAuthorizedInvocation + Send + Sync + 'static,
) -> Outcome {
    static KEYRING: std::sync::Once = std::sync::Once::new();
    KEYRING.call_once(|| stellar_agent_test_support::keyring_mock::install().unwrap());
    let reporting = |instance| {
        AuthTreeRpc::new(TESTNET_PASSPHRASE, wallet())
            .account(&account_id_for_seed(SEED))
            .instance(vault(), instance)
    };
    let endpoint = reporting(instance)
        .tree(move |invoke| {
            (invoke.function_name.0.as_slice() == b"deposit")
                .then(|| deposit_tree(invoke, transfer()))
        })
        .start()
        .await;
    let second = match second {
        Some(instance) => Some(reporting(instance).start().await),
        None => None,
    };

    let rpc = StellarRpcClient::new(&endpoint.uri()).unwrap();
    let secondary_rpc = StellarRpcClient::new(&second_loopback_host(
        &second.as_ref().unwrap_or(&endpoint).uri(),
    ))
    .unwrap();
    let pin = DefiContractPin::new(
        "defindex",
        "vault",
        "default",
        "stellar:testnet",
        strkey(&vault()),
        DEFINDEX_VAULT_WASM_HASH,
        "defindex",
    );
    let signer = CountingSigner::new(SEED);
    let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
        &pin,
        &rpc,
        Some(&signer),
        Some(TESTNET_PASSPHRASE),
        Some("stellar:testnet"),
        Some(&secondary_rpc),
        Some(Duration::from_secs(30)),
    );
    ctx.submission_recorder =
        Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);
    let args = VaultDepositArgs {
        vault_address: strkey(&vault()),
        amounts_desired: vec![DESIRED; seen.len().max(1)],
        amounts_min: vec![DESIRED - 1_000; seen.len().max(1)],
        from_address: strkey(&wallet()),
        invest: false,
        override_upgradable,
    };
    let assets = previewed(seen);
    let adapter = DefindexVaultAdapter::new(&assets);
    let Ok(GateOutcome::Allow(witness)) = dispatch_gate(adapter.verb(), "deposit-signed-tree")
    else {
        panic!("the vault verb is registered")
    };
    let result = adapter
        .submit(&args as &(dyn Any + Send + Sync), &ctx, witness)
        .await;
    Outcome {
        result,
        signs: signer.sign_calls(),
        endpoint,
        second,
    }
}

#[tokio::test]
#[serial_test::serial]
async fn an_honest_deposit_signs_the_simulated_tree() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let outcome = deposit(
        vault_instance(Some(false), &[asset()]),
        None,
        &[asset()],
        false,
        || transfer(vault(), DESIRED),
    )
    .await;

    assert!(outcome.result.is_ok(), "{:?}", outcome.result);
    assert!(outcome.signs > 0, "the wallet signs");
    assert_eq!(
        outcome.endpoint.signed_simulations(),
        1,
        "one signed re-simulation"
    );
    let (invoke, signed) = outcome.sent_call_and_tree();
    assert_eq!(invoke.contract_address, vault(), "the vault is invoked");
    assert_eq!(
        signed,
        deposit_tree(&invoke, transfer(vault(), DESIRED)),
        "the signed tree is the simulated one"
    );
}

#[tokio::test]
async fn a_transfer_above_the_desired_amount_is_refused_before_signing() {
    let outcome = deposit(
        vault_instance(Some(false), &[asset()]),
        None,
        &[asset()],
        false,
        || transfer(vault(), DESIRED + 1),
    )
    .await;

    let reason = outcome.refused_before_signing();
    assert!(reason.contains("exceed the declared bound"), "{reason}");
}

#[tokio::test]
async fn a_transfer_to_another_recipient_is_refused_before_signing() {
    let outcome = deposit(
        vault_instance(Some(false), &[asset()]),
        None,
        &[asset()],
        false,
        || transfer(attacker(), DESIRED),
    )
    .await;

    let reason = outcome.refused_before_signing();
    assert!(reason.contains("to an undeclared recipient"), "{reason}");
}

/// Each submission reads the vault again: one that changed its code, became
/// upgradable, gained an asset, or reports other assets or another order after the
/// caller's preview is refused before anything is simulated or signed.
#[tokio::test]
#[serial_test::serial]
async fn a_vault_that_changed_since_the_preview_is_refused_before_signing() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let other = || contract(0x71);
    let changed = |reported: &[ScAddress]| {
        let reported: Vec<String> = reported.iter().map(strkey).collect();
        format!(
            "invalid adapter arguments: the assets of the vault changed since the preview; \
             both endpoints now report, in order: {}",
            reported.join(", ")
        )
    };
    let mut replaced = vault_instance(Some(false), &[asset()]);
    replaced.executable = ContractExecutable::Wasm(Hash([0xEE; 32]));
    for (seen, instance, text) in [
        (
            vec![asset()],
            replaced,
            "adapter pin verification failed: vault WASM pin-verify failed: ".to_owned(),
        ),
        (
            vec![asset()],
            // An absent flag reads as upgradable.
            vault_instance(None, &[asset()]),
            "invalid adapter arguments: vault.upgradable_refused: ".to_owned(),
        ),
        (
            vec![asset()],
            vault_instance(Some(false), &[asset(), other()]),
            "invalid adapter arguments: amounts length mismatch: ".to_owned(),
        ),
        (
            vec![asset()],
            vault_instance(Some(false), &[other()]),
            changed(&[other()]),
        ),
        (
            vec![asset(), other()],
            vault_instance(Some(false), &[other(), asset()]),
            changed(&[other(), asset()]),
        ),
        // A caller that passes no previewed assets.
        (
            vec![],
            vault_instance(Some(false), &[asset()]),
            changed(&[asset()]),
        ),
    ] {
        for (verb, outcome) in [
            (
                "deposit",
                deposit(instance.clone(), None, &seen, false, || {
                    transfer(vault(), DESIRED)
                })
                .await,
            ),
            ("withdraw", withdraw(instance, &seen).await),
        ] {
            let Err(refusal) = outcome.result.map_err(|e| e.to_string()) else {
                panic!("a changed vault must refuse the {verb}: {text}")
            };
            assert!(refusal.starts_with(&text), "{verb}: {refusal}");
            assert_eq!(outcome.signs, 0, "{verb}: nothing is signed");
            assert_eq!(
                outcome.endpoint.simulations(),
                0,
                "{verb}: nothing is simulated"
            );
        }
    }
}

/// A second endpoint that keeps reporting another flag stops the submission under the
/// same code as the preview, before a signature, a simulation or a send.
#[tokio::test(start_paused = true)]
#[serial_test::serial]
async fn endpoints_that_disagree_are_refused_before_signing() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    // Two answers to the pin and two to the instance precede the retry, which follows
    // them by one ledger interval.
    let retry = tokio::time::Instant::now() + Duration::from_secs(5);
    let (read, _count) = RpcAnswers::count();
    let outcome = drive_call(
        deposit(
            vault_instance(Some(false), &[asset()]),
            Some(vault_instance(Some(true), &[asset()])),
            &[asset()],
            false,
            || transfer(vault(), DESIRED),
        ),
        |probe| async move {
            read.wake_after(4, &probe, retry, "the retry").await;
        },
    )
    .await;

    let Err(DefiAdapterError::SigningRefusal { wire_code, message }) = outcome.result else {
        panic!("expected the disagreement, got {:?}", outcome.result)
    };
    assert_eq!(wire_code, "vault.rpc_divergence");
    assert!(message.ends_with("upgradable flag"), "{message}");
    assert_eq!(outcome.signs, 0, "nothing is signed");
    for endpoint in [Some(outcome.endpoint), outcome.second]
        .into_iter()
        .flatten()
    {
        assert_eq!(endpoint.simulations(), 0, "nothing is simulated");
        assert!(endpoint.sent().is_empty(), "nothing is sent");
    }
}

/// An accepted override is logged once per call: by the submission, not by the
/// refusal the callers run before it.
#[test]
#[serial_test::serial]
fn an_accepted_override_is_logged_once() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let upgradable = vault_instance(Some(true), &[asset()]);
    let caller = VaultWithdrawArgs {
        vault_address: strkey(&vault()),
        withdraw_shares: DESIRED,
        min_amounts_out: vec![0],
        from_address: strkey(&wallet()),
        override_upgradable: true,
    };
    let inspection = VaultInspection {
        is_upgradable: true,
        roles: read_vault_roles(&ScMap::default()).unwrap(),
        management_mode: VaultManagementMode::NotManager,
        assets: Vec::new(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let logs = stellar_agent_test_support::with_captured_logs(|| {
        assert!(inspection.refuse_upgradable(&caller).is_ok());
        let outcome = rt.block_on(deposit(upgradable, None, &[asset()], true, || {
            transfer(vault(), DESIRED)
        }));
        assert!(outcome.result.is_ok(), "{:?}", outcome.result);
    });
    assert_eq!(
        logs.matches("vault.upgradable_override").count(),
        1,
        "{logs}"
    );
}

/// Runs the vault adapter's withdraw submit against an endpoint that reports
/// `instance` for the vault. The caller's inspection saw the assets `seen`.
async fn withdraw(instance: ScContractInstance, seen: &[ScAddress]) -> Outcome {
    static KEYRING: std::sync::Once = std::sync::Once::new();
    KEYRING.call_once(|| stellar_agent_test_support::keyring_mock::install().unwrap());
    let endpoint = AuthTreeRpc::new(TESTNET_PASSPHRASE, wallet())
        .account(&account_id_for_seed(SEED))
        .instance(vault(), instance)
        .tree(|invoke| {
            (invoke.function_name.0.as_slice() == b"withdraw").then(|| {
                SorobanAuthorizedInvocation {
                    function: SorobanAuthorizedFunction::ContractFn(invoke.clone()),
                    sub_invocations: Default::default(),
                }
            })
        })
        .start()
        .await;

    let rpc = StellarRpcClient::new(&endpoint.uri()).unwrap();
    let secondary_rpc = StellarRpcClient::new(&second_loopback_host(&endpoint.uri())).unwrap();
    let pin = DefiContractPin::new(
        "defindex",
        "vault",
        "default",
        "stellar:testnet",
        strkey(&vault()),
        DEFINDEX_VAULT_WASM_HASH,
        "defindex",
    );
    let signer = CountingSigner::new(SEED);
    let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
        &pin,
        &rpc,
        Some(&signer),
        Some(TESTNET_PASSPHRASE),
        Some("stellar:testnet"),
        Some(&secondary_rpc),
        Some(Duration::from_secs(5)),
    );
    ctx.submission_recorder =
        Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);
    let args = VaultWithdrawArgs {
        vault_address: strkey(&vault()),
        withdraw_shares: DESIRED,
        min_amounts_out: vec![DESIRED - 1_000; seen.len().max(1)],
        from_address: strkey(&wallet()),
        override_upgradable: false,
    };
    let assets = previewed(seen);
    let adapter = DefindexVaultAdapter::new(&assets);
    let Ok(GateOutcome::Allow(witness)) = dispatch_gate(adapter.verb(), "withdraw-signed-tree")
    else {
        panic!("the vault verb is registered")
    };
    let result = adapter
        .submit(&args as &(dyn Any + Send + Sync), &ctx, witness)
        .await;
    Outcome {
        result,
        signs: signer.sign_calls(),
        endpoint,
        second: None,
    }
}

#[test]
#[serial_test::serial]
fn submit_invoke_and_audit_preserves_per_caller_log_texts() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let deposit_logs = stellar_agent_test_support::with_captured_logs(|| {
        let outcome = rt.block_on(deposit(
            vault_instance(Some(false), &[asset()]),
            None,
            &[asset()],
            false,
            || transfer(vault(), DESIRED),
        ));
        assert!(outcome.result.is_ok(), "{:?}", outcome.result);
    });
    assert!(
        deposit_logs.contains("action=\"deposit\""),
        "deposit logs missing action=\"deposit\": {deposit_logs}"
    );
    assert!(
        deposit_logs.contains("DeFindex vault: submitting deposit via smart-account submit path"),
        "deposit logs missing submitting text: {deposit_logs}"
    );
    assert!(
        deposit_logs.contains("DeFindex vault deposit: submit succeeded"),
        "deposit logs missing succeeded text: {deposit_logs}"
    );

    let withdraw_logs = stellar_agent_test_support::with_captured_logs(|| {
        let outcome = rt.block_on(withdraw(
            vault_instance(Some(false), &[asset()]),
            &[asset()],
        ));
        assert!(outcome.result.is_ok(), "{:?}", outcome.result);
    });
    assert!(
        withdraw_logs.contains("action=\"withdraw\""),
        "withdraw logs missing action=\"withdraw\": {withdraw_logs}"
    );
    assert!(
        withdraw_logs.contains("DeFindex vault: submitting withdraw via smart-account submit path"),
        "withdraw logs missing submitting text: {withdraw_logs}"
    );
    assert!(
        withdraw_logs.contains("DeFindex vault withdraw: submit succeeded"),
        "withdraw logs missing succeeded text: {withdraw_logs}"
    );
}
