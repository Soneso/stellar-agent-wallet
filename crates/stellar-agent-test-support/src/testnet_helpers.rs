//! Set-up steps for acceptance tests on the live testnet: new funded accounts,
//! deployed contracts, and their transactions.
//!
//! The wallet's crates use this crate in their own tests, so it cannot depend on
//! them. A caller passes the wallet's functions as closures: `fetch_sequence`
//! returns the current sequence number of an account, `sign_envelope` signs
//! base64 XDR with a seed, and `submit_signed_xdr` submits it and waits until it
//! is confirmed.
//!
//! The helpers write their progress to stderr, with addresses and hashes
//! shortened.

#![allow(
    clippy::print_stderr,
    reason = "live acceptance helpers intentionally report redacted progress to stderr"
)]

use std::{error::Error, fmt, future::Future, time::Duration};

use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore as _};
use sha2::{Digest as _, Sha256};
use stellar_baselib::{
    account::{Account as BaselibAccount, AccountBehavior},
    asset::{Asset as BaselibAsset, AssetBehavior},
    claimant::{Claimant, ClaimantBehavior},
    operation::Operation as BaselibOperation,
    transaction::{Transaction, TransactionBehavior},
    transaction_builder::{TransactionBuilder, TransactionBuilderBehavior},
    xdr::{
        AccountId, BytesM, ClaimPredicate, ContractExecutable, ContractId, ContractIdPreimage,
        ContractIdPreimageFromAddress, CreateContractArgsV2, Hash, HashIdPreimage,
        HashIdPreimageContractId, HashIdPreimageOperationId, HostFunction, InvokeContractArgs,
        InvokeHostFunctionOp, LedgerKey, LedgerKeyContractCode, Limits, Operation, OperationBody,
        PublicKey, ScAddress, ScBytes, ScSymbol, ScVal, SequenceNumber, SorobanAuthorizationEntry,
        SorobanCredentials, SorobanTransactionData, Uint256, VecM, WriteXdr,
    },
};
use stellar_rpc_client::Client;
use zeroize::Zeroizing;

use crate::signed_auth::verified_smart_account_entry;

const BASE_FEE: u32 = 100;

/// The number of attempts of [`retry_rpc!`](crate::retry_rpc).
pub const RETRY_RPC_ATTEMPTS: u32 = 3;

/// The pause between two attempts of [`retry_rpc!`](crate::retry_rpc), in
/// milliseconds.
pub const RETRY_RPC_BACKOFF_MS: u64 = 2_000;

/// A failure of a helper, as text.
#[derive(Debug)]
pub struct TestnetHelperError {
    message: String,
}

impl TestnetHelperError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for TestnetHelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for TestnetHelperError {}

/// The result of a helper.
pub type TestnetHelperResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// What [`deploy_funded_smart_account`] passes to the caller's deployment.
pub struct DeploySmartAccountRequest<S> {
    /// The name of an environment variable for the deployer's key, as the caller
    /// chose it.
    pub keypair_var_name: String,
    /// The `G...` address of the smart account's first signer.
    pub initial_signer: String,
    /// The `G...` address of the funded account that deploys and pays.
    pub deployer_g_strkey: String,
    /// The signer of that account.
    pub deployer_signer: S,
    /// A random salt, which makes the contract address new.
    pub salt: [u8; 32],
    /// The network passphrase.
    pub network_passphrase: String,
    /// The RPC endpoint.
    pub rpc_url: String,
    /// The time limit of the deployment.
    pub timeout: Duration,
    /// The highest fee per operation, in stroops.
    pub fee_per_op_stroops: u32,
}

/// What the caller's deployment returns to [`deploy_funded_smart_account`].
pub struct DeploySmartAccountOutcome {
    /// The `C...` address of the smart account.
    pub smart_account: String,
    /// The hash of the deployment transaction, if there is one.
    pub tx_hash: Option<String>,
}

/// A new smart account and its first signer.
pub struct DeployedSmartAccount<S> {
    /// The `C...` address of the smart account.
    pub wallet_c: String,
    /// The `G...` address of the signer. This account is funded too.
    pub signer_g_strkey: String,
    /// The signer.
    pub signer: S,
    /// The hash of the deployment transaction, if there is one.
    pub deploy_tx_hash: Option<String>,
}

/// Shortens an address to its first and last five characters.
#[must_use]
pub fn redact_strkey(s: &str) -> String {
    if s.len() > 10 {
        format!("{}...{}", &s[..5], &s[s.len() - 5..])
    } else {
        "[short]".to_owned()
    }
}

/// Shortens a transaction hash to its first and last eight characters.
#[must_use]
pub fn redact_hash(h: &str) -> String {
    if h.len() > 16 {
        format!("{}...{}", &h[..8], &h[h.len() - 8..])
    } else {
        "[short]".to_owned()
    }
}

/// Evaluates an async expression up to three times, until it returns `Ok`.
///
/// Each attempt evaluates the whole expression again, so it has to be safe to
/// repeat. Every kind of error is retried and printed to stderr in its `Debug`
/// form, so the error must not contain a secret.
#[macro_export]
macro_rules! retry_rpc {
    ($expr:expr) => {{
        let mut attempt = 0u32;
        loop {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(
                    $crate::testnet_helpers::RETRY_RPC_BACKOFF_MS,
                ))
                .await;
            }
            match $expr.await {
                Ok(v) => break Ok(v),
                Err(e) => {
                    eprintln!(
                        "RPC attempt {}/{}: {:?}",
                        attempt + 1,
                        $crate::testnet_helpers::RETRY_RPC_ATTEMPTS,
                        e
                    );
                    if attempt + 1 == $crate::testnet_helpers::RETRY_RPC_ATTEMPTS {
                        break Err(e);
                    }
                    attempt += 1;
                }
            }
        }
    }};
}

/// Deploys a smart account with a new signer.
///
/// Friendbot funds two new accounts for it: the signer and the deployer. Both
/// seeds come from the random number generator of the system.
///
/// # Errors
///
/// Returns an error when an account does not become visible on the RPC endpoint or
/// when `deploy` fails.
pub async fn deploy_funded_smart_account<S, M, D, Fut>(
    log_prefix: &str,
    keypair_var_name: &str,
    rpc_url: &str,
    network_passphrase: &str,
    friendbot_url: &str,
    make_signer: M,
    deploy: D,
) -> TestnetHelperResult<DeployedSmartAccount<S>>
where
    S: Send + 'static,
    M: Fn(Zeroizing<[u8; 32]>) -> S,
    D: FnOnce(DeploySmartAccountRequest<S>) -> Fut,
    Fut: Future<Output = TestnetHelperResult<DeploySmartAccountOutcome>>,
{
    eprintln!("{log_prefix} Step 1: generating fresh ed25519 signer");
    let mut signer_key_seed = Zeroizing::new([0u8; 32]);
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut *signer_key_seed);
    let signing_key = SigningKey::from_bytes(&signer_key_seed);
    let verifying_key = signing_key.verifying_key();
    let signer_g_strkey = format!(
        "{}",
        stellar_strkey::ed25519::PublicKey(verifying_key.to_bytes())
    );
    let signer_seed: Zeroizing<[u8; 32]> = Zeroizing::new(signing_key.to_bytes());
    let signer = make_signer(signer_seed);
    eprintln!(
        "{log_prefix} fresh signer: {}",
        redact_strkey(&signer_g_strkey)
    );

    fund_with_friendbot(friendbot_url, rpc_url, &signer_g_strkey, "signer G-account").await?;
    eprintln!(
        "{log_prefix} signer G-account funded: {}",
        redact_strkey(&signer_g_strkey)
    );

    eprintln!("{log_prefix} Step 2: deploying fresh smart-account");
    let mut deployer_key_seed = Zeroizing::new([0u8; 32]);
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut *deployer_key_seed);
    let deployer_sk = SigningKey::from_bytes(&deployer_key_seed);
    let deployer_vk = deployer_sk.verifying_key();
    let deployer_g_strkey = format!(
        "{}",
        stellar_strkey::ed25519::PublicKey(deployer_vk.to_bytes())
    );
    let deployer_seed: Zeroizing<[u8; 32]> = Zeroizing::new(deployer_sk.to_bytes());
    let deployer_signer = make_signer(deployer_seed);

    fund_with_friendbot(friendbot_url, rpc_url, &deployer_g_strkey, "deployer").await?;
    eprintln!(
        "{log_prefix} deployer funded: {}",
        redact_strkey(&deployer_g_strkey)
    );

    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);

    let deploy_result = deploy(DeploySmartAccountRequest {
        keypair_var_name: keypair_var_name.to_owned(),
        initial_signer: signer_g_strkey.clone(),
        deployer_g_strkey,
        deployer_signer,
        salt,
        network_passphrase: network_passphrase.to_owned(),
        rpc_url: rpc_url.to_owned(),
        timeout: Duration::from_secs(120),
        fee_per_op_stroops: 1_000_000,
    })
    .await?;

    eprintln!(
        "{log_prefix} smart-account deployed: {}",
        redact_strkey(&deploy_result.smart_account)
    );
    if let Some(ref tx) = deploy_result.tx_hash {
        eprintln!("{log_prefix} deploy tx: {}", redact_hash(tx));
    }

    Ok(DeployedSmartAccount {
        wallet_c: deploy_result.smart_account,
        signer_g_strkey,
        signer,
        deploy_tx_hash: deploy_result.tx_hash,
    })
}

/// Sends an amount of native XLM to a contract from a new account that Friendbot
/// funded.
///
/// `sac_contract` is the asset contract of XLM, and `amount` is in stroops.
///
/// `submit_signed_xdr` gets the same envelope up to three times when it fails. It
/// has to accept a repeat of a transaction that the network took the first time.
///
/// # Errors
///
/// Returns an error when the account does not become visible, or when a
/// simulation, the signature, or the submission fails.
#[allow(
    clippy::too_many_arguments,
    reason = "acceptance helper keeps test-specific network hooks explicit at call sites"
)]
pub async fn fund_sac_balance<R, B, BE, F, FFut, S, SFut, Sub, SubFut>(
    log_prefix: &str,
    rpc_url: &str,
    network_passphrase: &str,
    friendbot_url: &str,
    sac_contract: &str,
    to_c_address: &str,
    amount: i128,
    build_sac_transfer_invoke: B,
    fetch_sequence: F,
    sign_envelope: S,
    submit_signed_xdr: Sub,
) -> TestnetHelperResult<R>
where
    B: FnOnce(&str, &str, &str, i128) -> Result<InvokeContractArgs, BE>,
    BE: Error + Send + Sync + 'static,
    F: Fn(&str) -> FFut,
    FFut: Future<Output = TestnetHelperResult<i64>>,
    S: FnOnce(String, Zeroizing<[u8; 32]>, &str) -> SFut,
    SFut: Future<Output = TestnetHelperResult<String>>,
    Sub: Fn(String) -> SubFut,
    SubFut: Future<Output = TestnetHelperResult<R>>,
{
    eprintln!("{log_prefix} funding smart-account with SAC balance");

    let mut funder_key_seed = Zeroizing::new([0u8; 32]);
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut *funder_key_seed);
    let funder_sk = SigningKey::from_bytes(&funder_key_seed);
    let funder_vk = funder_sk.verifying_key();
    let funder_g = format!(
        "{}",
        stellar_strkey::ed25519::PublicKey(funder_vk.to_bytes())
    );
    let funder_seed: Zeroizing<[u8; 32]> = Zeroizing::new(funder_sk.to_bytes());

    fund_with_friendbot(friendbot_url, rpc_url, &funder_g, "funder G-account").await?;
    eprintln!(
        "{log_prefix} funder G-account funded: {}",
        redact_strkey(&funder_g)
    );

    let sac_invoke_args = build_sac_transfer_invoke(sac_contract, &funder_g, to_c_address, amount)?;

    // `Client::new` sets a time limit of 30 seconds.
    let client = Client::new(rpc_url).map_err(|e| TestnetHelperError::new(e.to_string()))?;

    let op_no_auth = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(sac_invoke_args.clone()),
            auth: VecM::default(),
        }),
    };

    let source_sequence = retry_rpc!(fetch_sequence(&funder_g))?;
    let mut source_acct = BaselibAccount::new(&funder_g, &source_sequence.to_string())
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;

    let mut tx_builder = TransactionBuilder::new(&mut source_acct, network_passphrase, None);
    tx_builder.fee(BASE_FEE);
    tx_builder.add_operation(op_no_auth);
    let tx_for_simulate = tx_builder.build_for_simulation();

    let sim_envelope = tx_for_simulate
        .to_envelope()
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let sim_resp = retry_rpc!(client.simulate_transaction_envelope(&sim_envelope, None))
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;

    if let Some(err) = sim_resp.error {
        return Err(Box::new(TestnetHelperError::new(format!(
            "SAC transfer simulate returned error: {err}"
        ))));
    }
    // The client reports 0 when the endpoint sent no fee.
    if sim_resp.min_resource_fee == 0 {
        return Err(Box::new(TestnetHelperError::new(
            "SAC transfer first simulate did not return min_resource_fee",
        )));
    }

    let sim_results = sim_resp
        .results()
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let first_result = sim_results
        .into_iter()
        .next()
        .ok_or_else(|| TestnetHelperError::new("SAC transfer simulate result missing"))?;

    let auth_entries = first_result.auth;
    let has_address_creds = auth_entries
        .iter()
        .any(|e| matches!(&e.credentials, SorobanCredentials::Address(_)));
    if has_address_creds {
        return Err(Box::new(TestnetHelperError::new(
            "unexpected Address-credentialled auth entries in G-key SAC transfer simulate",
        )));
    }

    let source_account_vecm: VecM<SorobanAuthorizationEntry> = auth_entries
        .clone()
        .try_into()
        .map_err(|_| TestnetHelperError::new("auth entries VecM construction failed"))?;

    let resim_op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(sac_invoke_args.clone()),
            auth: source_account_vecm.clone(),
        }),
    };

    let source_sequence2 = retry_rpc!(fetch_sequence(&funder_g))?;
    let mut source_acct2 = BaselibAccount::new(&funder_g, &source_sequence2.to_string())
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;

    let mut resim_builder = TransactionBuilder::new(&mut source_acct2, network_passphrase, None);
    resim_builder.fee(BASE_FEE);
    resim_builder.add_operation(resim_op);
    let resim_tx = resim_builder.build_for_simulation();

    let resim_envelope = resim_tx
        .to_envelope()
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let resim_resp = retry_rpc!(client.simulate_transaction_envelope(&resim_envelope, None))
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;

    if let Some(err) = resim_resp.error {
        return Err(Box::new(TestnetHelperError::new(format!(
            "SAC transfer re-simulate returned error: {err}"
        ))));
    }

    let resource_fee = u32::try_from(resim_resp.min_resource_fee).map_err(|_| {
        TestnetHelperError::new(format!(
            "min_resource_fee {} overflows u32",
            resim_resp.min_resource_fee
        ))
    })?;

    let transaction_data = resim_resp
        .transaction_data()
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;

    let final_op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(sac_invoke_args),
            auth: source_account_vecm,
        }),
    };

    let source_sequence3 = retry_rpc!(fetch_sequence(&funder_g))?;
    let mut source_acct3 = BaselibAccount::new(&funder_g, &source_sequence3.to_string())
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;

    let mut final_builder = TransactionBuilder::new(&mut source_acct3, network_passphrase, None);
    final_builder.fee(BASE_FEE.saturating_add(resource_fee));
    final_builder.add_operation(final_op);
    let mut final_tx = final_builder.build_for_simulation();

    final_tx.soroban_data = Some(transaction_data);

    let final_envelope = final_tx
        .to_envelope()
        .map_err(|e| TestnetHelperError::new(format!("SAC transfer envelope build failed: {e}")))?;

    let unsigned_xdr = final_envelope
        .to_xdr_base64(Limits::none())
        .map_err(|e| TestnetHelperError::new(format!("envelope XDR base64 encode failed: {e}")))?;
    let signed_xdr = sign_envelope(unsigned_xdr, funder_seed, network_passphrase).await?;

    let result = retry_rpc!(submit_signed_xdr(signed_xdr.clone()))?;
    eprintln!("{log_prefix} SAC funding confirmed on-chain");

    Ok(result)
}

/// Creates a claimable balance of native XLM for one claimant and returns its ID.
///
/// The wallet itself can only claim a balance, so the transaction is built here.
/// `None` for `predicate` lets the claimant claim at any time. The ID has 72 hex
/// characters: eight zeros for the type, then the hash of CAP-23. It is computed
/// here and not read from the network.
///
/// # Errors
///
/// Returns an error when the sequence number cannot be fetched, or when the
/// transaction cannot be built, signed, or submitted.
#[allow(
    clippy::too_many_arguments,
    reason = "acceptance helper keeps test-specific network hooks explicit at call sites"
)]
pub async fn create_claimable_balance<F, FFut, S, SFut, Sub, SubFut>(
    creator_g: &str,
    creator_seed: &Zeroizing<[u8; 32]>,
    claimant_g: &str,
    amount_stroops: i64,
    predicate: Option<ClaimPredicate>,
    network_passphrase: &str,
    fee_per_op_stroops: u32,
    fetch_sequence: F,
    sign_envelope: S,
    submit_signed_xdr: Sub,
) -> TestnetHelperResult<String>
where
    F: Fn(&str) -> FFut,
    FFut: Future<Output = TestnetHelperResult<i64>>,
    S: FnOnce(String, Zeroizing<[u8; 32]>, &str) -> SFut,
    SFut: Future<Output = TestnetHelperResult<String>>,
    Sub: FnOnce(String) -> SubFut,
    SubFut: Future<Output = TestnetHelperResult<()>>,
{
    let creator_sequence = fetch_sequence(creator_g).await?;

    let seq_str = creator_sequence.to_string();
    let mut account = BaselibAccount::new(creator_g, &seq_str)
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let mut tx_builder = TransactionBuilder::new(&mut account, network_passphrase, None);
    tx_builder.fee(fee_per_op_stroops);

    let claimant = Claimant::new(Some(claimant_g), predicate)
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let op = BaselibOperation::new()
        .create_claimable_balance(&BaselibAsset::native(), amount_stroops, vec![claimant])
        .map_err(|e| TestnetHelperError::new(format!("{e:?}")))?;
    tx_builder.add_operation(op);

    let tx: Transaction = tx_builder.build();
    let envelope = tx
        .to_envelope()
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let unsigned_b64 = envelope
        .to_xdr_base64(Limits::none())
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;

    let creator_seed_owned = Zeroizing::new(**creator_seed);
    let signed_b64 = sign_envelope(unsigned_b64, creator_seed_owned, network_passphrase).await?;

    submit_signed_xdr(signed_b64).await?;

    // CAP-23 derives the ID from the source account, the sequence number of the
    // transaction, and the index of the operation. The builder uses the fetched
    // sequence number plus one.
    let creator_pubkey = stellar_strkey::ed25519::PublicKey::from_string(creator_g)
        .map_err(|e| TestnetHelperError::new(e.to_string()))?
        .0;
    let creator_account_id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(creator_pubkey)));
    let tx_seq_num = creator_sequence.saturating_add(1);
    let preimage = HashIdPreimage::OpId(HashIdPreimageOperationId {
        source_account: creator_account_id,
        seq_num: SequenceNumber(tx_seq_num),
        op_num: 0,
    });
    let preimage_xdr = preimage
        .to_xdr(Limits::none())
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let balance_hash: [u8; 32] = Sha256::digest(&preimage_xdr).into();
    Ok(format!(
        "00000000{}",
        balance_hash
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}

/// The outcome of [`invoke_as_source_account`].
pub struct SourceAccountInvocation<R> {
    /// The return value from the simulation, not from the confirmed transaction.
    pub return_value: ScVal,
    /// What the caller's submission returned.
    pub submission: R,
    /// The footprint and resources from the simulation, which the submitted
    /// transaction carries unchanged.
    pub transaction_data: SorobanTransactionData,
}

/// The outcome of [`upload_and_create_contract`].
pub struct UploadedContract<R> {
    /// The `C...` address of the contract.
    pub contract: String,
    /// The SHA-256 digest of the WASM.
    pub wasm_hash: [u8; 32],
    /// What the submission of the upload returned, or `None` when the network
    /// already had the WASM.
    pub upload: Option<R>,
    /// What the submission of the creation returned.
    pub create: R,
}

/// Returns the `C...` address of the contract that `deployer` creates with
/// `salt`.
///
/// # Errors
///
/// Returns an error when `deployer` cannot be encoded.
pub fn derive_contract_address(
    deployer: &ScAddress,
    salt: &[u8; 32],
    network_passphrase: &str,
) -> TestnetHelperResult<String> {
    let network_id: [u8; 32] = Sha256::digest(network_passphrase.as_bytes()).into();
    let preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: Hash(network_id),
        contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
            address: deployer.clone(),
            salt: Uint256(*salt),
        }),
    });
    let preimage_xdr = preimage
        .to_xdr(Limits::none())
        .map_err(|e| TestnetHelperError::new(format!("contract-id preimage encode: {e}")))?;
    let contract_id: [u8; 32] = Sha256::digest(&preimage_xdr).into();
    Ok(format!("{}", stellar_strkey::Contract(contract_id)))
}

/// Asserts that a confirmed transaction authorized a smart account in the
/// `AddressV2` form.
///
/// It fetches the transaction, checks that the returned envelope has the hash
/// `tx_hash`, and applies [`verified_smart_account_entry`] for the `G...`
/// addresses `signers`.
///
/// # Panics
///
/// Panics if an address or the hash is not valid, if the endpoint returns no
/// successful transaction, or if an assertion fails.
#[allow(
    clippy::expect_used,
    reason = "a live acceptance assertion; the panic names the failed step"
)]
pub async fn assert_submitted_address_v2(
    rpc_url: &str,
    tx_hash: &str,
    smart_account: &str,
    signers: &[&str],
    network_passphrase: &str,
) {
    let requested: Hash = tx_hash.parse().expect("a hex transaction hash");
    let envelope = Client::new(rpc_url)
        .expect("RPC client")
        .get_transaction_polling(&requested, None)
        .await
        .expect("the transaction is confirmed")
        .envelope
        .expect("a confirmed transaction retains its envelope");
    let network_id = Sha256::digest(network_passphrase.as_bytes()).into();
    assert_eq!(
        Hash(envelope.hash(network_id).expect("the envelope hashes")),
        requested,
        "the endpoint returned another transaction"
    );
    let signer_keys: Vec<[u8; 32]> = signers
        .iter()
        .map(|signer| {
            stellar_strkey::ed25519::PublicKey::from_string(signer)
                .expect("an account strkey")
                .0
        })
        .collect();
    verified_smart_account_entry(
        &envelope,
        &contract_scaddress(smart_account).expect("a contract strkey"),
        network_passphrase,
        &signer_keys,
    );
}

/// Parses the `C...` address of a contract.
///
/// # Errors
///
/// Returns an error when `contract` is not such an address.
pub fn contract_scaddress(contract: &str) -> TestnetHelperResult<ScAddress> {
    let parsed = stellar_strkey::Contract::from_string(contract)
        .map_err(|e| TestnetHelperError::new(format!("invalid contract strkey: {e}")))?;
    Ok(ScAddress::Contract(ContractId(Hash(parsed.0))))
}

/// Parses the `G...` address of an account.
///
/// # Errors
///
/// Returns an error when `account` is not such an address.
pub fn account_scaddress(account: &str) -> TestnetHelperResult<ScAddress> {
    let parsed = stellar_strkey::ed25519::PublicKey::from_string(account)
        .map_err(|e| TestnetHelperError::new(format!("invalid account strkey: {e}")))?;
    Ok(ScAddress::Account(AccountId(
        PublicKey::PublicKeyTypeEd25519(Uint256(parsed.0)),
    )))
}

/// Calls a contract function that needs no authorization but that of the
/// transaction source.
///
/// It reaches functions that the wallet does not offer, such as those of a test
/// contract. A call that needs another authorization is refused before it is
/// signed.
///
/// # Errors
///
/// Returns an error when `contract` or `function_name` is not valid, or when the
/// simulation, the signature, or the submission fails. A simulation also counts
/// as failed when archived entries have to be restored first.
#[allow(
    clippy::too_many_arguments,
    reason = "acceptance helper keeps test-specific network hooks explicit at call sites"
)]
pub async fn invoke_as_source_account<F, FFut, S, SFut, Sub, SubFut, R>(
    rpc_url: &str,
    network_passphrase: &str,
    source_g: &str,
    source_seed: &Zeroizing<[u8; 32]>,
    contract: &str,
    function_name: &str,
    args: Vec<ScVal>,
    fetch_sequence: F,
    sign_envelope: S,
    submit_signed_xdr: Sub,
) -> TestnetHelperResult<SourceAccountInvocation<R>>
where
    F: Fn(&str) -> FFut,
    FFut: Future<Output = TestnetHelperResult<i64>>,
    S: FnOnce(String, Zeroizing<[u8; 32]>, &str) -> SFut,
    SFut: Future<Output = TestnetHelperResult<String>>,
    Sub: FnOnce(String) -> SubFut,
    SubFut: Future<Output = TestnetHelperResult<R>>,
{
    let function_name = ScSymbol::try_from(function_name)
        .map_err(|()| TestnetHelperError::new("function name is not a Soroban symbol"))?;
    let args: VecM<ScVal> = args
        .try_into()
        .map_err(|_| TestnetHelperError::new("invocation arguments exceed the XDR vector bound"))?;
    let host_function = HostFunction::InvokeContract(InvokeContractArgs {
        contract_address: contract_scaddress(contract)?,
        function_name,
        args,
    });
    submit_source_authorized(
        rpc_url,
        network_passphrase,
        source_g,
        source_seed,
        host_function,
        &fetch_sequence,
        sign_envelope,
        submit_signed_xdr,
    )
    .await
}

/// Uploads a WASM and creates a contract from it, paid and signed by
/// `deployer_g`.
///
/// It skips the upload when the network has a live entry for the WASM. The hash
/// and the address that the simulations return have to equal the values computed
/// here.
///
/// # Errors
///
/// Returns an error when a request, a simulation, a signature, or a submission
/// fails, or when the hash or the address differs. The upload can already be on
/// the network then, and also the contract.
#[allow(
    clippy::too_many_arguments,
    reason = "acceptance helper keeps test-specific network hooks explicit at call sites"
)]
pub async fn upload_and_create_contract<F, FFut, S, SFut, Sub, SubFut, R>(
    rpc_url: &str,
    network_passphrase: &str,
    deployer_g: &str,
    deployer_seed: &Zeroizing<[u8; 32]>,
    wasm: &[u8],
    salt: [u8; 32],
    constructor_args: Vec<ScVal>,
    fetch_sequence: F,
    sign_envelope: S,
    submit_signed_xdr: Sub,
) -> TestnetHelperResult<UploadedContract<R>>
where
    F: Fn(&str) -> FFut,
    FFut: Future<Output = TestnetHelperResult<i64>>,
    S: Fn(String, Zeroizing<[u8; 32]>, &str) -> SFut,
    SFut: Future<Output = TestnetHelperResult<String>>,
    Sub: Fn(String) -> SubFut,
    SubFut: Future<Output = TestnetHelperResult<R>>,
{
    let wasm_hash: [u8; 32] = Sha256::digest(wasm).into();
    let client = Client::new(rpc_url).map_err(|e| TestnetHelperError::new(e.to_string()))?;

    let code_key = LedgerKey::ContractCode(LedgerKeyContractCode {
        hash: Hash(wasm_hash),
    });
    let code_entries = retry_rpc!(client.get_ledger_entries(std::slice::from_ref(&code_key)))
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let latest_ledger = u32::try_from(code_entries.latest_ledger).map_err(|_| {
        TestnetHelperError::new(format!(
            "getLedgerEntries returned latest ledger {} outside the u32 range",
            code_entries.latest_ledger
        ))
    })?;
    let code_live = code_entries
        .entries
        .unwrap_or_default()
        .iter()
        .any(|entry| {
            entry
                .live_until_ledger_seq_ledger_seq
                .is_some_and(|live_until| live_until >= latest_ledger)
        });

    let upload = if code_live {
        None
    } else {
        let wasm_bytes: BytesM = wasm
            .to_vec()
            .try_into()
            .map_err(|_| TestnetHelperError::new("Wasm exceeds the XDR bytes bound"))?;
        let uploaded = submit_source_authorized(
            rpc_url,
            network_passphrase,
            deployer_g,
            deployer_seed,
            HostFunction::UploadContractWasm(wasm_bytes),
            &fetch_sequence,
            &sign_envelope,
            &submit_signed_xdr,
        )
        .await?;
        let expected_return =
            ScVal::Bytes(ScBytes(wasm_hash.to_vec().try_into().map_err(|_| {
                TestnetHelperError::new("hash exceeds the XDR bytes bound")
            })?));
        if uploaded.return_value != expected_return {
            return Err(Box::new(TestnetHelperError::new(
                "upload returned a hash other than the Wasm's SHA-256",
            )));
        }
        Some(uploaded.submission)
    };

    let deployer = account_scaddress(deployer_g)?;
    let expected_contract = derive_contract_address(&deployer, &salt, network_passphrase)?;
    let constructor_args: VecM<ScVal> = constructor_args
        .try_into()
        .map_err(|_| TestnetHelperError::new("constructor arguments exceed the XDR bound"))?;
    let created = submit_source_authorized(
        rpc_url,
        network_passphrase,
        deployer_g,
        deployer_seed,
        HostFunction::CreateContractV2(CreateContractArgsV2 {
            contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
                address: deployer,
                salt: Uint256(salt),
            }),
            executable: ContractExecutable::Wasm(Hash(wasm_hash)),
            constructor_args,
        }),
        &fetch_sequence,
        &sign_envelope,
        &submit_signed_xdr,
    )
    .await?;
    if created.return_value != ScVal::Address(contract_scaddress(&expected_contract)?) {
        return Err(Box::new(TestnetHelperError::new(
            "create returned an address other than the derived contract address",
        )));
    }

    Ok(UploadedContract {
        contract: expected_contract,
        wasm_hash,
        upload,
        create: created.submission,
    })
}

/// Simulates `host_function` from `source_g`, then signs and submits it once.
#[allow(
    clippy::too_many_arguments,
    reason = "shared body of the source-account helpers; the hooks stay explicit"
)]
async fn submit_source_authorized<F, FFut, S, SFut, Sub, SubFut, R>(
    rpc_url: &str,
    network_passphrase: &str,
    source_g: &str,
    source_seed: &Zeroizing<[u8; 32]>,
    host_function: HostFunction,
    fetch_sequence: &F,
    sign_envelope: S,
    submit_signed_xdr: Sub,
) -> TestnetHelperResult<SourceAccountInvocation<R>>
where
    F: Fn(&str) -> FFut,
    FFut: Future<Output = TestnetHelperResult<i64>>,
    S: FnOnce(String, Zeroizing<[u8; 32]>, &str) -> SFut,
    SFut: Future<Output = TestnetHelperResult<String>>,
    Sub: FnOnce(String) -> SubFut,
    SubFut: Future<Output = TestnetHelperResult<R>>,
{
    let client = Client::new(rpc_url).map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let sequence = retry_rpc!(fetch_sequence(source_g))?;

    let simulate_op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: host_function.clone(),
            auth: VecM::default(),
        }),
    };
    let mut simulate_account = BaselibAccount::new(source_g, &sequence.to_string())
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let mut simulate_builder =
        TransactionBuilder::new(&mut simulate_account, network_passphrase, None);
    simulate_builder.fee(BASE_FEE);
    simulate_builder.add_operation(simulate_op);
    let simulate_envelope = simulate_builder
        .build_for_simulation()
        .to_envelope()
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let simulation = retry_rpc!(client.simulate_transaction_envelope(&simulate_envelope, None))
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;

    if let Some(err) = simulation.error {
        return Err(Box::new(TestnetHelperError::new(format!(
            "simulation returned an error: {err}"
        ))));
    }
    if simulation.restore_preamble.is_some() {
        return Err(Box::new(TestnetHelperError::new(
            "simulation requires restoring archived entries first",
        )));
    }
    let resource_fee = u32::try_from(simulation.min_resource_fee).map_err(|_| {
        TestnetHelperError::new(format!(
            "min_resource_fee {} overflows u32",
            simulation.min_resource_fee
        ))
    })?;
    let transaction_data = simulation
        .transaction_data()
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let result = simulation
        .results()
        .map_err(|e| TestnetHelperError::new(e.to_string()))?
        .into_iter()
        .next()
        .ok_or_else(|| TestnetHelperError::new("simulation returned no result"))?;
    if result
        .auth
        .iter()
        .any(|entry| !matches!(entry.credentials, SorobanCredentials::SourceAccount))
    {
        return Err(Box::new(TestnetHelperError::new(
            "simulation requires an authorization other than the source account's",
        )));
    }
    let auth: VecM<SorobanAuthorizationEntry> = result
        .auth
        .try_into()
        .map_err(|_| TestnetHelperError::new("authorization entries exceed the XDR bound"))?;

    let final_op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function,
            auth,
        }),
    };
    let mut final_account = BaselibAccount::new(source_g, &sequence.to_string())
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;
    let mut final_builder = TransactionBuilder::new(&mut final_account, network_passphrase, None);
    final_builder.fee(BASE_FEE.saturating_add(resource_fee));
    final_builder.add_operation(final_op);
    let mut final_tx = final_builder.build_for_simulation();
    final_tx.soroban_data = Some(transaction_data.clone());
    let unsigned_xdr = final_tx
        .to_envelope()
        .map_err(|e| TestnetHelperError::new(e.to_string()))?
        .to_xdr_base64(Limits::none())
        .map_err(|e| TestnetHelperError::new(format!("envelope XDR encode: {e}")))?;

    let signed_xdr = sign_envelope(
        unsigned_xdr,
        Zeroizing::new(**source_seed),
        network_passphrase,
    )
    .await?;
    let submission = submit_signed_xdr(signed_xdr).await?;

    Ok(SourceAccountInvocation {
        return_value: result.xdr,
        submission,
        transaction_data,
    })
}

const FRIENDBOT_CONFIRM_POLLS: u32 = 30;

const FRIENDBOT_CONFIRM_POLL_INTERVAL: Duration = Duration::from_millis(500);

struct FriendbotRetryPolicy {
    attempts: u32,
    /// The limit of one attempt, from the connection to the end of the body.
    attempt_timeout: Duration,
    /// The pause before the second attempt, and the one before each later attempt.
    backoffs: [Duration; 2],
    /// The limit of all attempts and pauses together.
    deadline: Duration,
}

impl FriendbotRetryPolicy {
    fn backoff_after(&self, started: u32) -> Duration {
        let [first, later] = self.backoffs;
        if started <= 1 { first } else { later }
    }
}

const FRIENDBOT_RETRY: FriendbotRetryPolicy = FriendbotRetryPolicy {
    attempts: 3,
    attempt_timeout: Duration::from_secs(20),
    backoffs: [Duration::from_millis(250), Duration::from_millis(500)],
    deadline: Duration::from_secs(65),
};

const FRIENDBOT_FAILURE_BODY_LIMIT: usize = 512;

/// Sends a funding request to Friendbot and returns the last response.
///
/// A send error or a 5xx status leads to another attempt while time is left, up to
/// three in total. An attempt takes at most 20 seconds, and all attempts with their
/// pauses take at most 65 seconds. Each attempt opens a new connection.
///
/// Any status can come back, so check it. The body is unread, and its attempt's
/// time limit still applies to it. If the body cannot be read, no new request
/// follows.
///
/// # Errors
///
/// - [`FriendbotRequestError::Request`] when the URL is not valid, the client
///   cannot be built, or the last attempt failed to send.
/// - [`FriendbotRequestError::DeadlineElapsed`] when the time was over before the
///   first attempt.
pub async fn friendbot_funding_request(
    url: impl reqwest::IntoUrl,
) -> Result<reqwest::Response, FriendbotRequestError> {
    friendbot_request_with_policy(url, &FRIENDBOT_RETRY).await.0
}

/// Funds the account that `url` names in its query parameter `addr`.
///
/// It sends the request as [`friendbot_funding_request`] does. An answer of 400
/// also counts as success when the first 512 bytes of its body contain
/// `already funded` or `createAccountAlreadyExist`, in any ASCII case. Success does
/// not mean that an RPC endpoint already shows the account; see
/// [`poll_until_visible`].
///
/// # Errors
///
/// Returns an error when the request fails or has any other answer.
pub async fn friendbot_fund(url: &str) -> Result<(), FriendbotFundingError> {
    friendbot_fund_with_policy(url, &FRIENDBOT_RETRY).await
}

async fn friendbot_fund_with_policy(
    url: &str,
    policy: &FriendbotRetryPolicy,
) -> Result<(), FriendbotFundingError> {
    let (outcome, attempts) = friendbot_request_with_policy(url, policy).await;
    let mut response = match outcome {
        Ok(response) => response,
        Err(error) => {
            let cause = match error {
                FriendbotRequestError::Request(error) => FundingCause::Transport(error),
                FriendbotRequestError::DeadlineElapsed => FundingCause::DeadlineElapsed,
            };
            return Err(FriendbotFundingError {
                attempts,
                cause,
                body: FailureBody::Unavailable,
            });
        }
    };
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let prefix = read_failure_body_prefix(&mut response).await;
    if status == reqwest::StatusCode::BAD_REQUEST && reports_already_funded(&prefix) {
        return Ok(());
    }
    Err(FriendbotFundingError {
        attempts,
        cause: FundingCause::Status(status),
        body: FailureBody::Prefix(prefix),
    })
}

/// Returns the start of the body, or what arrived of it before an error.
async fn read_failure_body_prefix(response: &mut reqwest::Response) -> Vec<u8> {
    let mut prefix = Vec::new();
    while prefix.len() < FRIENDBOT_FAILURE_BODY_LIMIT {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = FRIENDBOT_FAILURE_BODY_LIMIT - prefix.len();
                prefix.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    prefix
}

/// `reports_already_funded` in the Friendbot module of `stellar-agent-network`
/// applies the same rule for the wallet. Change both together.
fn reports_already_funded(body: &[u8]) -> bool {
    let body = String::from_utf8_lossy(body).to_ascii_lowercase();
    body.contains("already funded") || body.contains("createaccountalreadyexist")
}

async fn friendbot_request_with_policy(
    url: impl reqwest::IntoUrl,
    policy: &FriendbotRetryPolicy,
) -> (Result<reqwest::Response, FriendbotRequestError>, u32) {
    let deadline = tokio::time::Instant::now() + policy.deadline;
    let client = match reqwest::Client::builder().pool_max_idle_per_host(0).build() {
        Ok(client) => client,
        Err(error) => return (Err(FriendbotRequestError::Request(error)), 0),
    };
    let url = match client.get(url).build() {
        Ok(request) => request.url().clone(),
        Err(error) => return (Err(FriendbotRequestError::Request(error)), 0),
    };
    let mut attempts = 0;
    let mut latest = None;
    loop {
        let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
        if budget.is_zero() {
            let outcome = latest.unwrap_or(Err(FriendbotRequestError::DeadlineElapsed));
            return (outcome, attempts);
        }
        drop(latest.take());
        attempts += 1;
        let outcome = client
            .get(url.clone())
            .timeout(policy.attempt_timeout.min(budget))
            .send()
            .await
            .map_err(FriendbotRequestError::Request);
        let retryable = match &outcome {
            Ok(response) => response.status().is_server_error(),
            Err(_) => true,
        };
        if !retryable || attempts >= policy.attempts {
            return (outcome, attempts);
        }
        // A pause that would last to the deadline is not worth waiting for.
        let resume = tokio::time::Instant::now() + policy.backoff_after(attempts);
        if resume >= deadline {
            return (outcome, attempts);
        }
        tokio::time::sleep_until(resume).await;
        latest = Some(outcome);
    }
}

/// Why a funding request to Friendbot has no response.
#[derive(Debug)]
pub enum FriendbotRequestError {
    /// The URL is not valid, the client could not be built, or the last attempt
    /// failed to send.
    Request(reqwest::Error),
    /// The time was over before the first attempt, so nothing was sent.
    DeadlineElapsed,
}

impl fmt::Display for FriendbotRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(error) => fmt::Display::fmt(error, f),
            Self::DeadlineElapsed => f.write_str(DEADLINE_ELAPSED_BEFORE_FIRST_ATTEMPT),
        }
    }
}

impl Error for FriendbotRequestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Request(error) => error.source(),
            Self::DeadlineElapsed => None,
        }
    }
}

const DEADLINE_ELAPSED_BEFORE_FIRST_ATTEMPT: &str =
    "the Friendbot request deadline elapsed before the first attempt started";

/// Why Friendbot did not fund an account.
///
/// Its text has the number of attempts, the cause, and at most 512 bytes of the
/// last answer.
pub struct FriendbotFundingError {
    attempts: u32,
    cause: FundingCause,
    body: FailureBody,
}

enum FundingCause {
    Status(reqwest::StatusCode),
    Transport(reqwest::Error),
    DeadlineElapsed,
}

enum FailureBody {
    /// No answer arrived.
    Unavailable,
    Prefix(Vec<u8>),
}

fn error_chain(error: &reqwest::Error) -> String {
    let mut text = error.to_string();
    let mut source = Error::source(error);
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

impl fmt::Display for FundingCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "HTTP status {status}"),
            Self::Transport(error) => f.write_str(&error_chain(error)),
            Self::DeadlineElapsed => f.write_str(DEADLINE_ELAPSED_BEFORE_FIRST_ATTEMPT),
        }
    }
}

impl fmt::Debug for FundingCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "Status({status})"),
            Self::Transport(error) => write!(f, "Transport({:?})", error_chain(error)),
            Self::DeadlineElapsed => write!(
                f,
                "DeadlineElapsed({DEADLINE_ELAPSED_BEFORE_FIRST_ATTEMPT:?})"
            ),
        }
    }
}

impl fmt::Display for FailureBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("no response body is available"),
            Self::Prefix(bytes) => write!(f, "body {:?}", String::from_utf8_lossy(bytes)),
        }
    }
}

impl fmt::Debug for FailureBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("Unavailable"),
            Self::Prefix(bytes) => write!(f, "Prefix({:?})", String::from_utf8_lossy(bytes)),
        }
    }
}

impl fmt::Display for FriendbotFundingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let noun = if self.attempts == 1 {
            "attempt"
        } else {
            "attempts"
        };
        write!(
            f,
            "Friendbot did not fund the account after {} {noun}: {}; {}",
            self.attempts, self.cause, self.body
        )
    }
}

impl fmt::Debug for FriendbotFundingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FriendbotFundingError")
            .field("attempts", &self.attempts)
            .field("cause", &self.cause)
            .field("body", &self.body)
            .finish()
    }
}

impl Error for FriendbotFundingError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            FundingCause::Status(_) | FundingCause::DeadlineElapsed => None,
            FundingCause::Transport(error) => Some(error),
        }
    }
}

/// Funds an account and waits until `rpc_url` shows it.
///
/// Only the visible account counts. A failed request is no failure yet, because
/// Friendbot can still have processed it. An accepted request is no success yet,
/// because its transaction can fail under load. The account is therefore
/// requested once more when it does not appear.
async fn fund_with_friendbot(
    friendbot_url: &str,
    rpc_url: &str,
    account_id: &str,
    label: &str,
) -> TestnetHelperResult<()> {
    let client = stellar_rpc_client::Client::new(rpc_url)
        .map_err(|e| TestnetHelperError::new(e.to_string()))?;

    if let Err(e) = request_friendbot_funding(friendbot_url, account_id, label).await {
        eprintln!(
            "{label}: Friendbot request failed ({e}); polling visibility before one re-request"
        );
    }
    let visible = || async { client.get_account(account_id).await.is_ok() };
    if poll_until_visible(visible).await {
        return Ok(());
    }

    eprintln!(
        "{label}: account not visible after the confirm wait; re-requesting Friendbot funding once"
    );
    if let Err(e) = request_friendbot_funding(friendbot_url, account_id, label).await {
        eprintln!("{label}: Friendbot re-request failed ({e}); final visibility poll decides");
    }
    if poll_until_visible(visible).await {
        return Ok(());
    }

    Err(Box::new(TestnetHelperError::new(format!(
        "Friendbot-funded {label} still not visible on RPC after a re-request"
    ))))
}

async fn request_friendbot_funding(
    friendbot_url: &str,
    account_id: &str,
    label: &str,
) -> TestnetHelperResult<()> {
    friendbot_fund(&format!("{friendbot_url}?addr={account_id}"))
        .await
        .map_err(|error| {
            Box::new(TestnetHelperError::new(format!(
                "Friendbot must fund {label}: {error}"
            ))) as Box<dyn Error + Send + Sync>
        })
}

/// Polls `visible` until it returns true, and returns whether it did.
///
/// It polls at most 30 times, with a pause of 500 milliseconds between two polls. A
/// full wait is about 15 seconds plus the time of `visible` itself.
pub async fn poll_until_visible<F, Fut>(visible: F) -> bool
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    for attempt in 0..FRIENDBOT_CONFIRM_POLLS {
        if attempt > 0 {
            tokio::time::sleep(FRIENDBOT_CONFIRM_POLL_INTERVAL).await;
        }
        if visible().await {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::panic,
        reason = "test fixtures and assertions"
    )]

    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::signed_auth::{address_v2_payload, rule_bound_digest};
    use ed25519_dalek::Signer as _;
    use stellar_baselib::xdr::{
        Memo, MuxedAccount, Preconditions, ScMapEntry, SorobanAddressCredentials,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Transaction, TransactionEnvelope,
        TransactionExt, TransactionV1Envelope,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::{JoinHandle, JoinSet};
    use tokio::time::Instant;

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const BUSY: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
    const ALREADY_FUNDED: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\nContent-Length: 126\r\n\r\n\
        {\"type\":\"https://stellar.org/horizon-errors/bad_request\",\"title\":\"Bad Request\",\"status\":400,\"detail\":\"Account Already Funded\"}";
    const ACCOUNT_EXISTS: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\nContent-Length: 176\r\n\r\n\
        {\"type\":\"https://stellar.org/horizon-errors/bad_request\",\"title\":\"Bad Request\",\"status\":400,\"detail\":\"createAccountAlreadyExist (AAAAAAAAAGT/////AAAAAQAAAAAAAAAA/////AAAAAA=)\"}";
    const ACCOUNT_EXISTS_UPPER: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\nContent-Length: 129\r\n\r\n\
        {\"type\":\"https://stellar.org/horizon-errors/bad_request\",\"title\":\"Bad Request\",\"status\":400,\"detail\":\"CREATEACCOUNTALREADYEXIST\"}";

    #[derive(Clone)]
    enum Answer {
        /// Writes these bytes and keeps the connection open. Without bytes, the
        /// request stays unanswered.
        Bytes(Vec<u8>),
        Close,
        Reset,
    }

    fn bytes(response: &[u8]) -> Answer {
        Answer::Bytes(response.to_vec())
    }

    fn stall() -> Answer {
        Answer::Bytes(Vec::new())
    }

    #[derive(Default)]
    struct Record {
        connections: Vec<Instant>,
        requests: Vec<usize>,
        closed: Vec<(usize, Instant)>,
    }

    /// A local Friendbot that answers from a script.
    struct Friendbot {
        url: String,
        record: Arc<Mutex<Record>>,
        server: JoinHandle<()>,
    }

    impl Friendbot {
        fn connections(&self) -> Vec<Instant> {
            self.record.lock().expect("record").connections.clone()
        }

        fn requests(&self) -> Vec<usize> {
            self.record.lock().expect("record").requests.clone()
        }

        fn closed(&self) -> Vec<(usize, Instant)> {
            self.record.lock().expect("record").closed.clone()
        }

        /// The URL without the query.
        fn base_url(&self) -> &str {
            self.url
                .strip_suffix(&format!("?addr={FIXTURE_ACCOUNT}"))
                .expect("the fixture URL ends in its addr query")
        }
    }

    const FIXTURE_ACCOUNT: &str = "test-account";

    impl Drop for Friendbot {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    fn friendbot_url(address: SocketAddr) -> String {
        format!("http://{address}/?addr={FIXTURE_ACCOUNT}")
    }

    /// Starts the server. The last answer repeats for each request after it.
    async fn friendbot_serving(answers: Vec<Answer>) -> Friendbot {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        serve(listener, answers)
    }

    fn serve(listener: TcpListener, answers: Vec<Answer>) -> Friendbot {
        let url = friendbot_url(listener.local_addr().expect("address"));
        let record = Arc::new(Mutex::new(Record::default()));
        let answers = Arc::new(answers);
        let shared = Arc::clone(&record);
        let server = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let (socket, _) = listener.accept().await.expect("accept request");
                let connection = {
                    let mut record = shared.lock().expect("record");
                    record.connections.push(Instant::now());
                    record.connections.len() - 1
                };
                connections.spawn(answer_connection(
                    socket,
                    connection,
                    Arc::clone(&shared),
                    Arc::clone(&answers),
                ));
            }
        });
        Friendbot {
            url,
            record,
            server,
        }
    }

    async fn answer_connection(
        mut socket: TcpStream,
        connection: usize,
        record: Arc<Mutex<Record>>,
        answers: Arc<Vec<Answer>>,
    ) {
        let mut pending = Vec::new();
        loop {
            let end = loop {
                if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end + 4;
                }
                let mut chunk = [0; 1024];
                let count = socket.read(&mut chunk).await.unwrap_or(0);
                if count == 0 {
                    let mut record = record.lock().expect("record");
                    record.closed.push((connection, Instant::now()));
                    return;
                }
                pending.extend_from_slice(&chunk[..count]);
            };
            let request: Vec<u8> = pending.drain(..end).collect();
            let request_line = format!("GET /?addr={FIXTURE_ACCOUNT} ");
            assert!(request.starts_with(request_line.as_bytes()));
            let ordinal = {
                let mut record = record.lock().expect("record");
                record.requests.push(connection);
                record.requests.len() - 1
            };
            let answer = answers
                .get(ordinal)
                .or(answers.last())
                .cloned()
                .expect("a scripted answer");
            match answer {
                Answer::Bytes(response) => {
                    socket.write_all(&response).await.expect("write response");
                }
                Answer::Close => return,
                Answer::Reset => {
                    socket.set_zero_linger().expect("zero linger");
                    return;
                }
            }
        }
    }

    const PASSPHRASE: &str = "Test SDF Network ; September 2015";

    fn smart_account() -> stellar_strkey::Contract {
        stellar_strkey::Contract([0x57; 32])
    }

    fn rule_signer() -> SigningKey {
        SigningKey::from_bytes(&[0x61; 32])
    }

    /// A contract call with the entry of the smart account, signed by
    /// [`rule_signer`].
    fn smart_account_envelope(sequence: i64) -> TransactionEnvelope {
        let call = InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0x30; 32]))),
            function_name: symbol("ping"),
            args: VecM::default(),
        };
        let root_invocation = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(call.clone()),
            sub_invocations: VecM::default(),
        };
        let mut credentials = SorobanAddressCredentials {
            address: ScAddress::Contract(ContractId(Hash(smart_account().0))),
            nonce: 7,
            signature_expiration_ledger: 100,
            signature: ScVal::Void,
        };
        let rule_ids = ScVal::Vec(Some(vec![ScVal::U32(0)].try_into().expect("rule IDs")));
        let digest = rule_bound_digest(
            address_v2_payload(PASSPHRASE, &credentials, &root_invocation),
            &rule_ids,
        );
        let signer = ScMapEntry {
            key: ScVal::Vec(Some(
                vec![
                    ScVal::Symbol(symbol("External")),
                    ScVal::Address(ScAddress::Contract(ContractId(Hash([0xC1; 32])))),
                    sc_bytes(rule_signer().verifying_key().as_bytes()),
                ]
                .try_into()
                .expect("signer key"),
            )),
            val: sc_bytes(&rule_signer().sign(&digest).to_bytes()),
        };
        let fields = [
            ("context_rule_ids", rule_ids),
            (
                "signers",
                ScVal::Map(Some(vec![signer].try_into().expect("signers"))),
            ),
        ]
        .map(|(name, val)| ScMapEntry {
            key: ScVal::Symbol(symbol(name)),
            val,
        });
        credentials.signature = ScVal::Map(Some(fields.to_vec().try_into().expect("payload")));
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([1; 32])),
                fee: 100,
                seq_num: SequenceNumber(sequence),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: vec![Operation {
                    source_account: None,
                    body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                        host_function: HostFunction::InvokeContract(call),
                        auth: vec![SorobanAuthorizationEntry {
                            credentials: SorobanCredentials::AddressV2(credentials),
                            root_invocation,
                        }]
                        .try_into()
                        .expect("one entry"),
                    }),
                }]
                .try_into()
                .expect("one operation"),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        })
    }

    fn symbol(name: &str) -> ScSymbol {
        ScSymbol::try_from(name).expect("a symbol")
    }

    fn sc_bytes(bytes: &[u8]) -> ScVal {
        ScVal::Bytes(ScBytes(bytes.to_vec().try_into().expect("bytes")))
    }

    /// A server that answers one `getTransaction` request with `envelope`.
    async fn rpc_returning(envelope: &TransactionEnvelope) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        // A new client gives its first request the ID 0.
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":0,"result":{{"status":"SUCCESS","ledger":1,"latestLedger":1,"oldestLedger":1,"envelopeXdr":"{}"}}}}"#,
            envelope
                .to_xdr_base64(Limits::none())
                .expect("envelope XDR")
        );
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept request");
            let mut request = Vec::new();
            while !request.ends_with(b"}}") {
                assert_ne!(
                    socket.read_buf(&mut request).await.expect("read request"),
                    0,
                    "the request is complete"
                );
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
        });
        url
    }

    /// The entry in the wrong envelope is valid, so only the hash shows the error.
    #[tokio::test]
    async fn a_fetched_envelope_of_another_transaction_is_refused() {
        let requested = smart_account_envelope(1);
        let other = smart_account_envelope(2);
        let tx_hash = Hash(
            requested
                .hash(Sha256::digest(PASSPHRASE).into())
                .expect("the envelope hashes"),
        )
        .to_string();
        let signer = stellar_strkey::ed25519::PublicKey(rule_signer().verifying_key().to_bytes())
            .to_string();
        let check = |url: String| {
            let (tx_hash, signer) = (tx_hash.clone(), signer.clone());
            tokio::spawn(async move {
                assert_submitted_address_v2(
                    &url,
                    &tx_hash,
                    smart_account().to_string().as_str(),
                    &[signer.as_str()],
                    PASSPHRASE,
                )
                .await;
            })
        };

        check(rpc_returning(&requested).await)
            .await
            .expect("the requested envelope passes");
        let panic = check(rpc_returning(&other).await)
            .await
            .expect_err("another envelope is refused")
            .into_panic();
        let message = panic.downcast_ref::<String>().expect("a panic message");
        assert!(
            message.contains("the endpoint returned another transaction"),
            "{message}"
        );
    }

    async fn friendbot_response(response: &'static [u8]) -> (String, Friendbot) {
        let friendbot = friendbot_serving(vec![bytes(response)]).await;
        (friendbot.url.clone(), friendbot)
    }

    fn policy(
        attempts: u32,
        attempt_timeout_ms: u64,
        backoffs_ms: [u64; 2],
        deadline_ms: u64,
    ) -> FriendbotRetryPolicy {
        FriendbotRetryPolicy {
            attempts,
            attempt_timeout: Duration::from_millis(attempt_timeout_ms),
            backoffs: backoffs_ms.map(Duration::from_millis),
            deadline: Duration::from_millis(deadline_ms),
        }
    }

    fn quick() -> FriendbotRetryPolicy {
        policy(3, 2_000, [50, 50], 10_000)
    }

    fn status_of(outcome: Result<reqwest::Response, FriendbotRequestError>) -> reqwest::StatusCode {
        outcome.expect("HTTP response").status()
    }

    fn request_error(
        outcome: Result<reqwest::Response, FriendbotRequestError>,
        context: &str,
    ) -> reqwest::Error {
        match outcome {
            Err(FriendbotRequestError::Request(error)) => error,
            Err(FriendbotRequestError::DeadlineElapsed) => {
                panic!("{context}: the deadline elapsed before the first attempt")
            }
            Ok(response) => panic!("{context}: {response:?}"),
        }
    }

    #[tokio::test]
    async fn friendbot_request_preserves_http_failure_status_and_body() {
        let (url, server) = friendbot_response(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy",
        )
        .await;
        let response = friendbot_funding_request(&url)
            .await
            .expect("HTTP response");
        assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.text().await.expect("response body"), "busy");
        drop(server);
    }

    #[tokio::test]
    async fn friendbot_deadline_bounds_stalled_headers_and_body() {
        for headers in [
            b"".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".as_slice(),
        ] {
            let (url, server) = friendbot_response(headers).await;
            let error = tokio::time::timeout(Duration::from_secs(5), async {
                let response = friendbot_request_with_policy(&url, &policy(1, 200, [0, 0], 65_000))
                    .await
                    .0;
                if headers.is_empty() {
                    request_error(response, "stalled headers must time out")
                } else {
                    response
                        .expect("headers must arrive before the deadline")
                        .text()
                        .await
                        .expect_err("stalled body must time out")
                }
            })
            .await
            .expect("request deadline must bound stalled I/O");
            drop(server);
            assert!(error.is_timeout(), "expected request timeout: {error}");
        }
    }

    /// The clock is paused and held, so only the test moves it. `wake_at` proves
    /// each limit by the wake of the call. The wake comes before the I/O that it
    /// causes, so the test waits for the closed connection after the timeout and
    /// for the new one after the pause.
    #[tokio::test(start_paused = true)]
    async fn friendbot_timeout_retries_then_succeeds() {
        use crate::timing::{ClockHold, drive_call, wait_until, wake_at};
        const TIMEOUT: Duration = Duration::from_millis(150);
        const PAUSE: Duration = Duration::from_millis(200);

        let _hold = ClockHold::new();
        let friendbot = friendbot_serving(vec![stall(), bytes(OK)]).await;
        let friendbot = &friendbot;
        let retry = policy(3, 150, [200, 900], 10_000);
        let started = Instant::now();

        let (outcome, attempts) = drive_call(
            friendbot_request_with_policy(&friendbot.url, &retry),
            |probe| async move {
                wait_until("the first request", || friendbot.requests().len() == 1).await;
                assert_eq!(friendbot.connections(), [started]);

                wake_at(&probe, started + TIMEOUT, "the attempt timeout", || {
                    assert!(
                        friendbot.closed().is_empty(),
                        "the attempt runs to its timeout"
                    );
                })
                .await;
                wait_until("the timed out connection's close", || {
                    !friendbot.closed().is_empty()
                })
                .await;
                assert_eq!(friendbot.closed(), [(0, started + TIMEOUT)]);

                wake_at(
                    &probe,
                    started + TIMEOUT + PAUSE,
                    "the end of the pause",
                    || {
                        assert_eq!(
                            friendbot.connections().len(),
                            1,
                            "the pause precedes a retry"
                        );
                    },
                )
                .await;
                wait_until("the second request", || friendbot.requests().len() == 2).await;
                assert_eq!(friendbot.connections()[1], started + TIMEOUT + PAUSE);
            },
        )
        .await;

        assert_eq!(status_of(outcome), reqwest::StatusCode::OK);
        assert_eq!(attempts, 2);
        assert_eq!(friendbot.requests(), [0, 1]);
    }

    #[tokio::test]
    async fn friendbot_connection_error_retries_then_succeeds() {
        let probe = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let address = probe.local_addr().expect("address");
        drop(probe);
        let url = friendbot_url(address);
        let retry = policy(3, 2_000, [400, 400], 10_000);

        let ((outcome, attempts), friendbot) =
            tokio::join!(friendbot_request_with_policy(&url, &retry), async {
                // The first attempt finds no listener, the second one finds this.
                tokio::time::sleep(Duration::from_millis(100)).await;
                let listener = TcpListener::bind(address).await.expect("bind again");
                serve(listener, vec![bytes(OK)])
            },);

        assert_eq!(status_of(outcome), reqwest::StatusCode::OK);
        assert_eq!(attempts, 2, "the refused attempt counts");
        assert_eq!(friendbot.requests(), [0], "the listener sees the second");
    }

    #[tokio::test]
    async fn friendbot_reset_after_send_retries_then_succeeds() {
        let friendbot = friendbot_serving(vec![Answer::Reset, bytes(OK)]).await;

        let (outcome, attempts) = friendbot_request_with_policy(&friendbot.url, &quick()).await;

        assert_eq!(status_of(outcome), reqwest::StatusCode::OK);
        assert_eq!(attempts, 2);
        assert_eq!(friendbot.requests(), [0, 1]);
    }

    #[tokio::test]
    async fn friendbot_server_error_retries_then_succeeds() {
        let friendbot = friendbot_serving(vec![bytes(BUSY), bytes(OK)]).await;

        let (outcome, attempts) = friendbot_request_with_policy(&friendbot.url, &quick()).await;

        assert_eq!(status_of(outcome), reqwest::StatusCode::OK);
        assert_eq!(attempts, 2);
        assert_eq!(friendbot.requests(), [0, 1]);
    }

    #[tokio::test]
    async fn friendbot_other_client_errors_stop() {
        for (status, response) in [
            (
                400,
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 5\r\n\r\nfirst".as_slice(),
            ),
            (
                401,
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 5\r\n\r\nfirst".as_slice(),
            ),
            (
                403,
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 5\r\n\r\nfirst".as_slice(),
            ),
            (
                404,
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nfirst".as_slice(),
            ),
            (
                429,
                b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 5\r\n\r\nfirst".as_slice(),
            ),
        ] {
            let friendbot = friendbot_serving(vec![bytes(response), bytes(OK)]).await;

            let (outcome, attempts) = friendbot_request_with_policy(&friendbot.url, &quick()).await;

            let response = outcome.expect("HTTP response");
            assert_eq!(response.status().as_u16(), status);
            assert_eq!(attempts, 1, "{status}");
            assert_eq!(friendbot.requests(), [0], "{status}: the queued 200 stays");
            assert_eq!(response.text().await.expect("body"), "first", "{status}");
        }
    }

    #[tokio::test]
    async fn friendbot_unbuildable_url_sends_nothing() {
        for url in ["not a url", "http://", "mailto:account@example.invalid"] {
            let (outcome, attempts) = friendbot_request_with_policy(url, &quick()).await;
            let error = request_error(outcome, "the URL cannot be built");
            assert!(error.is_builder(), "{url}: {error}");
            assert_eq!(attempts, 0, "{url}");

            let error = friendbot_fund_with_policy(url, &quick())
                .await
                .expect_err("the URL cannot be built");
            assert_eq!(error.attempts, 0, "{url}");
            assert!(matches!(error.body, FailureBody::Unavailable), "{url}");
            assert!(error.to_string().contains("after 0 attempts"), "{error}");
        }
    }

    #[tokio::test]
    async fn friendbot_attempt_limit_keeps_last_failure() {
        let friendbot = friendbot_serving(vec![Answer::Close, stall(), stall(), bytes(OK)]).await;

        let error = friendbot_fund_with_policy(&friendbot.url, &policy(3, 150, [50, 50], 10_000))
            .await
            .expect_err("three failed attempts");

        assert_eq!(friendbot.requests(), [0, 1, 2], "no fourth request");
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(display.contains("after 3 attempts"), "{display}");
        assert!(debug.contains("attempts: 3"), "{debug}");
        for text in [&display, &debug] {
            assert!(text.contains("timed out"), "the final cause: {text}");
            assert!(
                !text.contains("connection closed"),
                "the first cause: {text}"
            );
            assert!(
                !text.contains("IncompleteMessage"),
                "the first cause: {text}"
            );
        }
        assert!(
            display.contains("no response body is available"),
            "{display}"
        );
        assert!(debug.contains("body: Unavailable"), "{debug}");
    }

    #[tokio::test]
    async fn friendbot_total_deadline_includes_backoff() {
        let friendbot = friendbot_serving(vec![stall(), bytes(OK)]).await;
        let started = Instant::now();

        let (outcome, attempts) =
            friendbot_request_with_policy(&friendbot.url, &policy(3, 100, [400, 400], 300)).await;

        let elapsed = started.elapsed();
        let error = request_error(outcome, "the stalled attempt is the outcome");
        assert!(error.is_timeout(), "{error}");
        assert_eq!(attempts, 1, "no attempt starts after the deadline");
        assert_eq!(friendbot.requests(), [0]);
        assert!(
            elapsed < Duration::from_millis(400),
            "the pause never runs past the deadline: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn friendbot_expired_deadline_starts_no_attempt() {
        let friendbot = friendbot_serving(vec![bytes(OK)]).await;
        let expired = policy(3, 2_000, [50, 50], 0);

        let (outcome, attempts) = friendbot_request_with_policy(&friendbot.url, &expired).await;
        assert!(
            matches!(outcome, Err(FriendbotRequestError::DeadlineElapsed)),
            "{outcome:?}"
        );
        assert_eq!(attempts, 0);

        let error = friendbot_fund_with_policy(&friendbot.url, &expired)
            .await
            .expect_err("no attempt funds the account");
        assert_eq!(error.attempts, 0);
        assert!(
            matches!(error.cause, FundingCause::DeadlineElapsed),
            "{error:?}"
        );
        assert!(matches!(error.body, FailureBody::Unavailable), "{error:?}");
        let display = error.to_string();
        assert!(display.contains("after 0 attempts"), "{display}");
        assert!(
            display.contains("deadline elapsed before the first attempt started"),
            "{display}"
        );
        assert!(friendbot.connections().is_empty(), "no connection opens");
        assert!(friendbot.requests().is_empty(), "no request is sent");
    }

    #[tokio::test]
    async fn friendbot_remaining_budget_bounds_request() {
        let friendbot = friendbot_serving(vec![bytes(BUSY), bytes(BUSY), stall()]).await;
        let started = Instant::now();

        let (outcome, attempts) = tokio::time::timeout(
            Duration::from_secs(10),
            friendbot_request_with_policy(&friendbot.url, &policy(3, 3_000, [50, 50], 600)),
        )
        .await
        .expect("the run ends");

        let elapsed = started.elapsed();
        let error = request_error(outcome, "the stalled attempt is the outcome");
        assert!(error.is_timeout(), "{error}");
        assert_eq!(attempts, 3);
        assert_eq!(friendbot.requests(), [0, 1, 2]);
        assert!(
            elapsed < Duration::from_millis(1_500),
            "the original deadline ends the stalled attempt: {elapsed:?}"
        );
    }

    /// The complete 503 answer would let a client reuse the connection.
    #[tokio::test]
    async fn friendbot_retries_use_fresh_connections() {
        let friendbot = friendbot_serving(vec![bytes(BUSY), bytes(OK)]).await;

        let (outcome, attempts) = friendbot_request_with_policy(&friendbot.url, &quick()).await;

        assert_eq!(status_of(outcome), reqwest::StatusCode::OK);
        assert_eq!(attempts, 2);
        assert_eq!(friendbot.connections().len(), 2, "two accepted connections");
        assert_eq!(friendbot.requests(), [0, 1], "one request on each");
    }

    #[tokio::test]
    async fn friendbot_fund_accepts_success_and_already_funded() {
        for response in [
            OK,
            b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".as_slice(),
            ALREADY_FUNDED,
            ACCOUNT_EXISTS,
            ACCOUNT_EXISTS_UPPER,
        ] {
            let friendbot = friendbot_serving(vec![bytes(response)]).await;
            friendbot_fund_with_policy(&friendbot.url, &quick())
                .await
                .expect("funded");
        }

        let friendbot = friendbot_serving(vec![bytes(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 30\r\n\r\nthe address is not a valid key",
        )])
        .await;
        let error = friendbot_fund_with_policy(&friendbot.url, &quick())
            .await
            .expect_err("a 400 of another kind refuses");
        assert!(
            matches!(error.cause, FundingCause::Status(status) if status == reqwest::StatusCode::BAD_REQUEST),
            "{error:?}"
        );
        assert_eq!(error.attempts, 1);
        assert!(
            error.to_string().contains("the address is not a valid key"),
            "{error}"
        );

        let friendbot = friendbot_serving(vec![bytes(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 14\r\n\r\nalready funded",
        )])
        .await;
        let error = friendbot_fund_with_policy(&friendbot.url, &quick())
            .await
            .expect_err("only a 400 reports an already funded account");
        assert!(
            matches!(error.cause, FundingCause::Status(status) if status == reqwest::StatusCode::NOT_FOUND),
            "{error:?}"
        );
        assert_eq!(error.attempts, 1);
    }

    #[tokio::test]
    async fn friendbot_timeout_then_already_funded_succeeds() {
        let friendbot = friendbot_serving(vec![stall(), bytes(ACCOUNT_EXISTS)]).await;

        friendbot_fund_with_policy(&friendbot.url, &policy(3, 150, [50, 50], 10_000))
            .await
            .expect("an account funded by the timed out attempt counts as funded");

        assert_eq!(friendbot.requests(), [0, 1], "two attempts");
    }

    #[tokio::test]
    async fn friendbot_fund_bounds_failure_body() {
        fn bad_request(body: &[u8]) -> Answer {
            let mut response = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            response.extend_from_slice(body);
            Answer::Bytes(response)
        }
        let filler = vec![b'x'; FRIENDBOT_FAILURE_BODY_LIMIT];
        let tail = vec![b'y'; 64 * 1024];

        let beyond = [filler.as_slice(), b"already funded", &tail].concat();
        let friendbot = friendbot_serving(vec![bad_request(&beyond)]).await;
        let error = friendbot_fund_with_policy(&friendbot.url, &quick())
            .await
            .expect_err("text beyond the prefix does not classify");
        match &error.body {
            FailureBody::Prefix(prefix) => assert_eq!(prefix, &filler),
            FailureBody::Unavailable => panic!("a body arrived: {error:?}"),
        }

        let within = [b"already funded".as_slice(), &tail].concat();
        let friendbot = friendbot_serving(vec![bad_request(&within)]).await;
        friendbot_fund_with_policy(&friendbot.url, &quick())
            .await
            .expect("the prefix reports an already funded account");

        // The body promises more bytes than it sends and then stalls. The read has
        // to end at the limit, long before the timeout.
        let mut stalled = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n",
            4 * FRIENDBOT_FAILURE_BODY_LIMIT
        )
        .into_bytes();
        stalled.extend_from_slice(&filler);
        let friendbot = friendbot_serving(vec![Answer::Bytes(stalled)]).await;
        let attempt_timeout_ms = 4_000;
        let started = Instant::now();
        let error = friendbot_fund_with_policy(
            &friendbot.url,
            &policy(1, attempt_timeout_ms, [0, 0], 10_000),
        )
        .await
        .expect_err("a 400 of another kind refuses");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(attempt_timeout_ms / 4),
            "the read stops at the prefix: {elapsed:?}"
        );
        match &error.body {
            FailureBody::Prefix(prefix) => assert_eq!(prefix, &filler),
            FailureBody::Unavailable => panic!("a body arrived: {error:?}"),
        }
    }

    #[tokio::test]
    async fn friendbot_fund_reports_final_status_body_and_attempts() {
        let friendbot = friendbot_serving(vec![
            bytes(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nfirst"),
            bytes(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 6\r\n\r\nsecond"),
            bytes(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\n\r\nthird"),
        ])
        .await;

        let error = friendbot_fund_with_policy(&friendbot.url, &quick())
            .await
            .expect_err("three server errors");

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(display.contains("after 3 attempts"), "{display}");
        assert!(debug.contains("attempts: 3"), "{debug}");
        for text in [&display, &debug] {
            assert!(text.contains("503"), "{text}");
            assert!(text.contains("third"), "{text}");
            assert!(!text.contains("first"), "{text}");
            assert!(!text.contains("500"), "{text}");
        }
    }

    #[tokio::test]
    async fn request_friendbot_funding_accepts_success_and_already_funded() {
        let mut refused = Vec::new();
        for (name, response) in [
            ("OK", OK),
            ("ALREADY_FUNDED", ALREADY_FUNDED),
            ("ACCOUNT_EXISTS", ACCOUNT_EXISTS),
            ("ACCOUNT_EXISTS_UPPER", ACCOUNT_EXISTS_UPPER),
        ] {
            let friendbot = friendbot_serving(vec![bytes(response)]).await;
            if let Err(error) =
                request_friendbot_funding(friendbot.base_url(), FIXTURE_ACCOUNT, "funder").await
            {
                refused.push(format!("{name}: {error}"));
            }
            assert_eq!(friendbot.requests(), [0], "{name}: one request");
        }
        assert!(refused.is_empty(), "each counts as funded: {refused:#?}");
    }

    #[tokio::test]
    async fn request_friendbot_funding_names_label_and_status_of_other_400() {
        let friendbot = friendbot_serving(vec![bytes(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 30\r\n\r\nthe address is not a valid key",
        )])
        .await;

        let error = request_friendbot_funding(friendbot.base_url(), FIXTURE_ACCOUNT, "deployer")
            .await
            .expect_err("a 400 of another kind refuses");

        assert_eq!(
            error.to_string(),
            "Friendbot must fund deployer: Friendbot did not fund the account after 1 attempt: \
             HTTP status 400 Bad Request; body \"the address is not a valid key\""
        );
        assert_eq!(friendbot.requests(), [0], "one request");
    }

    /// A local server for Friendbot and the RPC endpoint. A `GET` request gets 200,
    /// and a `POST` request gets one account entry, so every account is visible.
    struct FundingStub {
        friendbot_url: String,
        rpc_url: String,
        server: JoinHandle<()>,
    }

    impl Drop for FundingStub {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn funding_stub() -> FundingStub {
        use stellar_baselib::xdr::{
            AccountEntry, AccountEntryExt, LedgerEntryData, String32, Thresholds,
        };
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let address = listener.local_addr().expect("address");
        let entry_xdr = LedgerEntryData::Account(AccountEntry {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([0; 32]))),
            balance: 100_000_000_000,
            seq_num: SequenceNumber(1),
            num_sub_entries: 0,
            inflation_dest: None,
            flags: 0,
            home_domain: String32::default(),
            thresholds: Thresholds([1, 0, 0, 0]),
            signers: VecM::default(),
            ext: AccountEntryExt::V0,
        })
        .to_xdr_base64(Limits::none())
        .expect("account entry XDR");
        let server = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.expect("accept request");
                tokio::spawn(answer_funding_connection(socket, entry_xdr.clone()));
            }
        });
        FundingStub {
            friendbot_url: format!("http://{address}/friendbot"),
            rpc_url: format!("http://{address}/rpc"),
            server,
        }
    }

    async fn answer_funding_connection(mut socket: TcpStream, entry_xdr: String) {
        let mut pending = Vec::new();
        loop {
            let end = loop {
                if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end + 4;
                }
                let mut chunk = [0; 4096];
                let count = socket.read(&mut chunk).await.unwrap_or(0);
                if count == 0 {
                    return;
                }
                pending.extend_from_slice(&chunk[..count]);
            };
            let head = String::from_utf8_lossy(&pending[..end]).to_ascii_lowercase();
            let body_len = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| {
                    value.trim().parse::<usize>().expect("content length")
                });
            while pending.len() < end + body_len {
                let mut chunk = [0; 4096];
                let count = socket.read(&mut chunk).await.unwrap_or(0);
                if count == 0 {
                    return;
                }
                pending.extend_from_slice(&chunk[..count]);
            }
            let request: Vec<u8> = pending.drain(..end + body_len).collect();
            let response = if head.starts_with("get ") {
                OK.to_vec()
            } else {
                let body = String::from_utf8_lossy(&request[end..]);
                let id_start = body.find("\"id\":").expect("JSON-RPC id") + 5;
                let id_len = body[id_start..]
                    .find([',', '}'])
                    .expect("end of JSON-RPC id");
                let id = &body[id_start..id_start + id_len];
                let json = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"entries\":[{{\"key\":\"\",\
                     \"xdr\":\"{entry_xdr}\",\"lastModifiedLedgerSeq\":1}}],\"latestLedger\":1}}}}"
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}",
                    json.len()
                )
                .into_bytes()
            };
            socket.write_all(&response).await.expect("write response");
        }
    }

    fn stop_here<T>() -> TestnetHelperResult<T> {
        Err(Box::new(TestnetHelperError::new("the test stops here")))
    }

    /// Detects a seed that was never filled from the random number generator.
    #[tokio::test]
    async fn deploy_funded_smart_account_draws_fresh_signer_and_deployer_seeds() {
        let stub = funding_stub().await;
        let seeds: Arc<Mutex<Vec<Zeroizing<[u8; 32]>>>> = Arc::default();
        for _ in 0..2 {
            let captured = Arc::clone(&seeds);
            let outcome = deploy_funded_smart_account(
                "[seed test]",
                "UNUSED_KEYPAIR_VAR",
                &stub.rpc_url,
                "Test SDF Network ; September 2015",
                &stub.friendbot_url,
                move |seed: Zeroizing<[u8; 32]>| captured.lock().expect("seeds").push(seed),
                |_request: DeploySmartAccountRequest<()>| async { stop_here() },
            )
            .await;
            assert!(outcome.is_err(), "the deploy closure stops the helper");
        }
        let seeds = seeds.lock().expect("seeds");
        assert_eq!(seeds.len(), 4, "a signer and a deployer seed per deploy");
        let names = [
            "first signer",
            "first deployer",
            "second signer",
            "second deployer",
        ];
        for (seed, name) in seeds.iter().zip(names) {
            assert!(
                seed.as_slice() != [0u8; 32].as_slice(),
                "{name} seed must not be the zero seed"
            );
        }
        for (i, seed) in seeds.iter().enumerate() {
            for (j, other) in seeds.iter().enumerate().skip(i + 1) {
                assert!(
                    seed.as_slice() != other.as_slice(),
                    "{} and {} seeds must differ",
                    names[i],
                    names[j]
                );
            }
        }
    }

    /// Detects a seed that was never filled from the random number generator.
    #[tokio::test]
    async fn fund_sac_balance_draws_a_fresh_funder_seed() {
        let stub = funding_stub().await;
        let zero_seed_g = format!(
            "{}",
            stellar_strkey::ed25519::PublicKey(
                SigningKey::from_bytes(&[0u8; 32])
                    .verifying_key()
                    .to_bytes()
            )
        );
        let mut funders = Vec::new();
        for _ in 0..2 {
            let mut funder = None;
            let outcome = fund_sac_balance(
                "[seed test]",
                &stub.rpc_url,
                "Test SDF Network ; September 2015",
                &stub.friendbot_url,
                "UNUSED_SAC",
                "UNUSED_TO",
                1,
                |_sac: &str, funder_g: &str, _to: &str, _amount: i128| {
                    funder = Some(funder_g.to_owned());
                    Err::<InvokeContractArgs, _>(TestnetHelperError::new("the test stops here"))
                },
                |_account: &str| async { stop_here::<i64>() },
                |_xdr: String, _seed: Zeroizing<[u8; 32]>, _passphrase: &str| async {
                    stop_here::<String>()
                },
                |_signed: String| async { stop_here::<()>() },
            )
            .await;
            assert!(outcome.is_err(), "the invoke builder stops the helper");
            funders.push(funder.expect("the invoke builder saw the funder"));
        }
        assert_ne!(
            funders[0], zero_seed_g,
            "first funder must not use the zero seed"
        );
        assert_ne!(
            funders[1], zero_seed_g,
            "second funder must not use the zero seed"
        );
        assert_ne!(funders[0], funders[1], "the two funders must differ");
    }
}
