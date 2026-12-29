//! Prepares and signs a transfer whose fee the payee pays.
//!
//! The wallet signs only the authorization entry of one token transfer, never a
//! transaction. The transaction has a placeholder as its source, and the payee's
//! server puts in its own account.
//!
//! Before it returns the credential, the wallet simulates the transfer again
//! with the signed entry. The configured RPC endpoint therefore sees a signed
//! payment and must be trusted.

use std::{fmt, time::Instant};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest as _, Sha256};
use stellar_agent_core::{
    observability::redact_strkey_first5_last5,
    profile::caip2::TESTNET_PASSPHRASE,
    protocol_consts::{
        DEFAULT_CLASSIC_FEE_STROOPS, ESTIMATED_LEDGER_CLOSE_SECONDS, SPONSORED_PLACEHOLDER_SOURCE,
    },
};
use stellar_agent_network::{
    StellarRpcClient, operational,
    sep41::build_sep41_transfer_invoke,
    signing::Signer,
    simulated_resources::{
        FeeCeiling, SimulatedResources, check_simulated_resources, decode_simulation_results,
    },
};
use stellar_agent_sep43::signing::sign_soroban_auth_entry;
use stellar_agent_xdr_limits::untrusted_decode_limits;
use stellar_baselib::{
    account::{Account as BaselibAccount, AccountBehavior},
    transaction::TransactionBehavior,
    transaction_builder::{TransactionBuilder, TransactionBuilderBehavior},
};
use stellar_rpc_client::SimulateTransactionResponse;
use stellar_strkey::Strkey;
use stellar_xdr::{
    AccountId, ContractId, Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, HostFunction,
    InvokeContractArgs, InvokeHostFunctionOp, Limits, Memo, Operation, OperationBody,
    Preconditions, PublicKey, ReadXdr, ScAddress, ScBytes, ScMap, ScMapEntry, ScSymbol, ScVal,
    ScVec, SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanCredentials, StringM,
    TimeBounds, TimePoint, TransactionEnvelope, TransactionExt, Uint256, VecM, WriteXdr,
};

use crate::{
    SelectedChallenge,
    credential::{CredentialOutput, build_credential},
    error::{MppError, MppErrorCode},
    limits::{
        MAX_CHALLENGE_LIFETIME_SECS, MAX_ENCODED_XDR_BYTES, MAX_XDR_BYTES,
        MIN_CHALLENGE_LIFETIME_SECS,
    },
};

/// Simulates the transactions of a charge.
#[async_trait]
pub trait SponsoredRpc: Send + Sync {
    /// Simulates a transaction without submitting it. The transaction of a commit
    /// holds the signed authorization entry.
    ///
    /// # Errors
    ///
    /// Returns `network.rpc_credential_refused` when the endpoint refuses the
    /// credential, and `mpp.simulation_failed` otherwise. The text holds nothing
    /// from the endpoint.
    async fn simulate(
        &self,
        envelope: &TransactionEnvelope,
    ) -> Result<SimulateTransactionResponse, MppError>;

    /// Reads the sequence of the latest ledger the endpoint knows.
    ///
    /// # Errors
    ///
    /// Returns the error [`Self::simulate`] returns for a failed request.
    async fn latest_ledger(&self) -> Result<u32, MppError>;
}

/// Simulates through the RPC endpoint of the profile.
pub struct StellarSponsoredRpc {
    client: StellarRpcClient,
}

impl StellarSponsoredRpc {
    /// Uses `client`, which the caller must build from the wallet profile, so that
    /// it carries the profile's RPC credential.
    #[must_use]
    pub const fn new(client: StellarRpcClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl SponsoredRpc for StellarSponsoredRpc {
    async fn simulate(
        &self,
        envelope: &TransactionEnvelope,
    ) -> Result<SimulateTransactionResponse, MppError> {
        // The client retries a busy endpoint itself.
        self.client
            .simulate_transaction_envelope(envelope)
            .await
            .map_err(|error| MppError::from_read(&error, simulation_error))
    }

    async fn latest_ledger(&self) -> Result<u32, MppError> {
        self.client
            .read_latest_ledger(operational::readiness_deadline())
            .await
            .map_err(|error| MppError::from_read(&error, simulation_error))
    }
}

/// A simulated charge without a signature.
#[derive(Clone)]
pub struct PreparedSponsoredCharge {
    selected: SelectedChallenge,
    payer: String,
    pub(crate) invoke: InvokeContractArgs,
    pub(crate) auth_entry: SorobanAuthorizationEntry,
    latest_ledger: u32,
    simulated_fee_stroops: u32,
    artifact_hash: [u8; 32],
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
pub(crate) struct StoredPreparedCharge {
    selected: SelectedChallenge,
    payer: String,
    invoke_xdr: String,
    auth_entry_xdr: String,
    latest_ledger: u32,
    simulated_fee_stroops: u32,
    artifact_hash: [u8; 32],
}

impl StoredPreparedCharge {
    pub(crate) fn payer(&self) -> &str {
        &self.payer
    }

    pub(crate) const fn selected(&self) -> &SelectedChallenge {
        &self.selected
    }
}

impl PreparedSponsoredCharge {
    /// Returns the challenge that the charge pays.
    #[must_use]
    pub const fn selected(&self) -> &SelectedChallenge {
        &self.selected
    }

    /// Returns the G-strkey of the payer.
    #[must_use]
    pub fn payer(&self) -> &str {
        &self.payer
    }

    /// Returns the digest of the challenge, the payer, the call, the entry, the
    /// ledger and the fee. An approval binds it.
    #[must_use]
    pub const fn artifact_hash(&self) -> &[u8; 32] {
        &self.artifact_hash
    }

    /// Returns the latest ledger that the simulation reported.
    #[must_use]
    pub const fn latest_ledger(&self) -> u32 {
        self.latest_ledger
    }

    /// Returns the simulated fee in stroops, which the payee pays.
    #[must_use]
    pub const fn simulated_fee_stroops(&self) -> u32 {
        self.simulated_fee_stroops
    }

    pub(crate) fn to_stored(&self) -> Result<StoredPreparedCharge, MppError> {
        Ok(StoredPreparedCharge {
            selected: self.selected.clone(),
            payer: self.payer.clone(),
            invoke_xdr: self
                .invoke
                .to_xdr_base64(Limits::none())
                .map_err(|_error| simulation_error())?,
            auth_entry_xdr: self
                .auth_entry
                .to_xdr_base64(Limits::none())
                .map_err(|_error| simulation_error())?,
            latest_ledger: self.latest_ledger,
            simulated_fee_stroops: self.simulated_fee_stroops,
            artifact_hash: self.artifact_hash,
        })
    }

    pub(crate) fn from_stored(stored: StoredPreparedCharge) -> Result<Self, MppError> {
        if stored.invoke_xdr.len() > MAX_ENCODED_XDR_BYTES
            || stored.auth_entry_xdr.len() > MAX_ENCODED_XDR_BYTES
        {
            return Err(simulation_error());
        }
        stored.selected.context().validate()?;
        let invoke: InvokeContractArgs = decode_bounded_xdr(&stored.invoke_xdr)?;
        let auth_entry: SorobanAuthorizationEntry = decode_bounded_xdr(&stored.auth_entry_xdr)?;
        let payer = payer_sc_address(&stored.payer)?;
        validate_auth_entry(&auth_entry, &payer, &invoke)?;
        let expected_hash = prepared_artifact_hash(
            &stored.selected,
            &stored.payer,
            &invoke,
            &auth_entry,
            stored.latest_ledger,
            stored.simulated_fee_stroops,
        )?;
        if expected_hash != stored.artifact_hash {
            return Err(simulation_error());
        }
        Ok(Self {
            selected: stored.selected,
            payer: stored.payer,
            invoke,
            auth_entry,
            latest_ledger: stored.latest_ledger,
            simulated_fee_stroops: stored.simulated_fee_stroops,
            artifact_hash: stored.artifact_hash,
        })
    }
}

impl fmt::Debug for PreparedSponsoredCharge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedSponsoredCharge")
            .field("payer", &redact_strkey_first5_last5(&self.payer))
            .field("latest_ledger", &self.latest_ledger)
            .field("artifact_hash", &hex::encode(self.artifact_hash))
            .field("transaction", &"[redacted]")
            .finish()
    }
}

/// Simulates the unsigned transfer and checks the answer.
///
/// It takes no signer, so it cannot sign. The simulation must return exactly one
/// authorization entry: the payer's, unsigned, for this transfer and without a
/// nested call.
///
/// # Errors
///
/// - `mpp.network_forbidden` for a network other than testnet, before any
///   request
/// - `mpp.challenge_invalid` when `payer` is not a G-strkey
/// - `network.rpc_credential_refused` when the endpoint refuses the credential
/// - `mpp.simulation_failed` when the simulation fails otherwise or its answer
///   breaks a check
pub async fn prepare_sponsored(
    selected: SelectedChallenge,
    payer: &str,
    network_passphrase: &str,
    rpc: &(dyn SponsoredRpc + Send + Sync),
) -> Result<PreparedSponsoredCharge, MppError> {
    require_testnet(network_passphrase)?;
    let payer_address = payer_sc_address(payer)?;
    let contract = contract_id(selected.request().currency())?;
    let recipient = recipient_sc_address(selected.request().recipient())?;
    let invoke = build_sep41_transfer_invoke(
        contract,
        payer_address.clone(),
        recipient,
        selected.request().amount(),
    )
    .map_err(|_error| simulation_error())?;
    let operation = invoke_operation(invoke.clone(), VecM::default());
    let envelope = build_envelope(
        operation,
        selected.effective_expires_at(),
        DEFAULT_CLASSIC_FEE_STROOPS,
        None,
    )?;
    inspect_envelope(
        &envelope,
        &invoke,
        &[],
        selected.effective_expires_at(),
        false,
    )?;

    let response = rpc.simulate(&envelope).await?;
    validate_simulation_response(&response)?;
    let mut results = decode_simulation_results(&response).map_err(|_error| simulation_error())?;
    if results.len() != 1 {
        return Err(simulation_error());
    }
    let result = results.pop().ok_or_else(simulation_error)?;
    if result.auth.len() != 1 {
        return Err(simulation_error());
    }
    let auth_entry = result
        .auth
        .into_iter()
        .next()
        .ok_or_else(simulation_error)?;
    validate_auth_entry(&auth_entry, &payer_address, &invoke)?;
    let simulated_fee_stroops = simulated_resources(&response)?.total_fee;
    let artifact_hash = prepared_artifact_hash(
        &selected,
        payer,
        &invoke,
        &auth_entry,
        response.latest_ledger,
        simulated_fee_stroops,
    )?;

    Ok(PreparedSponsoredCharge {
        selected,
        payer: payer.to_owned(),
        invoke,
        auth_entry,
        latest_ledger: response.latest_ledger,
        simulated_fee_stroops,
        artifact_hash,
    })
}

/// Signs the charge, simulates it with the signed entry and returns the
/// credential.
///
/// The caller must refuse a protected profile and claim the charge in the
/// store first. This function does not see whether another process signed the
/// same charge.
///
/// # Errors
///
/// - `mpp.network_forbidden` for a network other than testnet
/// - `mpp.challenge_expired` when too little time remains
/// - `mpp.signing_failed` when the signer is not the payer or does not sign
/// - `network.rpc_credential_refused` when the endpoint refuses the credential
/// - `mpp.simulation_failed` when the read of the latest ledger, the second
///   simulation or a check fails otherwise
/// - `mpp.credential_too_large` or `mpp.challenge_invalid` when the credential
///   cannot be encoded
///
/// After the signed entry may have left the wallet, the error names its
/// expiration ledger.
pub async fn commit_sponsored(
    prepared: PreparedSponsoredCharge,
    now_unix: i64,
    network_passphrase: &str,
    signer: &(dyn Signer + Send + Sync),
    rpc: &(dyn SponsoredRpc + Send + Sync),
) -> Result<CredentialOutput, MppError> {
    require_testnet(network_passphrase)?;
    let read = latest_ledger_for_commit(&prepared, now_unix, rpc).await?;
    commit_sponsored_staged(prepared, read, network_passphrase, signer, rpc)
        .await
        .map(|(credential, _)| credential)
        .map_err(|(error, _stage)| error)
}

/// The ledger read of one commit. The claim and the signature count from the
/// time after it, so a slow answer never extends the signature.
pub(crate) struct LedgerRead {
    /// The latest ledger that the endpoint reported.
    latest_ledger: u32,
    /// The time after the read (Unix seconds): the caller's time plus the whole
    /// seconds that the read took.
    pub(crate) finished_unix: i64,
    /// The seconds from `finished_unix` until the challenge expires, at most
    /// [`MAX_CHALLENGE_LIFETIME_SECS`]. Without this limit, a clock set back
    /// after the preparation would let the signature outlive every challenge the
    /// wallet accepts.
    remaining_secs: i64,
}

/// Reads the latest ledger, and how much of the challenge lifetime is left after
/// the read.
///
/// A challenge that is too close to its expiry is refused, at `now_unix` without
/// a request and otherwise after the read.
///
/// # Errors
///
/// Returns `mpp.challenge_expired` when less than
/// [`MIN_CHALLENGE_LIFETIME_SECS`] remain, `mpp.state_unavailable` when a time
/// is out of range, and the error of [`SponsoredRpc::latest_ledger`].
pub(crate) async fn latest_ledger_for_commit(
    prepared: &PreparedSponsoredCharge,
    now_unix: i64,
    rpc: &(dyn SponsoredRpc + Send + Sync),
) -> Result<LedgerRead, MppError> {
    let remaining_at = |unix: i64| {
        let remaining = prepared
            .selected
            .effective_expires_at()
            .checked_sub(unix)
            .ok_or_else(MppError::state_unavailable)?;
        if remaining < MIN_CHALLENGE_LIFETIME_SECS {
            return Err(MppError::new(
                MppErrorCode::ChallengeExpired,
                "challenge is expired or too close to expiry",
            ));
        }
        Ok(remaining)
    };
    remaining_at(now_unix)?;
    let began = Instant::now();
    let latest_ledger = rpc.latest_ledger().await?;
    let finished_unix = i64::try_from(began.elapsed().as_secs())
        .ok()
        .and_then(|elapsed| now_unix.checked_add(elapsed))
        .ok_or_else(MppError::state_unavailable)?;
    Ok(LedgerRead {
        latest_ledger,
        finished_unix,
        remaining_secs: remaining_at(finished_unix)?.min(MAX_CHALLENGE_LIFETIME_SECS),
    })
}

/// How far a commit got before it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitStage {
    /// Before the signing call. The secret key was not used.
    PreSigning,
    /// From the signing call until the second simulation is sent. The signed entry
    /// is still in the wallet.
    Signing,
    /// The second simulation was sent, or sending it failed. The endpoint may have
    /// the signed entry.
    Resimulation,
}

impl CommitStage {
    /// The value of `failure_stage` in the audit row.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::PreSigning => "pre_signing",
            Self::Signing => "signing",
            Self::Resimulation => "resimulation",
        }
    }

    /// Whether the secret key may have been used.
    pub(crate) fn key_access_began(self) -> bool {
        !matches!(self, Self::PreSigning)
    }
}

fn at(stage: CommitStage) -> impl FnOnce(MppError) -> (MppError, CommitStage) {
    move |error| (error, stage)
}

/// Does what [`commit_sponsored`] does after its ledger read, and tells how far a
/// failed commit got.
///
/// `read` comes from [`latest_ledger_for_commit`]. The lifetime of the signature
/// counts from its ledger, or from the ledger of the preparation when that one is
/// later. An endpoint can lag behind its own earlier answer.
pub(crate) async fn commit_sponsored_staged(
    mut prepared: PreparedSponsoredCharge,
    read: LedgerRead,
    network_passphrase: &str,
    signer: &(dyn Signer + Send + Sync),
    rpc: &(dyn SponsoredRpc + Send + Sync),
) -> Result<(CredentialOutput, stellar_agent_core::error::SignedRequest), (MppError, CommitStage)> {
    use CommitStage::{PreSigning, Resimulation, Signing};

    require_testnet(network_passphrase).map_err(at(PreSigning))?;
    let signer_key = signer
        .public_key()
        .await
        .map_err(|_error| (MppError::signing_failed(), PreSigning))?;
    if signer_key.to_string().as_str() != prepared.payer {
        return Err((MppError::signing_failed(), PreSigning));
    }
    let expiration_ledger = compute_expiration_ledger(
        prepared.latest_ledger.max(read.latest_ledger),
        read.remaining_secs,
    )
    .map_err(at(PreSigning))?;
    let nonce = match &mut prepared.auth_entry.credentials {
        SorobanCredentials::Address(credentials) => {
            credentials.signature_expiration_ledger = expiration_ledger;
            credentials.nonce
        }
        SorobanCredentials::SourceAccount
        | SorobanCredentials::AddressV2(_)
        | SorobanCredentials::AddressWithDelegates(_) => {
            return Err((simulation_error(), PreSigning));
        }
    };
    let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: Hash(Sha256::digest(network_passphrase.as_bytes()).into()),
        nonce,
        signature_expiration_ledger: expiration_ledger,
        invocation: prepared.auth_entry.root_invocation.clone(),
    });
    let preimage_xdr = preimage
        .to_xdr_base64(Limits::none())
        .map_err(|_error| (MppError::signing_failed(), PreSigning))?;

    let signature =
        sign_soroban_auth_entry(&preimage_xdr, signer, &signer_key, network_passphrase, None)
            .await
            .map_err(|_error| (MppError::signing_failed(), Signing))?;
    let signature: [u8; 64] = STANDARD
        .decode(signature)
        .map_err(|_error| (MppError::signing_failed(), Signing))?
        .try_into()
        .map_err(|_bytes: Vec<u8>| (MppError::signing_failed(), Signing))?;
    let payer_key = match Strkey::from_string(&prepared.payer) {
        Ok(Strkey::PublicKeyEd25519(key)) => key.0,
        _ => return Err((MppError::signing_failed(), Signing)),
    };
    let signature_value = account_signature_scval(&payer_key, &signature).map_err(at(Signing))?;
    let SorobanCredentials::Address(credentials) = &mut prepared.auth_entry.credentials else {
        return Err((simulation_error(), Signing));
    };
    credentials.signature = signature_value;
    let signed_entries = vec![prepared.auth_entry.clone()];
    let auth: VecM<SorobanAuthorizationEntry> = signed_entries
        .clone()
        .try_into()
        .map_err(|_error| (simulation_error(), Signing))?;
    let resim_envelope = build_envelope(
        invoke_operation(prepared.invoke.clone(), auth),
        prepared.selected.effective_expires_at(),
        DEFAULT_CLASSIC_FEE_STROOPS,
        None,
    )
    .map_err(at(Signing))?;
    inspect_envelope(
        &resim_envelope,
        &prepared.invoke,
        &signed_entries,
        prepared.selected.effective_expires_at(),
        false,
    )
    .map_err(at(Signing))?;

    // From here on, the endpoint may have the signed entry, also when the request
    // fails.
    let mut request = stellar_agent_core::error::SignedRequest {
        ledger: Some(expiration_ledger),
        tx_hash: None,
        envelope_hash: None,
    };
    match finish_after_send(prepared, rpc, &resim_envelope, signed_entries, &mut request).await {
        Ok(credential) => Ok((credential, request)),
        Err(mut error) => {
            error.request = Some(request);
            Err((error, Resimulation))
        }
    }
}

async fn finish_after_send(
    prepared: PreparedSponsoredCharge,
    rpc: &(dyn SponsoredRpc + Send + Sync),
    resim_envelope: &TransactionEnvelope,
    signed_entries: Vec<SorobanAuthorizationEntry>,
    request: &mut stellar_agent_core::error::SignedRequest,
) -> Result<CredentialOutput, MppError> {
    let response = rpc.simulate(resim_envelope).await?;
    validate_simulation_response(&response)?;
    validate_resimulation_auth(&response, &signed_entries)?;
    let resources = simulated_resources(&response)?;
    let data_size = resources
        .transaction_data
        .to_xdr(Limits::none())
        .map_err(|_error| simulation_error())?
        .len();
    if data_size > MAX_XDR_BYTES {
        return Err(simulation_error());
    }
    let final_auth: VecM<SorobanAuthorizationEntry> = signed_entries
        .clone()
        .try_into()
        .map_err(|_error| simulation_error())?;
    let final_envelope = build_envelope(
        invoke_operation(prepared.invoke.clone(), final_auth),
        prepared.selected.effective_expires_at(),
        resources.total_fee,
        Some(resources.transaction_data),
    )?;
    inspect_envelope(
        &final_envelope,
        &prepared.invoke,
        &signed_entries,
        prepared.selected.effective_expires_at(),
        true,
    )?;
    let transaction_xdr = final_envelope
        .to_xdr_base64(Limits::none())
        .map_err(|_error| simulation_error())?;
    request.envelope_hash = Some(stellar_agent_network::envelope_hash_hex(&transaction_xdr));
    build_credential(&prepared.selected, &prepared.payer, &transaction_xdr)
}

fn build_envelope(
    operation: Operation,
    expires_at: i64,
    fee: u32,
    soroban_data: Option<stellar_xdr::SorobanTransactionData>,
) -> Result<TransactionEnvelope, MppError> {
    let max_time = u64::try_from(expires_at).map_err(|_error| simulation_error())?;
    let mut source = placeholder_source_account()?;
    let mut builder = TransactionBuilder::new(
        &mut source,
        TESTNET_PASSPHRASE,
        Some(TimeBounds {
            min_time: TimePoint(0),
            max_time: TimePoint(max_time),
        }),
    );
    builder.fee(fee).add_operation(operation);
    let mut transaction = builder.build_for_simulation();
    transaction.soroban_data = soroban_data;
    transaction
        .to_envelope()
        .map_err(|_error| simulation_error())
}

fn invoke_operation(
    invoke: InvokeContractArgs,
    auth: VecM<SorobanAuthorizationEntry>,
) -> Operation {
    Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(invoke),
            auth,
        }),
    }
}

/// Decodes XDR of a stored charge within limits, although the store checked the
/// record's HMAC before.
fn decode_bounded_xdr<T: ReadXdr>(encoded: &str) -> Result<T, MppError> {
    T::from_xdr_base64(encoded, untrusted_decode_limits(encoded.len()))
        .map_err(|_error| simulation_error())
}

fn simulated_resources(
    response: &SimulateTransactionResponse,
) -> Result<SimulatedResources, MppError> {
    check_simulated_resources(response, DEFAULT_CLASSIC_FEE_STROOPS, FeeCeiling::Call)
        .map_err(|_error| simulation_error())
}

fn validate_simulation_response(response: &SimulateTransactionResponse) -> Result<(), MppError> {
    if response.error.is_some()
        || response.min_resource_fee == 0
        || response.transaction_data.is_empty()
        || response.transaction_data.len() > MAX_ENCODED_XDR_BYTES
        || response.results.len() != 1
        || response.results.iter().any(|result| {
            result.xdr.len() > MAX_ENCODED_XDR_BYTES
                || result
                    .auth
                    .iter()
                    .any(|entry| entry.len() > MAX_ENCODED_XDR_BYTES)
        })
    {
        return Err(simulation_error());
    }
    Ok(())
}

/// Requires that the second simulation returned the signed entry or none.
fn validate_resimulation_auth(
    response: &SimulateTransactionResponse,
    expected: &[SorobanAuthorizationEntry],
) -> Result<(), MppError> {
    let results = decode_simulation_results(response).map_err(|_error| simulation_error())?;
    let Some(result) = results.first() else {
        return Err(simulation_error());
    };
    if !result.auth.is_empty() && result.auth.as_slice() != expected {
        return Err(simulation_error());
    }
    Ok(())
}

/// Requires the payer's unsigned entry for exactly this transfer. The approval
/// and the policy know nothing of a nested call.
fn validate_auth_entry(
    entry: &SorobanAuthorizationEntry,
    payer: &ScAddress,
    invoke: &InvokeContractArgs,
) -> Result<(), MppError> {
    let SorobanCredentials::Address(credentials) = &entry.credentials else {
        return Err(simulation_error());
    };
    if &credentials.address != payer
        || credentials.signature_expiration_ledger != 0
        || !matches!(credentials.signature, ScVal::Void)
        || !entry.root_invocation.sub_invocations.is_empty()
        || entry.root_invocation.function != SorobanAuthorizedFunction::ContractFn(invoke.clone())
    {
        return Err(simulation_error());
    }
    Ok(())
}

/// Checks that the transaction holds only the transfer, and has no memo and no
/// signature.
fn inspect_envelope(
    envelope: &TransactionEnvelope,
    invoke: &InvokeContractArgs,
    auth: &[SorobanAuthorizationEntry],
    expires_at: i64,
    require_soroban_data: bool,
) -> Result<(), MppError> {
    let TransactionEnvelope::Tx(value) = envelope else {
        return Err(simulation_error());
    };
    let expected_source = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([0; 32])));
    let expected_max = u64::try_from(expires_at).map_err(|_error| simulation_error())?;
    let time_bounds = match &value.tx.cond {
        Preconditions::Time(bounds) => Some(bounds),
        Preconditions::V2(value) => value.time_bounds.as_ref(),
        Preconditions::None => None,
    };
    let Some(time_bounds) = time_bounds else {
        return Err(simulation_error());
    };
    if value.tx.source_account.clone().account_id() != expected_source
        || value.tx.seq_num.0 != 1
        || !value.signatures.is_empty()
        || !matches!(value.tx.memo, Memo::None)
        || time_bounds.min_time.0 != 0
        || time_bounds.max_time.0 != expected_max
        || value.tx.operations.len() != 1
        || require_soroban_data != matches!(value.tx.ext, TransactionExt::V1(_))
    {
        return Err(simulation_error());
    }
    let operation = value.tx.operations.first().ok_or_else(simulation_error)?;
    let OperationBody::InvokeHostFunction(host) = &operation.body else {
        return Err(simulation_error());
    };
    if operation.source_account.is_some()
        || host.host_function != HostFunction::InvokeContract(invoke.clone())
        || host.auth.as_slice() != auth
    {
        return Err(simulation_error());
    }
    Ok(())
}

fn prepared_artifact_hash(
    selected: &SelectedChallenge,
    payer: &str,
    invoke: &InvokeContractArgs,
    auth: &SorobanAuthorizationEntry,
    latest_ledger: u32,
    simulated_fee_stroops: u32,
) -> Result<[u8; 32], MppError> {
    let mut hash = Sha256::new();
    hash.update(b"stellar-agent-mpp-prepared:v1\0");
    update_length_prefixed(&mut hash, selected.challenge_digest());
    update_length_prefixed(&mut hash, payer.as_bytes());
    update_length_prefixed(
        &mut hash,
        &invoke
            .to_xdr(Limits::none())
            .map_err(|_error| simulation_error())?,
    );
    update_length_prefixed(
        &mut hash,
        &auth
            .to_xdr(Limits::none())
            .map_err(|_error| simulation_error())?,
    );
    update_length_prefixed(&mut hash, &latest_ledger.to_be_bytes());
    update_length_prefixed(&mut hash, &simulated_fee_stroops.to_be_bytes());
    Ok(hash.finalize().into())
}

pub(crate) fn update_length_prefixed(hash: &mut Sha256, value: &[u8]) {
    hash.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
    hash.update(value);
}

/// Builds the signature value of a classic account. The network requires the map
/// keys in this order.
fn account_signature_scval(key: &[u8; 32], signature: &[u8; 64]) -> Result<ScVal, MppError> {
    let public_key = ScMapEntry {
        key: symbol("public_key")?,
        val: ScVal::Bytes(ScBytes(
            key.to_vec()
                .try_into()
                .map_err(|_error| MppError::signing_failed())?,
        )),
    };
    let signature = ScMapEntry {
        key: symbol("signature")?,
        val: ScVal::Bytes(ScBytes(
            signature
                .to_vec()
                .try_into()
                .map_err(|_error| MppError::signing_failed())?,
        )),
    };
    let map = ScMap(
        vec![public_key, signature]
            .try_into()
            .map_err(|_error| MppError::signing_failed())?,
    );
    let vector = ScVec(
        vec![ScVal::Map(Some(map))]
            .try_into()
            .map_err(|_error| MppError::signing_failed())?,
    );
    Ok(ScVal::Vec(Some(vector)))
}

fn symbol(value: &str) -> Result<ScVal, MppError> {
    let string: StringM<32> = value
        .try_into()
        .map_err(|_error| MppError::signing_failed())?;
    Ok(ScVal::Symbol(ScSymbol(string)))
}

fn placeholder_source_account() -> Result<BaselibAccount, MppError> {
    BaselibAccount::new(SPONSORED_PLACEHOLDER_SOURCE, "0").map_err(|_error| simulation_error())
}

fn contract_id(value: &str) -> Result<ContractId, MppError> {
    match Strkey::from_string(value) {
        Ok(Strkey::Contract(contract)) => Ok(ContractId(Hash(contract.0))),
        _ => Err(simulation_error()),
    }
}

fn payer_sc_address(value: &str) -> Result<ScAddress, MppError> {
    match Strkey::from_string(value) {
        Ok(Strkey::PublicKeyEd25519(key)) => Ok(ScAddress::Account(AccountId(
            PublicKey::PublicKeyTypeEd25519(Uint256(key.0)),
        ))),
        _ => Err(MppError::new(
            MppErrorCode::ChallengeInvalid,
            "MPP payer must be a classic account",
        )),
    }
}

fn recipient_sc_address(value: &str) -> Result<ScAddress, MppError> {
    match Strkey::from_string(value) {
        Ok(Strkey::PublicKeyEd25519(key)) => Ok(ScAddress::Account(AccountId(
            PublicKey::PublicKeyTypeEd25519(Uint256(key.0)),
        ))),
        Ok(Strkey::Contract(contract)) => Ok(ScAddress::Contract(ContractId(Hash(contract.0)))),
        _ => Err(simulation_error()),
    }
}

/// Computes the last ledger at which the signed entry is valid.
///
/// It rounds down to whole ledgers, with a minimum of one. After the payee has
/// rebuilt the transaction, this is the only time limit that the wallet set.
///
/// An overflow is refused, because `latest_ledger` comes from the endpoint and a
/// saturated value would never expire.
fn compute_expiration_ledger(latest_ledger: u32, remaining_seconds: i64) -> Result<u32, MppError> {
    let seconds = u64::try_from(remaining_seconds).map_err(|_error| simulation_error())?;
    let ledgers = (seconds / u64::from(ESTIMATED_LEDGER_CLOSE_SECONDS)).max(1);
    u32::try_from(ledgers)
        .ok()
        .and_then(|ledgers| latest_ledger.checked_add(ledgers))
        .ok_or_else(simulation_error)
}

pub(crate) fn require_testnet(passphrase: &str) -> Result<(), MppError> {
    if passphrase != TESTNET_PASSPHRASE {
        return Err(MppError::network_forbidden());
    }
    Ok(())
}

const fn simulation_error() -> MppError {
    MppError::new(
        MppErrorCode::SimulationFailed,
        "sponsored transaction simulation failed validation",
    )
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::expect_used,
        clippy::panic,
        reason = "test fixtures use expect and panic for concise assertions"
    )]

    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use stellar_agent_network::signing::SoftwareSigningKey;
    use stellar_agent_network::simulated_resources::test_helpers::{
        deep_value, on_decode_fixture_stack,
    };
    use stellar_xdr::{SorobanAddressCredentials, SorobanAuthorizedInvocation};

    use super::*;
    use crate::{ChallengeInput, HttpRequestContext, select_and_validate};

    const CONTRACT: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
    const RECIPIENT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

    #[tokio::test]
    async fn sponsored_simulate_retries_busy() {
        for busy in [1, 4] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "latestLedger": 123, "minResourceFee": "100",
                        "results": [{"auth": [], "xdr": "AAAAAQ=="}]
                    }),
                ))
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(|request: &wiremock::Request| {
                    let body: serde_json::Value = request.body_json().expect("request");
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0", "id": body["id"],
                        "error": {"code": -32004, "message": "preflight queue full"}
                    }))
                })
                .with_priority(1)
                .up_to_n_times(busy)
                .mount(&server)
                .await;
            let mut account =
                stellar_baselib::account::Account::new(RECIPIENT, "0").expect("account");
            let envelope = TransactionBuilder::new(&mut account, TESTNET_PASSPHRASE, None)
                .fee(100_u32)
                .add_operation(Operation {
                    source_account: None,
                    body: OperationBody::Inflation,
                })
                .build_for_simulation()
                .to_envelope()
                .expect("envelope");
            let rpc =
                StellarSponsoredRpc::new(StellarRpcClient::new(&server.uri()).expect("client"));
            let result = rpc.simulate(&envelope).await;
            if busy == 1 {
                assert_eq!(result.expect("simulation").latest_ledger, 123);
            } else {
                let error = result.expect_err("busy refusal");
                assert_eq!(error.code(), simulation_error().code());
                assert_eq!(error.message(), simulation_error().message());
            }
            assert_eq!(
                server.received_requests().await.expect("requests").len(),
                if busy == 1 { 2 } else { 4 }
            );
        }
    }
    const TRANSACTION_DATA: &str = "AAAAAAAAAAIAAAAGAAAAAcwD/nT9D7Dc2LxRdab+2vEUF8B+XoN7mQW21oxPT8ALAAAAFAAAAAEAAAAHy8vNUZ8vyZ2ybPHW0XbSrRtP7gEWsJ6zDzcfY9P8z88AAAABAAAABgAAAAHMA/50/Q+w3Ni8UXWm/trxFBfAfl6De5kFttaMT0/ACwAAABAAAAABAAAAAgAAAA8AAAAHQ291bnRlcgAAAAASAAAAAAAAAAAg4dbAxsGAGICfBG3iT2cKGYQ6hK4sJWzZ6or1C5v6GAAAAAEAHfKyAAAFiAAAAIgAAAAAAAAAAw==";

    /// The nonce a simulation assigns to the payment entry of a fixture.
    pub(crate) const SIMULATED_NONCE: i64 = 7;

    /// The latest ledger in every simulation answer of [`DeterministicRpc`].
    pub(crate) const PREPARED_LEDGER: u32 = 1000;

    pub(crate) struct DeterministicRpc {
        calls: AtomicUsize,
        nonce: i64,
        payer: ScAddress,
        /// The simulation, counted from 1, whose field takes the value.
        edited: Option<(usize, &'static str, String)>,
        /// The latest ledger, or `None` for a read that fails.
        pub(crate) latest_ledger: Option<u32>,
        ledger_reads: AtomicUsize,
    }

    impl DeterministicRpc {
        fn new(payer: &str) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                nonce: SIMULATED_NONCE,
                payer: payer_sc_address(payer).expect("payer"),
                edited: None,
                latest_ledger: Some(PREPARED_LEDGER),
                ledger_reads: AtomicUsize::new(0),
            }
        }

        pub(crate) fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        pub(crate) fn ledger_read_count(&self) -> usize {
            self.ledger_reads.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl SponsoredRpc for DeterministicRpc {
        async fn simulate(
            &self,
            envelope: &TransactionEnvelope,
        ) -> Result<SimulateTransactionResponse, MppError> {
            let simulation = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let TransactionEnvelope::Tx(transaction) = envelope else {
                return Err(simulation_error());
            };
            let operation = transaction
                .tx
                .operations
                .first()
                .ok_or_else(simulation_error)?;
            let OperationBody::InvokeHostFunction(host) = &operation.body else {
                return Err(simulation_error());
            };
            let HostFunction::InvokeContract(invoke) = &host.host_function else {
                return Err(simulation_error());
            };
            let auth = if host.auth.is_empty() {
                let entry = SorobanAuthorizationEntry {
                    credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                        address: self.payer.clone(),
                        nonce: self.nonce,
                        signature_expiration_ledger: 0,
                        signature: ScVal::Void,
                    }),
                    root_invocation: SorobanAuthorizedInvocation {
                        function: SorobanAuthorizedFunction::ContractFn(invoke.clone()),
                        sub_invocations: VecM::default(),
                    },
                };
                vec![
                    entry
                        .to_xdr_base64(Limits::none())
                        .map_err(|_| simulation_error())?,
                ]
            } else {
                Vec::new()
            };
            let mut response = serde_json::json!({
                "transactionData": TRANSACTION_DATA,
                "minResourceFee": "1000",
                "results": [{
                    "auth": auth,
                    "xdr": ScVal::Void.to_xdr_base64(Limits::none()).map_err(|_| simulation_error())?
                }],
                "latestLedger": PREPARED_LEDGER
            });
            if let Some((edited, field, value)) = &self.edited
                && *edited == simulation
            {
                response[field] = value.as_str().into();
            }
            serde_json::from_value(response).map_err(|_| simulation_error())
        }

        async fn latest_ledger(&self) -> Result<u32, MppError> {
            self.ledger_reads.fetch_add(1, Ordering::SeqCst);
            self.latest_ledger.ok_or_else(simulation_error)
        }
    }

    pub(crate) fn selected_challenge(now: i64) -> SelectedChallenge {
        selected_challenge_for_resource(now, "https://merchant.example/checkout")
    }

    /// Formats Unix seconds as the RFC 3339 `expires` value of a challenge.
    pub(crate) fn rfc3339(unix_seconds: i64) -> String {
        let seconds = u64::try_from(unix_seconds).expect("timestamp in range");
        stellar_agent_core::timefmt::format_rfc3339_utc(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds),
        )
    }

    /// The HTTP charge challenge `id` for `resource`, carrying `expires` only
    /// when `expires_unix` names one.
    pub(crate) fn challenge_input(
        id: &str,
        resource: &str,
        expires_unix: Option<i64>,
    ) -> ChallengeInput {
        let request = serde_json::json!({
            "amount": "10000000",
            "currency": CONTRACT,
            "methodDetails": {"feePayer": true, "network": "stellar:testnet"},
            "recipient": RECIPIENT
        });
        let encoded = URL_SAFE_NO_PAD
            .encode(crate::json::canonical_json(&request).expect("canonical challenge request"));
        let context =
            HttpRequestContext::new("https://merchant.example", "POST", resource, None, None)
                .expect("valid request context");
        let expires = expires_unix.map_or_else(String::new, |unix_seconds| {
            format!(", expires=\"{}\"", rfc3339(unix_seconds))
        });
        ChallengeInput::Http {
            www_authenticate: vec![format!(
                "Payment id=\"{id}\", realm=\"merchant.example\", method=\"stellar\", intent=\"charge\", request={encoded}{expires}"
            )],
            selected_challenge_id: None,
            context,
        }
    }

    pub(crate) fn selected_challenge_for_resource(now: i64, resource: &str) -> SelectedChallenge {
        selected_challenge_with_expiry(now, resource, now + MAX_CHALLENGE_LIFETIME_SECS)
    }

    fn selected_challenge_with_expiry(
        now: i64,
        resource: &str,
        expires_unix: i64,
    ) -> SelectedChallenge {
        select_and_validate(
            &challenge_input("challenge-1", resource, Some(expires_unix)),
            now,
        )
        .expect("valid selected challenge")
    }

    pub(crate) async fn prepared_fixture(
        now: i64,
    ) -> (
        PreparedSponsoredCharge,
        SoftwareSigningKey,
        DeterministicRpc,
    ) {
        prepared_fixture_for_resource(now, "https://merchant.example/checkout").await
    }

    /// A prepare at `now` of the one fixture challenge that expires at
    /// `expires_unix`: repeating it at a later clock repeats the challenge.
    pub(crate) async fn prepared_fixture_expiring(
        now: i64,
        expires_unix: i64,
    ) -> (
        PreparedSponsoredCharge,
        SoftwareSigningKey,
        DeterministicRpc,
    ) {
        prepared_fixture_for_selected(selected_challenge_with_expiry(
            now,
            "https://merchant.example/checkout",
            expires_unix,
        ))
        .await
    }

    pub(crate) async fn prepared_fixture_for_resource(
        now: i64,
        resource: &str,
    ) -> (
        PreparedSponsoredCharge,
        SoftwareSigningKey,
        DeterministicRpc,
    ) {
        prepared_fixture_for_selected(selected_challenge_for_resource(now, resource)).await
    }

    pub(crate) async fn prepared_fixture_for_selected(
        selected: SelectedChallenge,
    ) -> (
        PreparedSponsoredCharge,
        SoftwareSigningKey,
        DeterministicRpc,
    ) {
        prepared_fixture_with_nonce(selected, SIMULATED_NONCE).await
    }

    pub(crate) async fn prepared_fixture_with_nonce(
        selected: SelectedChallenge,
        nonce: i64,
    ) -> (
        PreparedSponsoredCharge,
        SoftwareSigningKey,
        DeterministicRpc,
    ) {
        let signer = SoftwareSigningKey::new_from_bytes([1; 32]);
        let payer = signer.public_key().await.expect("public key").to_string();
        let rpc = DeterministicRpc {
            nonce,
            ..DeterministicRpc::new(&payer)
        };
        let prepared = prepare_sponsored(selected, &payer, TESTNET_PASSPHRASE, &rpc)
            .await
            .expect("prepare fixture");
        (prepared, signer, rpc)
    }

    #[test]
    fn expiration_floors_to_the_challenge_window_and_refuses_an_overflow() {
        for (seconds, ledger) in [(1, 101), (6, 101), (300, 160)] {
            assert_eq!(
                compute_expiration_ledger(100, seconds).expect("ledger in range"),
                ledger
            );
        }
        for (latest_ledger, seconds) in [(u32::MAX - 1, 300), (100, i64::MAX), (100, -1)] {
            assert_eq!(
                compute_expiration_ledger(latest_ledger, seconds)
                    .expect_err("no bounded expiry")
                    .code(),
                "mpp.simulation_failed"
            );
        }
    }

    #[test]
    fn mainnet_is_refused_structurally() {
        let error = require_testnet("Public Global Stellar Network ; September 2015")
            .expect_err("mainnet must fail");
        assert_eq!(error.code(), "mpp.network_forbidden");
    }

    #[test]
    fn signature_value_has_expected_shape() {
        let value = account_signature_scval(&[1; 32], &[2; 64]).expect("fixed shape");
        let ScVal::Vec(Some(values)) = value else {
            panic!("expected vector")
        };
        assert_eq!(values.0.len(), 1);
    }

    #[tokio::test]
    async fn mainnet_refusal_makes_zero_rpc_calls() {
        let rpc = DeterministicRpc::new(RECIPIENT);
        let error = prepare_sponsored(
            selected_challenge(1_700_000_000),
            RECIPIENT,
            "Public Global Stellar Network ; September 2015",
            &rpc,
        )
        .await
        .expect_err("mainnet must be refused");
        assert_eq!(error.code(), "mpp.network_forbidden");
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 0);

        let (prepared, signer, rpc) = prepared_fixture(1_700_000_000).await;
        let error = commit_sponsored(
            prepared,
            1_700_000_001,
            "Public Global Stellar Network ; September 2015",
            &signer,
            &rpc,
        )
        .await
        .expect_err("a mainnet commit must be refused");
        assert_eq!(error.code(), "mpp.network_forbidden");
        assert_eq!(rpc.ledger_read_count(), 0);
    }

    /// The signature counts its lifetime from the later of the ledger read at
    /// the commit and the ledger of the preparation.
    #[tokio::test]
    async fn the_signature_lifetime_counts_from_the_later_ledger() {
        let now = 1_700_000_000;
        for (read, base) in [
            (PREPARED_LEDGER + 48, PREPARED_LEDGER + 48),
            (PREPARED_LEDGER - 1, PREPARED_LEDGER),
        ] {
            let (prepared, signer, mut rpc) = prepared_fixture_expiring(now, now + 300).await;
            rpc.latest_ledger = Some(read);
            let CredentialOutput::Http { authorization } =
                commit_sponsored(prepared, now + 240, TESTNET_PASSPHRASE, &signer, &rpc)
                    .await
                    .expect("commit")
            else {
                panic!("HTTP challenge must produce HTTP credential")
            };
            // 60 of the 300 seconds remain: 12 ledgers.
            assert_eq!(signed_expiration(&authorization), base + 12);
        }
    }

    /// With a clock one hour before the preparation, the signature lives as
    /// long as the longest challenge and no longer.
    #[tokio::test]
    async fn a_clock_set_back_does_not_extend_the_signature_lifetime() {
        let now = 1_700_000_000;
        let (prepared, signer, rpc) = prepared_fixture(now).await;
        let CredentialOutput::Http { authorization } =
            commit_sponsored(prepared, now - 3_600, TESTNET_PASSPHRASE, &signer, &rpc)
                .await
                .expect("commit")
        else {
            panic!("HTTP challenge must produce HTTP credential")
        };
        assert_eq!(
            signed_expiration(&authorization),
            compute_expiration_ledger(PREPARED_LEDGER, MAX_CHALLENGE_LIFETIME_SECS)
                .expect("ledger in range")
        );
    }

    /// The signature expiration ledger of the entry in an HTTP credential.
    pub(crate) fn signed_expiration(authorization: &str) -> u32 {
        let credential = crate::credential::tests::decode_authorization(authorization);
        let transaction = credential["payload"]["transaction"]
            .as_str()
            .expect("transaction credential");
        let TransactionEnvelope::Tx(envelope) =
            TransactionEnvelope::from_xdr_base64(transaction, Limits::none())
                .expect("payment envelope")
        else {
            panic!("v1 envelope")
        };
        let OperationBody::InvokeHostFunction(host) = &envelope.tx.operations[0].body else {
            panic!("contract invocation")
        };
        let SorobanCredentials::Address(credentials) = &host.auth[0].credentials else {
            panic!("address credentials")
        };
        credentials.signature_expiration_ledger
    }

    /// The decoded [`TRANSACTION_DATA`].
    fn fixture_data() -> stellar_xdr::SorobanTransactionData {
        stellar_xdr::SorobanTransactionData::from_xdr_base64(TRANSACTION_DATA, Limits::none())
            .expect("fixture data")
    }

    #[test]
    fn a_resimulation_result_that_does_not_decode_is_a_failed_simulation() {
        let response = SimulateTransactionResponse {
            results: vec![stellar_rpc_client::SimulateHostFunctionResultRaw {
                auth: vec![],
                xdr: "AAAA".to_owned(),
            }],
            ..Default::default()
        };
        let error = validate_resimulation_auth(&response, &[])
            .expect_err("an undecodable result must be refused");
        assert_eq!(error.code(), "mpp.simulation_failed");
    }

    #[test]
    fn preparation_rejects_transaction_data_of_excess_depth() {
        on_decode_fixture_stack(|| {
            let mut data = fixture_data();
            data.resources.footprint.read_only = vec![stellar_xdr::LedgerKey::ContractData(
                stellar_xdr::LedgerKeyContractData {
                    contract: ScAddress::Contract(ContractId(Hash([3; 32]))),
                    key: deep_value(),
                    durability: stellar_xdr::ContractDataDurability::Persistent,
                },
            )]
            .try_into()
            .expect("one footprint key");
            let encoded = data.to_xdr_base64(Limits::none()).expect("fixture XDR");
            let rpc = DeterministicRpc {
                edited: Some((1, "transactionData", encoded)),
                ..DeterministicRpc::new(RECIPIENT)
            };
            let error = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("fixture runtime")
                .block_on(prepare_sponsored(
                    selected_challenge(1_700_000_000),
                    RECIPIENT,
                    TESTNET_PASSPHRASE,
                    &rpc,
                ))
                .expect_err("deep footprint must be refused");
            assert_eq!(error.code(), "mpp.simulation_failed");
        });
    }

    /// A minimum resource fee above the ceiling, one below the 3 stroops
    /// [`TRANSACTION_DATA`] embeds, and data that does not decode refuse on
    /// each simulation.
    #[tokio::test]
    async fn fees_and_transaction_data_are_checked_on_both_simulations() {
        let now = 1_700_000_000;
        for (field, value) in [
            ("minResourceFee", "10000001"),
            ("minResourceFee", "2"),
            ("transactionData", "AAAA"),
        ] {
            let edited = |simulation| Some((simulation, field, value.to_owned()));
            let (prepared, signer, mut rpc) = prepared_fixture(now).await;
            rpc.edited = edited(2);
            let (error, stage) = commit_sponsored_staged(
                prepared,
                LedgerRead {
                    latest_ledger: PREPARED_LEDGER,
                    finished_unix: now,
                    remaining_secs: MAX_CHALLENGE_LIFETIME_SECS,
                },
                TESTNET_PASSPHRASE,
                &signer,
                &rpc,
            )
            .await
            .expect_err("the re-simulation must be refused");
            assert_eq!(error.code(), "mpp.simulation_failed", "{field} {value}");
            assert_eq!(stage, CommitStage::Resimulation, "{field} {value}");

            let payer = signer.public_key().await.expect("public key").to_string();
            let rpc = DeterministicRpc {
                edited: edited(1),
                ..DeterministicRpc::new(&payer)
            };
            let error =
                prepare_sponsored(selected_challenge(now), &payer, TESTNET_PASSPHRASE, &rpc)
                    .await
                    .expect_err("the first simulation must be refused");
            assert_eq!(error.code(), "mpp.simulation_failed", "{field} {value}");
        }
    }

    #[tokio::test]
    async fn sponsored_prepare_and_commit_builds_one_shot_credential() {
        let (prepared, signer, mut rpc) = prepared_fixture(1_700_000_000).await;
        // The re-simulation embeds zero, and the payment embeds its minimum.
        let mut data = fixture_data();
        data.resource_fee = 0;
        rpc.edited = Some((
            2,
            "transactionData",
            data.to_xdr_base64(Limits::none()).expect("fixture XDR"),
        ));
        data.resource_fee = 1000;
        let payer = signer.public_key().await.expect("public key").to_string();
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 1);
        assert_eq!(prepared.simulated_fee_stroops(), 1_100);

        let credential =
            commit_sponsored(prepared, 1_700_000_001, TESTNET_PASSPHRASE, &signer, &rpc)
                .await
                .expect("commit");
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 2);
        let CredentialOutput::Http { authorization } = credential else {
            panic!("HTTP challenge must produce HTTP credential")
        };
        let encoded = crate::credential::tests::decode_authorization(&authorization);
        let transaction = encoded["payload"]["transaction"]
            .as_str()
            .expect("transaction credential");
        let TransactionEnvelope::Tx(envelope) =
            TransactionEnvelope::from_xdr_base64(transaction, Limits::none())
                .expect("payment envelope")
        else {
            panic!("v1 envelope")
        };
        assert_eq!(envelope.tx.fee, 1100);
        assert_eq!(envelope.tx.ext, stellar_xdr::TransactionExt::V1(data));
        assert_eq!(
            encoded["source"],
            format!("did:pkh:stellar:testnet:{payer}")
        );
    }
}
