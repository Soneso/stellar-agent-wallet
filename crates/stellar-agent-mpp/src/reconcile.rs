//! Checks on the ledger what became of a transaction that carries a charge.

use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use stellar_agent_core::hex::redact_hex_first8_last8;
use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
use stellar_agent_network::{StellarRpcClient, submit::compute_local_tx_hash_hex};
use stellar_xdr::{
    FeeBumpTransactionInnerTx, Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization,
    HostFunction, Limits, Memo, MuxedAccount, OperationBody, Preconditions, PublicKey, ScVal,
    SorobanCredentials, TimePoint, TransactionEnvelope, TransactionExt,
    TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
    TransactionV1Envelope, Uint256, WriteXdr,
};

use crate::{AuthorizationRecord, LedgerOutcome, MppAuthorizationStore, MppError, MppErrorCode};

/// The status of a transaction as the endpoint reports it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionStatus {
    /// It succeeded.
    Success,
    /// It failed.
    Failed,
    /// The endpoint does not know it. It can still be pending or too old.
    NotFound,
}

/// What a [`ReconciliationRpc`] reports about one transaction. Nothing in it is
/// verified yet.
#[derive(Clone, Debug)]
pub struct TransactionObservation {
    /// The reported status.
    pub status: TransactionStatus,
    /// The ledger that holds the transaction.
    pub ledger: Option<u32>,
    /// The direct or fee-bump transaction, if the answer holds one.
    pub envelope: Option<TransactionEnvelope>,
}

/// Answers what the endpoint knows about a transaction.
///
/// [`reconcile_transaction`] checks the answer before anything is stored.
#[async_trait]
pub trait ReconciliationRpc: Send + Sync {
    /// Returns the endpoint's answer for a hash.
    async fn transaction(
        &self,
        transaction_hash: &[u8; 32],
    ) -> Result<TransactionObservation, MppError>;
}

/// Looks up transactions through the RPC endpoint of the profile.
///
/// It never decodes the result meta, so a meta that the wallet cannot decode does
/// not stop a reconciliation. It does not read the hash in the answer, because
/// [`reconcile_transaction`] computes the hash from the envelope.
pub struct StellarReconciliationRpc {
    client: StellarRpcClient,
}

impl StellarReconciliationRpc {
    /// Uses `client`, which the caller must build from the wallet profile, so that
    /// it carries the profile's RPC credential.
    #[must_use]
    pub const fn new(client: StellarRpcClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl ReconciliationRpc for StellarReconciliationRpc {
    async fn transaction(
        &self,
        transaction_hash: &[u8; 32],
    ) -> Result<TransactionObservation, MppError> {
        let record = self
            .client
            .get_transaction_raw(&stellar_xdr::Hash(*transaction_hash))
            .await
            .map_err(|error| MppError::from_read(&error, unavailable))?;
        let status = match record.status() {
            "SUCCESS" => TransactionStatus::Success,
            "FAILED" => TransactionStatus::Failed,
            "NOT_FOUND" => TransactionStatus::NotFound,
            _ => return Err(unavailable()),
        };
        let envelope = record.envelope().map_err(|_error| envelope_undecodable())?;
        Ok(TransactionObservation {
            status,
            ledger: record.ledger(),
            envelope,
        })
    }
}

/// A stored ledger outcome. It holds no full transaction hash.
#[derive(Clone, Debug, Serialize)]
pub struct ReconciliationResult {
    /// The authorization.
    pub authorization_id: String,
    /// `settled` or `failed`, for the named transaction.
    ///
    /// `failed` does not show that the charge stays unpaid; see
    /// [`crate::AuthorizationStatus::Failed`].
    pub outcome: String,
    /// The ledger of the transaction.
    pub ledger: u32,
    /// The first and last eight characters of the transaction hash.
    pub transaction_reference_redacted: String,
}

/// Looks up a transaction, checks that it carries the charge and stores the
/// outcome.
///
/// It works for each charge that the wallet may have signed. This includes one
/// whose credential was withheld, whose commit stopped, or that has expired.
///
/// The wallet itself checks the hash, the transfer, the expiry, the nonce, the
/// payer's signature and the submitter's signature. The nonce tells two charges
/// with the same terms apart. The status and the ledger are the endpoint's word.
///
/// When a receipt is stored, also one that arrives during the request, only the
/// transaction that it names is accepted.
///
/// `transaction_hash` names the transaction whose envelope the endpoint
/// returns. For a fee bump it is the hash of the outer or of the inner
/// transaction.
///
/// # Errors
///
/// - `mpp.reconciliation_unavailable` when the hash is not 64 lowercase hex
///   characters, the endpoint has no complete answer, the transaction is not
///   this charge, or a stored receipt names another transaction
/// - `network.rpc_credential_refused` when the endpoint refuses the credential
/// - the errors of [`MppAuthorizationStore::load`]
/// - the other errors of [`MppAuthorizationStore::record_ledger_outcome`]
pub async fn reconcile_transaction(
    state_store: &MppAuthorizationStore,
    authorization_id: &str,
    transaction_hash: &str,
    now_unix: i64,
    rpc: &(dyn ReconciliationRpc + Send + Sync),
) -> Result<ReconciliationResult, MppError> {
    let hash = parse_hash(transaction_hash)?;
    let record = state_store.load(authorization_id)?;
    let observation = rpc.transaction(&hash).await?;
    // Ledger 0 exists on no network, so it counts as a missing ledger.
    let ledger = observation
        .ledger
        .filter(|ledger| *ledger > 0)
        .ok_or_else(unavailable)?;
    let envelope = observation.envelope.as_ref().ok_or_else(unavailable)?;
    inspect_observed_envelope(&record, envelope, transaction_hash)?;
    let (outcome, outcome_name) = match observation.status {
        TransactionStatus::Success => (
            LedgerOutcome::Settled {
                ledger,
                reconciled_at: now_unix,
            },
            "settled",
        ),
        TransactionStatus::Failed => (
            LedgerOutcome::Failed {
                ledger,
                reconciled_at: now_unix,
            },
            "failed",
        ),
        TransactionStatus::NotFound => return Err(unavailable()),
    };
    state_store.record_ledger_outcome(authorization_id, transaction_hash, outcome, now_unix)?;
    Ok(ReconciliationResult {
        authorization_id: authorization_id.to_owned(),
        outcome: outcome_name.to_owned(),
        ledger,
        transaction_reference_redacted: redact_hex_first8_last8(transaction_hash),
    })
}

fn inspect_observed_envelope(
    record: &AuthorizationRecord,
    envelope: &TransactionEnvelope,
    transaction_hash: &str,
) -> Result<(), MppError> {
    let has_requested_hash = |envelope: &TransactionEnvelope| {
        compute_local_tx_hash_hex(envelope, TESTNET_PASSPHRASE)
            .map(|hash| hash == transaction_hash)
            .map_err(|_error| unavailable())
    };
    let (inner, requested) = match envelope {
        TransactionEnvelope::Tx(inner) => (inner, has_requested_hash(envelope)?),
        TransactionEnvelope::TxFeeBump(fee_bump) => {
            let FeeBumpTransactionInnerTx::Tx(inner) = &fee_bump.tx.inner_tx;
            (
                inner,
                has_requested_hash(envelope)?
                    || has_requested_hash(&TransactionEnvelope::Tx(inner.clone()))?,
            )
        }
        TransactionEnvelope::TxV0(_) => return Err(unavailable()),
    };
    if !requested {
        return Err(unavailable());
    }
    inspect_inner(record, inner)
}

/// Compares the transaction with the prepared charge. The source, the sequence
/// number, the fee and the resources are the payee's, so they are not compared.
fn inspect_inner(
    record: &AuthorizationRecord,
    envelope: &TransactionV1Envelope,
) -> Result<(), MppError> {
    let prepared = record.prepared_charge()?;
    let expected_expiry = u64::try_from(record.expires_at()).map_err(|_error| unavailable())?;
    let time_bounds = match &envelope.tx.cond {
        Preconditions::Time(bounds) => Some(bounds),
        Preconditions::V2(value) => value.time_bounds.as_ref(),
        Preconditions::None => None,
    };
    let Some(time_bounds) = time_bounds else {
        return Err(unavailable());
    };
    if envelope.tx.seq_num.0 <= 0
        || !matches!(envelope.tx.memo, Memo::None)
        || time_bounds.min_time != TimePoint(0)
        || time_bounds.max_time != TimePoint(expected_expiry)
        || envelope.tx.operations.len() != 1
        || !matches!(envelope.tx.ext, TransactionExt::V1(_))
    {
        return Err(unavailable());
    }
    verify_server_envelope_signature(envelope)?;
    let operation = envelope.tx.operations.first().ok_or_else(unavailable)?;
    let OperationBody::InvokeHostFunction(host) = &operation.body else {
        return Err(unavailable());
    };
    if operation.source_account.is_some()
        || host.host_function != HostFunction::InvokeContract(prepared.invoke.clone())
        || host.auth.len() != 1
    {
        return Err(unavailable());
    }
    let auth = host.auth.first().ok_or_else(unavailable)?;
    let SorobanCredentials::Address(credentials) = &auth.credentials else {
        return Err(unavailable());
    };
    let SorobanCredentials::Address(expected) = &prepared.auth_entry.credentials else {
        return Err(unavailable());
    };
    if credentials.address != expected.address
        || credentials.nonce != expected.nonce
        || credentials.signature_expiration_ledger == 0
        || matches!(credentials.signature, stellar_xdr::ScVal::Void)
        || auth.root_invocation != prepared.auth_entry.root_invocation
    {
        return Err(unavailable());
    }
    verify_address_signature(credentials, auth)
}

/// Requires that the submitter signed the transaction. The placeholder source of
/// the simulation is refused.
fn verify_server_envelope_signature(envelope: &TransactionV1Envelope) -> Result<(), MppError> {
    let MuxedAccount::Ed25519(Uint256(public_key)) = &envelope.tx.source_account else {
        return Err(unavailable());
    };
    if *public_key == [0; 32] || envelope.signatures.len() != 1 {
        return Err(unavailable());
    }
    let signature = envelope.signatures.first().ok_or_else(unavailable)?;
    if signature.hint.0 != public_key[28..] {
        return Err(unavailable());
    }
    let signature_bytes: [u8; 64] = signature
        .signature
        .as_slice()
        .try_into()
        .map_err(|_error| unavailable())?;
    let payload = TransactionSignaturePayload {
        network_id: Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into()),
        tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(envelope.tx.clone()),
    };
    let payload = payload
        .to_xdr(Limits::none())
        .map_err(|_error| unavailable())?;
    let digest: [u8; 32] = Sha256::digest(payload).into();
    VerifyingKey::from_bytes(public_key)
        .map_err(|_error| unavailable())?
        .verify_strict(&digest, &Signature::from_bytes(&signature_bytes))
        .map_err(|_error| unavailable())
}

/// Requires that the payer's own key signed the authorization entry for testnet.
fn verify_address_signature(
    credentials: &stellar_xdr::SorobanAddressCredentials,
    auth: &stellar_xdr::SorobanAuthorizationEntry,
) -> Result<(), MppError> {
    let ScVal::Vec(Some(signers)) = &credentials.signature else {
        return Err(unavailable());
    };
    if signers.len() != 1 {
        return Err(unavailable());
    }
    let ScVal::Map(Some(fields)) = &signers[0] else {
        return Err(unavailable());
    };
    if fields.len() != 2 {
        return Err(unavailable());
    }
    let mut public_key = None;
    let mut signature = None;
    for field in fields.iter() {
        let ScVal::Symbol(name) = &field.key else {
            return Err(unavailable());
        };
        match name.0.to_utf8_string_lossy().as_str() {
            "public_key" => {
                let ScVal::Bytes(value) = &field.val else {
                    return Err(unavailable());
                };
                public_key =
                    Some(<[u8; 32]>::try_from(value.0.as_slice()).map_err(|_error| unavailable())?);
            }
            "signature" => {
                let ScVal::Bytes(value) = &field.val else {
                    return Err(unavailable());
                };
                signature =
                    Some(<[u8; 64]>::try_from(value.0.as_slice()).map_err(|_error| unavailable())?);
            }
            _ => return Err(unavailable()),
        }
    }
    let public_key = public_key.ok_or_else(unavailable)?;
    let signature = signature.ok_or_else(unavailable)?;
    let stellar_xdr::ScAddress::Account(account) = &credentials.address else {
        return Err(unavailable());
    };
    let PublicKey::PublicKeyTypeEd25519(Uint256(account_key)) = &account.0;
    if public_key != *account_key {
        return Err(unavailable());
    }
    let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into()),
        nonce: credentials.nonce,
        signature_expiration_ledger: credentials.signature_expiration_ledger,
        invocation: auth.root_invocation.clone(),
    });
    let preimage = preimage
        .to_xdr(Limits::none())
        .map_err(|_error| unavailable())?;
    let digest: [u8; 32] = Sha256::digest(preimage).into();
    VerifyingKey::from_bytes(&public_key)
        .map_err(|_error| unavailable())?
        .verify_strict(&digest, &Signature::from_bytes(&signature))
        .map_err(|_error| unavailable())
}

fn parse_hash(value: &str) -> Result<[u8; 32], MppError> {
    if !stellar_agent_core::hex::is_lower_hex(value, stellar_agent_core::hex::SHA256_HEX_LEN) {
        return Err(unavailable());
    }
    hex::decode(value)
        .map_err(|_error| unavailable())?
        .try_into()
        .map_err(|_bytes: Vec<u8>| unavailable())
}

/// The uniform refusal when an answer does not prove the charge.
pub(crate) const fn unavailable() -> MppError {
    MppError::new(
        MppErrorCode::ReconciliationUnavailable,
        "ledger reconciliation could not verify the MPP transaction",
    )
}

const fn envelope_undecodable() -> MppError {
    MppError::new(
        MppErrorCode::ReconciliationUnavailable,
        "the ledger's transaction envelope could not be decoded",
    )
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::panic,
        reason = "test fixtures use concise assertions"
    )]

    use stellar_agent_network::signing::{SoftwareSigningKey, envelope_signing::attach_signature};
    use stellar_agent_test_support::signed_envelope::{
        MPP_RECEIPT, MPP_SERVER_SEED, MPP_TX_HASH, mpp_server_envelope, transaction_hash_hex,
    };
    use stellar_xdr::{
        FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt, ReadXdr, ScBytes,
        ScMap, ScVec,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::{
        ApprovalDisposition, AuthorizationStatus, CredentialOutput, persist_prepared_authorization,
        service::commit_authorization,
        sponsored::tests::{
            DeterministicRpc, SIMULATED_NONCE, prepared_fixture_with_nonce, selected_challenge,
        },
    };

    const NOW: i64 = 1_700_000_000;

    #[derive(Clone)]
    struct StaticRpc(TransactionObservation);

    struct FailingRpc;

    #[async_trait]
    impl ReconciliationRpc for StaticRpc {
        async fn transaction(
            &self,
            _transaction_hash: &[u8; 32],
        ) -> Result<TransactionObservation, MppError> {
            Ok(self.0.clone())
        }
    }

    /// Records a receipt for [`MPP_TX_HASH`] while the wallet waits for the
    /// answer.
    struct ReceiptDuringRequest<'a> {
        state: &'a MppAuthorizationStore,
        id: &'a str,
        answer: StaticRpc,
    }

    #[async_trait]
    impl ReconciliationRpc for ReceiptDuringRequest<'_> {
        async fn transaction(
            &self,
            transaction_hash: &[u8; 32],
        ) -> Result<TransactionObservation, MppError> {
            let receipt = crate::parse_receipt(&crate::ReceiptInput::Mcp {
                receipt: serde_json::from_str(MPP_RECEIPT).expect("receipt JSON"),
            })?;
            self.state.record_receipt(self.id, &receipt, NOW + 2)?;
            self.answer.transaction(transaction_hash).await
        }
    }

    #[async_trait]
    impl ReconciliationRpc for FailingRpc {
        async fn transaction(
            &self,
            _transaction_hash: &[u8; 32],
        ) -> Result<TransactionObservation, MppError> {
            Err(unavailable())
        }
    }

    async fn authorized_fixture(
        profile: &str,
    ) -> (TempDir, MppAuthorizationStore, String, TransactionEnvelope) {
        authorized_charge(profile, SIMULATED_NONCE).await
    }

    /// The fixture charge whose simulation assigns `nonce` to its entry.
    async fn authorized_charge(
        profile: &str,
        nonce: i64,
    ) -> (TempDir, MppAuthorizationStore, String, TransactionEnvelope) {
        let (directory, state, id, signer, rpc) = ready_charge(profile, nonce).await;
        let credential = commit_authorization(
            &state,
            None,
            None,
            &stellar_agent_core::approval::AttestationBinding::new("default", "stellar:testnet"),
            &id,
            NOW + 1,
            TESTNET_PASSPHRASE,
            &signer,
            &rpc,
            |_record, _prepared, _effects| Ok(()),
            |_authorized| Ok(()),
            |_withheld| {},
        )
        .await
        .expect("commit");
        let CredentialOutput::Http { authorization } = credential else {
            panic!("fixture must be HTTP")
        };
        let envelope = server_signed(&mpp_server_envelope(&authorization)).await;
        (directory, state, id, envelope)
    }

    /// The charge of [`authorized_charge`] before its commit, with its signer
    /// and RPC. The signature is deterministic, so the envelope of
    /// [`authorized_charge`] for the same `nonce` settles this charge too.
    async fn ready_charge(
        profile: &str,
        nonce: i64,
    ) -> (
        TempDir,
        MppAuthorizationStore,
        String,
        SoftwareSigningKey,
        DeterministicRpc,
    ) {
        let directory = TempDir::new().expect("tempdir");
        let state = crate::store::tests::test_store(directory.path().join("state"), [9; 32]);
        let (prepared, signer, rpc) =
            prepared_fixture_with_nonce(selected_challenge(NOW), nonce).await;
        let preview = persist_prepared_authorization(
            profile,
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist");
        (directory, state, preview.authorization_id, signer, rpc)
    }

    /// The unsigned `envelope_xdr` with the signature of the MPP server.
    async fn server_signed(envelope_xdr: &str) -> TransactionEnvelope {
        let signed = attach_signature(
            envelope_xdr,
            &SoftwareSigningKey::new_from_bytes(MPP_SERVER_SEED),
            TESTNET_PASSPHRASE,
        )
        .await
        .expect("server signature");
        TransactionEnvelope::from_xdr_base64(signed, Limits::none()).expect("transaction XDR")
    }

    fn observation(status: TransactionStatus, envelope: TransactionEnvelope) -> StaticRpc {
        StaticRpc(TransactionObservation {
            status,
            ledger: Some(1_234),
            envelope: Some(envelope),
        })
    }

    fn hash_of(envelope: &TransactionEnvelope) -> String {
        transaction_hash_hex(&encoded(envelope), TESTNET_PASSPHRASE)
    }

    fn encoded(envelope: &TransactionEnvelope) -> String {
        envelope
            .to_xdr_base64(Limits::none())
            .expect("envelope XDR")
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn direct_reconciliation_is_idempotent_across_timestamps() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, envelope) = authorized_fixture("direct").await;
        let hash = hash_of(&envelope);
        let rpc = observation(TransactionStatus::Success, envelope);
        let first = reconcile_transaction(&state, &id, &hash, NOW + 2, &rpc)
            .await
            .expect("first reconciliation");
        let second = reconcile_transaction(&state, &id, &hash, NOW + 20, &rpc)
            .await
            .expect("idempotent reconciliation");
        assert_eq!(first.outcome, "settled");
        assert_eq!(second.ledger, 1_234);
        assert_eq!(
            state.load(&id).expect("state").status(),
            AuthorizationStatus::Settled
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_fee_bump_reconciles_by_its_inner_and_its_outer_hash() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, envelope) = authorized_fixture("fee-bump").await;
        let inner_hash = hash_of(&envelope);
        let TransactionEnvelope::Tx(inner) = envelope else {
            panic!("fixture must be v1")
        };
        let outer = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
            tx: FeeBumpTransaction {
                fee_source: MuxedAccount::Ed25519(Uint256([3; 32])),
                fee: 10_000,
                inner_tx: FeeBumpTransactionInnerTx::Tx(inner),
                ext: FeeBumpTransactionExt::V0,
            },
            signatures: Vec::new().try_into().expect("empty signatures"),
        });
        let outer_hash = hash_of(&outer);
        // The endpoint reports the outer hash for both requests.
        let server =
            serve_transaction(&[&inner_hash, &outer_hash], &outer_hash, &encoded(&outer)).await;
        let rpc =
            StellarReconciliationRpc::new(StellarRpcClient::new(&server.uri()).expect("client"));
        for hash in [inner_hash, outer_hash] {
            let result = reconcile_transaction(&state, &id, &hash, NOW + 2, &rpc)
                .await
                .expect("fee bump reconciliation");
            assert_eq!(result.outcome, "settled");
        }
    }

    /// Two charges with the same payer, terms and expiry differ only in the
    /// nonce of their entry. The settlement of one does not settle the other.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_settlement_with_another_nonce_is_rejected() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, _envelope) = authorized_fixture("nonce").await;
        let (_other_directory, other_state, other_id, other_envelope) =
            authorized_charge("nonce", SIMULATED_NONCE + 1).await;
        let hash = hash_of(&other_envelope);
        let rpc = observation(TransactionStatus::Success, other_envelope);

        let error = reconcile_transaction(&state, &id, &hash, NOW + 2, &rpc)
            .await
            .expect_err("the other charge settled");
        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        assert_eq!(
            state.load(&id).expect("state").status(),
            AuthorizationStatus::Authorized
        );
        reconcile_transaction(&other_state, &other_id, &hash, NOW + 2, &rpc)
            .await
            .expect("the settlement proves its own charge");
    }

    /// The hash of the returned envelope decides, also when the endpoint
    /// reports the requested hash beside it.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_envelope_with_another_hash_than_requested_is_rejected() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, envelope) = authorized_fixture("other-hash").await;
        let server = serve_transaction(&[MPP_TX_HASH], MPP_TX_HASH, &encoded(&envelope)).await;
        let rpc =
            StellarReconciliationRpc::new(StellarRpcClient::new(&server.uri()).expect("client"));

        let error = reconcile_transaction(&state, &id, MPP_TX_HASH, NOW + 2, &rpc)
            .await
            .expect_err("the envelope is another transaction");
        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        assert_eq!(
            state.load(&id).expect("state").status(),
            AuthorizationStatus::Authorized
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_receipt_for_another_transaction_during_the_request_is_a_mismatch() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, envelope) = authorized_fixture("late-receipt").await;
        let hash = hash_of(&envelope);
        let rpc = ReceiptDuringRequest {
            state: &state,
            id: &id,
            answer: observation(TransactionStatus::Success, envelope),
        };

        let error = reconcile_transaction(&state, &id, &hash, NOW + 2, &rpc)
            .await
            .expect_err("the receipt names another transaction");
        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        let record = state.load(&id).expect("state");
        assert_eq!(record.status(), AuthorizationStatus::ReceiptObserved);
        assert_eq!(record.ledger_outcome(), &LedgerOutcome::Unknown);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn final_failure_is_recorded_independently_of_a_receipt() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, envelope) = authorized_fixture("failed").await;
        let hash = hash_of(&envelope);
        let result = reconcile_transaction(
            &state,
            &id,
            &hash,
            NOW + 2,
            &observation(TransactionStatus::Failed, envelope),
        )
        .await
        .expect("failed transaction is still a final observation");

        assert_eq!(result.outcome, "failed");
        let record = state.load(&id).expect("state");
        assert_eq!(record.status(), AuthorizationStatus::Failed);
        assert!(matches!(
            record.ledger_outcome(),
            LedgerOutcome::Failed { ledger: 1_234, .. }
        ));
    }

    /// The server's second transaction for the charge of `envelope`.
    async fn second_attempt(mut envelope: TransactionEnvelope) -> TransactionEnvelope {
        let TransactionEnvelope::Tx(inner) = &mut envelope else {
            panic!("fixture must be v1")
        };
        inner.tx.seq_num.0 += 1;
        inner.signatures = Vec::new().try_into().expect("empty signatures");
        server_signed(&encoded(&envelope)).await
    }

    /// A payee shows a failed transaction and settles with another. The record
    /// then tells that the charge is paid, and keeps the failure.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_settlement_after_a_failed_transaction_replaces_the_failure() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, failed) = authorized_fixture("failed-then-settled").await;
        let settled = second_attempt(failed.clone()).await;
        let (failed_hash, settled_hash) = (hash_of(&failed), hash_of(&settled));
        let failure = observation(TransactionStatus::Failed, failed);
        let mut settlement = observation(TransactionStatus::Success, settled);
        settlement.0.ledger = Some(1_240);
        let view = || {
            serde_json::to_value(
                crate::authorization_status(&state, &id, NOW + 5).expect("status view"),
            )
            .expect("view JSON")
        };

        reconcile_transaction(&state, &id, &failed_hash, NOW + 2, &failure)
            .await
            .expect("the failure is recorded");
        assert_eq!(view()["status"], "failed");
        assert!(view().get("superseded_failure").is_none());

        for now in [NOW + 3, NOW + 4] {
            let result = reconcile_transaction(&state, &id, &settled_hash, now, &settlement)
                .await
                .expect("the settlement is recorded, also on a repeat");
            assert_eq!(result.outcome, "settled");
            let view = view();
            assert_eq!(view["status"], "settled");
            assert_eq!(view["updated_at_unix"], NOW + 3);
            assert_eq!(
                view["ledger_outcome"],
                serde_json::json!({"outcome": "settled", "ledger": 1_240, "reconciled_at": NOW + 3})
            );
            assert_eq!(
                view["superseded_failure"],
                serde_json::json!({"outcome": "failed", "ledger": 1_234, "reconciled_at": NOW + 2})
            );
        }

        let error = reconcile_transaction(&state, &id, &failed_hash, NOW + 5, &failure)
            .await
            .expect_err("a failure does not replace a settlement");
        assert_eq!(error.code(), "mpp.receipt_conflict");
        assert_eq!(view()["status"], "settled");
    }

    /// A charge that failed before it was signed stays failed, and a receipt
    /// still binds the charge to its own transaction.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_settlement_replaces_no_unverified_failure_and_no_receipt() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, failed) = authorized_fixture("receipt-then-settled").await;
        let settled = second_attempt(failed.clone()).await;
        let (failed_hash, settled_hash) = (hash_of(&failed), hash_of(&settled));
        let settlement = observation(TransactionStatus::Success, settled);

        let (_unsigned_directory, unsigned, unsigned_id, ..) =
            ready_charge("failed-unsigned", SIMULATED_NONCE).await;
        unsigned.claim_ready(&unsigned_id, NOW + 1).expect("claim");
        unsigned.mark_failed(&unsigned_id, NOW + 1).expect("failed");
        let error =
            reconcile_transaction(&unsigned, &unsigned_id, &settled_hash, NOW + 3, &settlement)
                .await
                .expect_err("the wallet never signed this charge");
        assert_eq!(error.code(), "mpp.authorization_replayed");
        assert_eq!(
            unsigned.load(&unsigned_id).expect("state").status(),
            AuthorizationStatus::Failed
        );

        let receipt = crate::parse_receipt(&crate::ReceiptInput::Mcp {
            receipt: serde_json::json!({
                "method": "stellar",
                "reference": failed_hash,
                "status": "success",
                "timestamp": "2026-07-16T12:00:00Z"
            }),
        })
        .expect("receipt");
        state
            .record_receipt(&id, &receipt, NOW + 2)
            .expect("receipt");
        reconcile_transaction(
            &state,
            &id,
            &failed_hash,
            NOW + 3,
            &observation(TransactionStatus::Failed, failed),
        )
        .await
        .expect("the failure of the receipt's transaction");
        let error = reconcile_transaction(&state, &id, &settled_hash, NOW + 4, &settlement)
            .await
            .expect_err("the receipt names another transaction");
        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        assert_eq!(
            state.load(&id).expect("state").status(),
            AuthorizationStatus::Failed
        );
    }

    /// A charge whose outcome is unclear settles when the ledger proves it: a
    /// withheld one, an interrupted one without a digest, and a paid one that
    /// prune closed. A charge that expired before its commit refuses.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_unclear_charge_settles_when_the_ledger_proves_it() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_paid_directory, paid, paid_id, envelope) = authorized_fixture("unclear-paid").await;
        let hash = hash_of(&envelope);
        let settlement = observation(TransactionStatus::Success, envelope);
        let expiry = paid.load(&paid_id).expect("record").expires_at();
        paid.prune(expiry).expect("prune");

        let (_withheld_directory, withheld, withheld_id, ..) =
            ready_charge("unclear-withheld", SIMULATED_NONCE).await;
        withheld.claim_ready(&withheld_id, NOW + 1).expect("claim");
        withheld
            .mark_delivery_pending(&withheld_id, [1; 32], NOW + 1)
            .expect("credential built");
        withheld
            .mark_authorized_withheld(&withheld_id, NOW + 1)
            .expect("withheld");

        let (_interrupted_directory, interrupted, interrupted_id, ..) =
            ready_charge("unclear-interrupted", SIMULATED_NONCE).await;
        interrupted
            .claim_ready(&interrupted_id, NOW + 1)
            .expect("claim");
        interrupted
            .mark_indeterminate(&interrupted_id, NOW + 1)
            .expect("interrupted");

        for (state, id, before) in [
            (&paid, &paid_id, AuthorizationStatus::ExpiredUnresolved),
            (
                &withheld,
                &withheld_id,
                AuthorizationStatus::AuthorizedWithheld,
            ),
            (
                &interrupted,
                &interrupted_id,
                AuthorizationStatus::Indeterminate,
            ),
        ] {
            assert_eq!(state.load(id).expect("state").status(), before);
            let result = reconcile_transaction(state, id, &hash, expiry + 1, &settlement)
                .await
                .expect("the ledger proves the charge");
            assert_eq!(result.outcome, "settled");
            let record = state.load(id).expect("the settled record loads from disk");
            assert_eq!(record.status(), AuthorizationStatus::Settled, "{before:?}");
            assert_eq!(
                record.credential_constructed(),
                before != AuthorizationStatus::Indeterminate
            );
        }

        let (_expired_directory, expired, expired_id, ..) =
            ready_charge("unclear-expired", SIMULATED_NONCE).await;
        expired.prune(expiry).expect("prune");
        let error = reconcile_transaction(&expired, &expired_id, &hash, expiry + 1, &settlement)
            .await
            .expect_err("the charge expired before it was signed");
        assert_eq!(error.code(), "mpp.authorization_replayed");
        assert_eq!(error.message(), "this MPP charge was never signed");
        assert_eq!(
            expired.load(&expired_id).expect("state").status(),
            AuthorizationStatus::ExpiredUnresolved
        );
    }

    /// The server can settle an interrupted charge after a failed transaction.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_interrupted_charge_keeps_a_failure_that_a_settlement_replaces() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, _state, _id, failed) = authorized_fixture("interrupted-twice").await;
        let settled = second_attempt(failed.clone()).await;
        let (_interrupted_directory, state, id, ..) =
            ready_charge("interrupted-twice", SIMULATED_NONCE).await;
        state.claim_ready(&id, NOW + 1).expect("claim");
        state.mark_indeterminate(&id, NOW + 1).expect("interrupted");

        for (status, envelope, expected) in [
            (
                TransactionStatus::Failed,
                failed,
                AuthorizationStatus::Failed,
            ),
            (
                TransactionStatus::Success,
                settled,
                AuthorizationStatus::Settled,
            ),
        ] {
            let hash = hash_of(&envelope);
            reconcile_transaction(&state, &id, &hash, NOW + 2, &observation(status, envelope))
                .await
                .expect("the ledger result is stored");
            assert_eq!(state.load(&id).expect("state").status(), expected);
        }
        let record = state.load(&id).expect("state");
        assert!(matches!(
            record.superseded_failure(),
            Some(LedgerOutcome::Failed { ledger: 1_234, .. })
        ));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn not_found_does_not_mutate_authorization_state() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, envelope) = authorized_fixture("not-found").await;
        let hash = hash_of(&envelope);
        let rpc = StaticRpc(TransactionObservation {
            status: TransactionStatus::NotFound,
            ledger: None,
            envelope: None,
        });
        let error = reconcile_transaction(&state, &id, &hash, NOW + 2, &rpc)
            .await
            .expect_err("not found is not final proof");

        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        let populated_not_found = observation(TransactionStatus::NotFound, envelope);
        let error = reconcile_transaction(&state, &id, &hash, NOW + 2, &populated_not_found)
            .await
            .expect_err("not found status must be refused even when fields are populated");
        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        let record = state.load(&id).expect("state");
        assert_eq!(record.status(), AuthorizationStatus::Authorized);
        assert!(matches!(record.ledger_outcome(), LedgerOutcome::Unknown));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn ledger_zero_does_not_mutate_authorization_state() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, envelope) = authorized_fixture("ledger-zero").await;
        let stored = || serde_json::to_value(state.load(&id).expect("state")).expect("record JSON");
        let before = stored();
        let hash = hash_of(&envelope);
        let mut rpc = observation(TransactionStatus::Success, envelope);
        rpc.0.ledger = Some(0);

        let error = reconcile_transaction(&state, &id, &hash, NOW + 2, &rpc)
            .await
            .expect_err("ledger 0 is not a final ledger");
        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        assert_eq!(stored(), before);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rpc_failure_does_not_mutate_authorization_state() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, _envelope) = authorized_fixture("rpc-failure").await;
        let error = reconcile_transaction(&state, &id, MPP_TX_HASH, NOW + 2, &FailingRpc)
            .await
            .expect_err("RPC failure must stay retryable");

        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        assert_eq!(
            state.load(&id).expect("state").status(),
            AuthorizationStatus::Authorized
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn mutated_authorization_signature_is_rejected() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, mut envelope) = authorized_fixture("mutated-signature").await;
        let TransactionEnvelope::Tx(inner) = &mut envelope else {
            panic!("fixture must be v1")
        };
        let mut operations = inner.tx.operations.to_vec();
        let OperationBody::InvokeHostFunction(host) = &mut operations[0].body else {
            panic!("fixture must invoke")
        };
        let mut auth = host.auth.to_vec();
        let SorobanCredentials::Address(credentials) = &mut auth[0].credentials else {
            panic!("fixture must use address credentials")
        };
        let ScVal::Vec(Some(signers)) = &credentials.signature else {
            panic!("signature vector")
        };
        let mut signer_values = signers.to_vec();
        let ScVal::Map(Some(fields)) = &signer_values[0] else {
            panic!("signature map")
        };
        let mut fields = fields.0.to_vec();
        let signature = fields
            .iter_mut()
            .find(|field| {
                matches!(&field.key, ScVal::Symbol(name) if name.0.to_utf8_string_lossy() == "signature")
            })
            .expect("signature field");
        let ScVal::Bytes(bytes) = &signature.val else {
            panic!("signature bytes")
        };
        let mut mutated = bytes.0.to_vec();
        mutated[0] ^= 1;
        signature.val = ScVal::Bytes(ScBytes(mutated.try_into().expect("bounded bytes")));
        signer_values[0] = ScVal::Map(Some(ScMap(fields.try_into().expect("bounded map"))));
        credentials.signature = ScVal::Vec(Some(ScVec(
            signer_values.try_into().expect("bounded signer vector"),
        )));
        host.auth = auth.try_into().expect("bounded auth");
        inner.tx.operations = operations.try_into().expect("bounded operations");
        // The server signs the changed transaction, so that only the payer's
        // signature is wrong.
        inner.signatures = Vec::new().try_into().expect("empty signatures");
        let envelope = server_signed(&encoded(&envelope)).await;

        let hash = hash_of(&envelope);
        let error = reconcile_transaction(
            &state,
            &id,
            &hash,
            NOW + 2,
            &observation(TransactionStatus::Success, envelope),
        )
        .await
        .expect_err("mutated signature must fail");
        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        assert_eq!(
            state.load(&id).expect("state").status(),
            AuthorizationStatus::Authorized
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn mutated_server_source_without_a_matching_signature_is_rejected() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, mut envelope) = authorized_fixture("mutated-server").await;
        let TransactionEnvelope::Tx(inner) = &mut envelope else {
            panic!("fixture must be v1")
        };
        inner.tx.source_account = MuxedAccount::Ed25519(Uint256([4; 32]));

        let hash = hash_of(&envelope);
        let error = reconcile_transaction(
            &state,
            &id,
            &hash,
            NOW + 2,
            &observation(TransactionStatus::Success, envelope),
        )
        .await
        .expect_err("server source and signature are one verified unit");
        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        assert_eq!(
            state.load(&id).expect("state").status(),
            AuthorizationStatus::Authorized
        );
    }

    /// Serves the `getTransaction` answer of a settlement for each of
    /// `requested_hashes`. It reports `reported_hash`, with a result meta of the
    /// unknown discriminant 99.
    async fn serve_transaction(
        requested_hashes: &[&str],
        reported_hash: &str,
        envelope_xdr: &str,
    ) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        for hash in requested_hashes {
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::body_partial_json(serde_json::json!({
                    "method": "getTransaction",
                    "params": {"hash": hash},
                })))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "status": "SUCCESS",
                        "txHash": reported_hash,
                        "ledger": 1_234,
                        "createdAt": "1700000000",
                        "envelopeXdr": envelope_xdr,
                        "resultMetaXdr": "AAAAYw==",
                    }),
                ))
                .mount(&server)
                .await;
        }
        server
    }

    /// The production RPC reconciles a SUCCESS answer whose result meta is a
    /// `TransactionMeta` with discriminant 99: status and ledger are read as
    /// received and only the envelope is decoded.
    #[tokio::test]
    #[serial_test::serial]
    async fn production_rpc_reconciles_with_undecodable_meta() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, envelope) = authorized_fixture("raw-meta").await;
        let hash = hash_of(&envelope);
        let server = serve_transaction(&[&hash], &hash, &encoded(&envelope)).await;
        let rpc =
            StellarReconciliationRpc::new(StellarRpcClient::new(&server.uri()).expect("client"));

        let result = reconcile_transaction(&state, &id, &hash, NOW + 2, &rpc)
            .await
            .expect("an answer whose meta does not decode still reconciles");

        assert_eq!(result.outcome, "settled");
        assert_eq!(result.ledger, 1_234);
        assert_eq!(
            state.load(&id).expect("state").status(),
            AuthorizationStatus::Settled
        );
    }

    /// An envelope the wallet cannot decode is refused with the typed
    /// reconciliation refusal naming the envelope, and nothing is recorded.
    #[tokio::test]
    #[serial_test::serial]
    async fn production_rpc_refuses_an_undecodable_envelope() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (_directory, state, id, _envelope) = authorized_fixture("raw-envelope").await;
        let server = serve_transaction(&[MPP_TX_HASH], MPP_TX_HASH, "AAAA").await;
        let rpc =
            StellarReconciliationRpc::new(StellarRpcClient::new(&server.uri()).expect("client"));

        let error = reconcile_transaction(&state, &id, MPP_TX_HASH, NOW + 2, &rpc)
            .await
            .expect_err("an undecodable envelope cannot be verified");

        assert_eq!(error.code(), "mpp.reconciliation_unavailable");
        assert_eq!(
            error.message(),
            "the ledger's transaction envelope could not be decoded"
        );
        assert_eq!(
            state.load(&id).expect("state").status(),
            AuthorizationStatus::Authorized
        );
    }
}
