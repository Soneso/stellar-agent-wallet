//! Checks that the signatures of an envelope were made for the endpoint's network.
//!
//! A signature covers the network id, but the envelope does not record it. The
//! check therefore hashes the transaction for a candidate network and verifies the
//! signature against the result.

use ed25519_dalek::{Signature as DalekSignature, VerifyingKey};
use sha2::{Digest, Sha256};
use stellar_agent_core::error::{MissingSignatures, NetworkError, ProtocolError, WalletError};
use stellar_xdr::{
    DecoratedSignature, FeeBumpTransactionInnerTx, Hash, MuxedAccount, Transaction,
    TransactionEnvelope, TransactionSignaturePayloadTaggedTransaction,
};
use tokio::time::Instant;

use crate::account::fetch_account_signers;
use crate::client::StellarRpcClient;
use crate::signing::payload::tagged_hash_for_network_id;
use crate::submit::MAINNET_PASSPHRASE;

const V0_UNSUPPORTED: &str = "legacy V0 transaction envelopes are not supported; \
                              use a V1 Tx or TxFeeBump envelope";

struct SignatureGroup<'a> {
    signatures: &'a [DecoratedSignature],
    tagged: TransactionSignaturePayloadTaggedTransaction,
    accounts: Vec<AccountRef>,
}

struct AccountRef {
    id: String,
    key: [u8; 32],
    /// Set when an earlier operation of the same transaction creates this account.
    ///
    /// Such an account has no ledger entry to read. The network accepts only the
    /// key of its account ID, because it checks all operation signatures before it
    /// applies the first operation.
    created_in_transaction: bool,
}

/// Refuses an envelope unless each signature on it was made for `endpoint_passphrase`.
///
/// This stops an envelope signed for one network from being sent as if it belonged
/// to another. `endpoint_passphrase` has to be confirmed by the endpoint itself, through
/// [`StellarRpcClient::endpoint_identity`] or [`StellarRpcClient::probe_endpoint`]. A value
/// that only the caller declares would defeat the check.
///
/// Each signature has to match a current ed25519 signer of a source account of its
/// transaction. Hash signers and pre-authorized transaction signers have no such
/// key, so the preimage of a hash signer is refused. Signer weights and thresholds
/// are left to the network.
///
/// Returns the `latestLedger` of the signer read. An ordinary submission is recorded
/// against this ledger, which saves another request.
///
/// # Errors
///
/// - [`NetworkError::EnvelopeUnsigned`] when a signature list is empty, before any request.
/// - [`NetworkError::EnvelopeSignedForMainnet`] when a signature fails for the
///   endpoint's network and verifies for mainnet.
/// - [`NetworkError::EnvelopeSignatureUnverifiable`] when a signature verifies for
///   neither network.
/// - [`NetworkError::AccountNotFound`] when a source account does not exist and no
///   earlier operation creates it.
/// - [`WalletError::Protocol`] for a legacy V0 envelope or a failed encoding.
/// - Any error of the signer read, which ends at `deadline`.
pub(crate) async fn verify_signature_network_binding(
    client: &StellarRpcClient,
    envelope: &TransactionEnvelope,
    endpoint_passphrase: &str,
    deadline: Instant,
) -> Result<u32, WalletError> {
    let groups = signature_groups(envelope)?;

    // Each list counts on its own. Otherwise the outer signature of a fee bump
    // could stand in for a missing inner one.
    if let Some(missing) = missing_signatures(&groups) {
        return Err(WalletError::Network(NetworkError::EnvelopeUnsigned {
            missing,
        }));
    }

    // The transaction source or fee source is never marked as created, so the list
    // is never empty.
    let mut accounts_to_fetch: Vec<String> = Vec::new();
    for group in &groups {
        for account in &group.accounts {
            if !account.created_in_transaction {
                accounts_to_fetch.push(account.id.clone());
            }
        }
    }
    let (signers_by_account, latest_ledger) =
        fetch_account_signers(client, &accounts_to_fetch, deadline).await?;

    let endpoint_network_id = network_id(endpoint_passphrase);
    let mainnet_network_id = network_id(MAINNET_PASSPHRASE);

    for group in &groups {
        let mut candidate_keys: Vec<[u8; 32]> = Vec::new();
        for account in &group.accounts {
            if account.created_in_transaction {
                candidate_keys.push(account.key);
            } else if let Some(keys) = signers_by_account.get(&account.id) {
                candidate_keys.extend_from_slice(keys);
            }
        }

        let endpoint_hash = tagged_hash_for_network_id(&endpoint_network_id, &group.tagged)?;
        let mainnet_hash = tagged_hash_for_network_id(&mainnet_network_id, &group.tagged)?;

        for signature in group.signatures {
            verify_one_signature(signature, &candidate_keys, &endpoint_hash, &mainnet_hash)?;
        }
    }

    Ok(latest_ledger)
}

fn missing_signatures(groups: &[SignatureGroup<'_>]) -> Option<MissingSignatures> {
    match groups {
        [transaction] if transaction.signatures.is_empty() => Some(MissingSignatures::Transaction),
        [outer, inner] => match (outer.signatures.is_empty(), inner.signatures.is_empty()) {
            (true, false) => Some(MissingSignatures::FeeBump),
            (false, true) => Some(MissingSignatures::Inner),
            (true, true) => Some(MissingSignatures::FeeBumpAndInner),
            (false, false) => None,
        },
        _ => None,
    }
}

/// Puts the outer transaction of a fee bump first, as [`missing_signatures`] expects.
fn signature_groups(
    envelope: &TransactionEnvelope,
) -> Result<Vec<SignatureGroup<'_>>, WalletError> {
    match envelope {
        TransactionEnvelope::Tx(v1) => Ok(vec![SignatureGroup {
            signatures: v1.signatures.as_slice(),
            tagged: TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone()),
            accounts: transaction_source_accounts(&v1.tx),
        }]),
        TransactionEnvelope::TxFeeBump(fb) => {
            let FeeBumpTransactionInnerTx::Tx(inner) = &fb.tx.inner_tx;
            Ok(vec![
                SignatureGroup {
                    signatures: fb.signatures.as_slice(),
                    tagged: TransactionSignaturePayloadTaggedTransaction::TxFeeBump(fb.tx.clone()),
                    accounts: vec![account_ref(&fb.tx.fee_source, false)],
                },
                SignatureGroup {
                    signatures: inner.signatures.as_slice(),
                    tagged: TransactionSignaturePayloadTaggedTransaction::Tx(inner.tx.clone()),
                    accounts: transaction_source_accounts(&inner.tx),
                },
            ])
        }
        TransactionEnvelope::TxV0(_) => Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: V0_UNSUPPORTED.to_owned(),
        })),
    }
}

/// Returns the accounts that authorize the transaction or one of its operations.
///
/// The transaction source supplies the sequence number, so it has to exist already
/// and is never marked as created.
fn transaction_source_accounts(tx: &Transaction) -> Vec<AccountRef> {
    let mut accounts = vec![account_ref(&tx.source_account, false)];
    for (index, op) in tx.operations.iter().enumerate() {
        let Some(source) = &op.source_account else {
            continue;
        };
        let key = muxed_account_key(source);
        if accounts.iter().any(|existing| existing.key == key) {
            continue;
        }
        accounts.push(account_ref(source, created_before_index(tx, index, &key)));
    }
    accounts
}

fn created_before_index(tx: &Transaction, index: usize, key: &[u8; 32]) -> bool {
    tx.operations.iter().take(index).any(|op| {
        let stellar_xdr::OperationBody::CreateAccount(create) = &op.body else {
            return false;
        };
        let stellar_xdr::PublicKey::PublicKeyTypeEd25519(destination) = &create.destination.0;
        destination.0 == *key
    })
}

fn account_ref(muxed: &MuxedAccount, created_in_transaction: bool) -> AccountRef {
    let key = muxed_account_key(muxed);
    AccountRef {
        id: format!("{}", stellar_strkey::ed25519::PublicKey(key)),
        key,
        created_in_transaction,
    }
}

/// Drops the mux id, because signers belong to the underlying account.
fn muxed_account_key(muxed: &MuxedAccount) -> [u8; 32] {
    match muxed {
        MuxedAccount::Ed25519(uint256) => uint256.0,
        MuxedAccount::MuxedEd25519(med) => med.ed25519.0,
    }
}

fn network_id(passphrase: &str) -> Hash {
    Hash(Sha256::digest(passphrase.as_bytes()).into())
}

/// Requires one signature to verify for the endpoint's network.
///
/// The hint is only 4 bytes, so the keys that match it are tried until one verifies. Strict
/// verification refuses small-order keys, under which one signature can fit several
/// payloads.
fn verify_one_signature(
    signature: &DecoratedSignature,
    candidate_keys: &[[u8; 32]],
    endpoint_hash: &[u8; 32],
    mainnet_hash: &[u8; 32],
) -> Result<(), WalletError> {
    let hint = signature.hint.0;
    let unverifiable = || WalletError::Network(NetworkError::EnvelopeSignatureUnverifiable);

    let candidates: Vec<&[u8; 32]> = candidate_keys
        .iter()
        .filter(|key| key[key.len() - hint.len()..] == hint)
        .collect();
    if candidates.is_empty() {
        return Err(unverifiable());
    }

    let Ok(sig_bytes) = <[u8; 64]>::try_from(signature.signature.0.as_slice()) else {
        return Err(unverifiable());
    };
    let dalek_signature = DalekSignature::from_bytes(&sig_bytes);

    for key in &candidates {
        if let Ok(verifying_key) = VerifyingKey::from_bytes(key)
            && verifying_key
                .verify_strict(endpoint_hash, &dalek_signature)
                .is_ok()
        {
            return Ok(());
        }
    }

    // A mainnet signature gets its own error, so the user learns which network it is for.
    for key in &candidates {
        if let Ok(verifying_key) = VerifyingKey::from_bytes(key)
            && verifying_key
                .verify_strict(mainnet_hash, &dalek_signature)
                .is_ok()
        {
            return Err(WalletError::Network(NetworkError::EnvelopeSignedForMainnet));
        }
    }

    Err(unverifiable())
}

/// Whether `signature` is the ed25519 signature of `key` over `payload`.
///
/// The verification is strict, so a small-order key never verifies.
pub(in crate::signing) fn signature_verifies(
    key: &[u8; 32],
    payload: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|verifying_key| {
        verifying_key
            .verify_strict(payload, &DalekSignature::from_bytes(signature))
            .is_ok()
    })
}

/// Whether `signer_key` signed this `Tx` envelope for `network_passphrase`.
///
/// `false` obliges a submission under a grant to refuse: the envelope then lacks
/// the signature that the grant authorizes. Any envelope other than a `Tx` gives `false`.
///
/// # Errors
///
/// [`WalletError::Protocol`] when the payload does not encode.
pub(crate) fn grant_signer_signed(
    envelope: &TransactionEnvelope,
    signer_key: &[u8; 32],
    network_passphrase: &str,
) -> Result<bool, WalletError> {
    let TransactionEnvelope::Tx(v1) = envelope else {
        return Ok(false);
    };
    let payload = tagged_hash_for_network_id(
        &network_id(network_passphrase),
        &TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone()),
    )?;
    Ok(v1.signatures.iter().any(|signature| {
        signature.hint.0 == signer_key[signer_key.len() - signature.hint.0.len()..]
            && <[u8; 64]>::try_from(signature.signature.0.as_slice())
                .is_ok_and(|bytes| signature_verifies(signer_key, &payload, &bytes))
    }))
}

/// Refuses a legacy V0 envelope, so that the caller can do so before its first request.
pub(crate) fn reject_v0_envelope(envelope: &TransactionEnvelope) -> Result<(), WalletError> {
    if matches!(envelope, TransactionEnvelope::TxV0(_)) {
        return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: V0_UNSUPPORTED.to_owned(),
        }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use stellar_xdr::{BytesM, DecoratedSignature, Signature, SignatureHint};

    use super::*;

    /// A signature that matches no signer is refused by the rule, with no
    /// rendering of its hint.
    #[test]
    fn unverifiable_signature_hint_stays_out_of_the_error() {
        let signature = DecoratedSignature {
            hint: SignatureHint([0xDE, 0xAD, 0xBE, 0xEF]),
            signature: Signature(BytesM::try_from(vec![0_u8; 64]).unwrap()),
        };
        let error = verify_one_signature(&signature, &[[1; 32]], &[2; 32], &[3; 32]).unwrap_err();
        assert_eq!(error.code(), "network.envelope_signature_unverifiable");
        assert_eq!(
            error.to_string(),
            "transaction_xdr must contain signatures that verify against a source-account signer \
             on the selected network; rebuild and sign the envelope for that network."
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&error, "deadbeef");
    }
}
