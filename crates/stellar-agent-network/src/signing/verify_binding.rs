//! Signature-network binding verification.
//!
//! A Stellar signature commits to a network: the SEP-23
//! `TransactionSignaturePayload` hashed by the signer carries
//! `network_id = SHA-256(passphrase)`, so the same transaction signed for two
//! networks produces two different signatures. Nothing in the wire format
//! records which network a signature was made for — it can only be recovered
//! by re-deriving the payload under a candidate network id and checking the
//! signature against it.
//!
//! [`verify_signature_network_binding`] performs that check for every
//! decorated signature on an envelope, against the ed25519 signers of the
//! accounts whose authority the transaction actually invokes. It is the
//! reason an envelope signed for one network cannot be submitted under
//! another's passphrase.
//!
//! # What is checked
//!
//! - Every decorated signature must verify under the network the endpoint
//!   serves, against some ed25519 signer of the relevant source accounts.
//! - A signature that instead verifies under the mainnet network id is a
//!   mainnet authorisation and is refused, whatever endpoint it was relayed to.
//! - A signature that verifies under neither is refused: an envelope carrying
//!   a signature this layer cannot account for is not submitted.
//! - A signature set with no signatures at all is refused before the round
//!   trip, per set: a fee-bump's outer and inner transactions each need one.
//!
//! # Which accounts are relevant
//!
//! For a `Tx` envelope, the transaction's own source account and every
//! distinct operation-level source account: an operation-level source
//! contributes its own authority and is signed for separately. For a
//! `TxFeeBump` envelope, the outer signatures answer to the fee source and the
//! inner signatures to the inner transaction's sources. Muxed accounts resolve
//! to the underlying G-account, which is where the signer set lives.
//!
//! An operation source that an earlier operation of the same transaction
//! creates is absent from the ledger when the envelope is submitted and
//! present when the operation applies. Its signer set at apply time is exactly
//! its own master key, which is the account id, so it is derived locally
//! rather than read. The CAP-33 sponsored-creation sandwich is built this way:
//! the new account signs the `EndSponsoringFutureReserves` operation that
//! names it as source, in the same transaction that creates it.
//!
//! Legacy `TxV0` envelopes are refused, matching the signing path.

use ed25519_dalek::{Signature as DalekSignature, VerifyingKey};
use stellar_agent_core::error::{NetworkError, ProtocolError, WalletError};
use stellar_xdr::{
    DecoratedSignature, FeeBumpTransactionInnerTx, MuxedAccount, Transaction, TransactionEnvelope,
    TransactionSignaturePayloadTaggedTransaction,
};
use tokio::time::Instant;

use crate::CheckedChain;
use crate::account::fetch_account_signers;
use crate::client::StellarRpcClient;
use crate::signing::payload::tagged_hash;
use crate::submit::MAINNET_PASSPHRASE;

/// The `Display` detail used when a legacy V0 envelope reaches a path that
/// only handles the SEP-23 tagged-transaction variants.
///
/// Identical to the signing path's rejection: V0 is not part of the SEP-23
/// tagged-transaction set, so neither signing nor binding verification can
/// construct a payload for it.
const V0_UNSUPPORTED: &str = "legacy V0 transaction envelopes are not supported; \
                              use a V1 Tx or TxFeeBump envelope";

/// One set of decorated signatures, the SEP-23 tagged transaction they cover,
/// and the accounts whose signers may have produced them.
struct SignatureGroup<'a> {
    signatures: &'a [DecoratedSignature],
    tagged: TransactionSignaturePayloadTaggedTransaction,
    accounts: Vec<AccountRef>,
}

/// One account whose authority a signature group may invoke.
struct AccountRef {
    /// The G-strkey, used to key the fetched signer sets.
    id: String,
    /// The account's own ed25519 key, which is also its master key.
    key: [u8; 32],
    /// Set when an earlier operation of the same transaction creates this
    /// account. Such an account has no ledger entry to read and, once created,
    /// exactly one signer: its master key.
    created_in_transaction: bool,
}

/// Verifies that every signature on `envelope` was produced under
/// `endpoint_passphrase`.
///
/// `endpoint_passphrase` must be the passphrase the RPC endpoint itself
/// reported, established by [`StellarRpcClient::endpoint_identity`] before
/// this call. Passing a caller-declared value that the endpoint has not
/// confirmed would verify the binding against the wrong network and defeat the
/// check.
///
/// Signer sets are fetched in a single bounded, retried `getLedgerEntries`
/// under `deadline`.
///
/// Returns that response's `latestLedger`: the endpoint's view of the chain
/// immediately before the send, which is the ledger the submission is recorded
/// against. `getNetwork` carries no ledger, so this is the read that supplies
/// it at no extra round trip.
///
/// # Errors
///
/// - [`NetworkError::EnvelopeUnsigned`] if any signature set on the envelope
///   is empty.
/// - [`NetworkError::EnvelopeSignedForMainnet`] if a signature verifies under
///   the mainnet network id.
/// - [`NetworkError::EnvelopeSignatureUnverifiable`] if a signature verifies
///   under neither network id for any gathered signer, including when no
///   gathered ed25519 signer matches its hint.
/// - [`NetworkError::AccountNotFound`] if a source account is absent from the
///   ledger and is not created by the transaction itself.
/// - [`WalletError::Protocol`] for a legacy V0 envelope or an XDR encode
///   failure.
pub(crate) async fn verify_signature_network_binding(
    client: &StellarRpcClient,
    envelope: &TransactionEnvelope,
    endpoint_passphrase: &str,
    deadline: Instant,
) -> Result<u32, WalletError> {
    let groups = signature_groups(envelope)?;

    // An unsigned envelope is the natural mistake after a build-only stage.
    // It carries no hint to report, so it gets its own refusal rather than
    // being reported as an unverifiable signature.
    //
    // Each group is checked on its own: a fee-bump whose outer transaction is
    // signed and whose inner transaction is not carries no authority for the
    // inner operations, and counting across groups would let the outer
    // signature stand in for the missing inner one.
    if groups.iter().any(|g| g.signatures.is_empty()) {
        return Err(WalletError::Network(NetworkError::EnvelopeUnsigned));
    }

    // One round trip covers every account that already exists. Accounts the
    // transaction creates have no entry to read; their master key is derived
    // below. Every group names at least one account that is not created here
    // (a transaction source, or a fee source), so this list is never empty.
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

    for group in &groups {
        // The candidate pool for a group is the union of its accounts' signer
        // sets: any of them could have produced any of the group's signatures,
        // and the hint narrows it further per signature.
        let mut candidate_keys: Vec<[u8; 32]> = Vec::new();
        for account in &group.accounts {
            if account.created_in_transaction {
                candidate_keys.push(account.key);
            } else if let Some(keys) = signers_by_account.get(&account.id) {
                candidate_keys.extend_from_slice(keys);
            }
        }

        let endpoint_hash = tagged_hash(&group.tagged, endpoint_passphrase)?;
        let mainnet_hash = tagged_hash(&group.tagged, MAINNET_PASSPHRASE)?;

        for signature in group.signatures {
            verify_one_signature(signature, &candidate_keys, &endpoint_hash, &mainnet_hash)?;
        }
    }

    Ok(latest_ledger)
}

/// Splits an envelope into the signature groups that must be verified, each
/// carrying the payload its signatures cover and the accounts that may have
/// signed it.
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

/// Returns the transaction's source account followed by every distinct
/// operation-level source account.
///
/// The transaction source always exists before the transaction applies — it
/// supplies the sequence number — so it is never marked as created here.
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

/// Returns true when an operation before `index` creates the account `key`.
///
/// Operations apply in order, so only a creation at a strictly earlier index
/// leaves the account present when the operation at `index` applies.
fn created_before_index(tx: &Transaction, index: usize, key: &[u8; 32]) -> bool {
    tx.operations.iter().take(index).any(|op| {
        let stellar_xdr::OperationBody::CreateAccount(create) = &op.body else {
            return false;
        };
        let stellar_xdr::PublicKey::PublicKeyTypeEd25519(destination) = &create.destination.0;
        destination.0 == *key
    })
}

/// Builds an [`AccountRef`] for the account a `MuxedAccount` resolves to.
fn account_ref(muxed: &MuxedAccount, created_in_transaction: bool) -> AccountRef {
    let key = muxed_account_key(muxed);
    AccountRef {
        id: format!("{}", stellar_strkey::ed25519::PublicKey(key)),
        key,
        created_in_transaction,
    }
}

/// Resolves a `MuxedAccount` to the 32 key bytes of the underlying account.
///
/// The mux id selects a sub-account for memo purposes; the signer set and the
/// ledger entry belong to the underlying G-account.
fn muxed_account_key(muxed: &MuxedAccount) -> [u8; 32] {
    match muxed {
        MuxedAccount::Ed25519(uint256) => uint256.0,
        MuxedAccount::MuxedEd25519(med) => med.ed25519.0,
    }
}

/// Classifies one decorated signature against the candidate signer keys.
///
/// The hint narrows the candidates to keys whose last four bytes match; a hint
/// collision is resolved by trying every match, so a colliding wrong key does
/// not shadow the right one. `verify_strict` rejects small-order and
/// non-canonical points, so a signature cannot be made to verify under an
/// attacker-chosen key.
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
        .filter(|key| key[28..32] == hint)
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

    // Not made for this network. Distinguish a mainnet authorisation, which is
    // structurally refused, from a signature this layer cannot place at all.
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

/// Whether `signature` is `key`'s ed25519 signature over `payload`.
///
/// Uses the strict verification of [`verify_signature_network_binding`], so a
/// small-order or non-canonical key never verifies.
pub(crate) fn signature_verifies(key: &[u8; 32], payload: &[u8; 32], signature: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|verifying_key| {
        verifying_key
            .verify_strict(payload, &DalekSignature::from_bytes(signature))
            .is_ok()
    })
}

/// Whether one signature on a `Tx` envelope is `signer_key`'s signature over
/// the transaction's payload on the checked chain `C`.
///
/// Derives the payload through the same SEP-23 [`tagged_hash`] helper used by
/// transaction signing under `C::CHAIN.network_passphrase()`. The check a
/// checked-chain submit grant adds to [`verify_signature_network_binding`],
/// which has already accounted for every signature on the envelope: the grant's
/// signer must be among them. Only signatures whose hint matches the key are
/// tried. Any other envelope kind has no such signature. Called from the
/// checked submission workflow (`crate::submit`) for both checked chains.
///
/// # Errors
///
/// [`WalletError::Protocol`] when the payload does not encode.
pub(crate) fn grant_signer_signed<C: CheckedChain>(
    envelope: &TransactionEnvelope,
    signer_key: &[u8; 32],
) -> Result<bool, WalletError> {
    let TransactionEnvelope::Tx(v1) = envelope else {
        return Ok(false);
    };
    let payload = tagged_hash(
        &TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone()),
        C::CHAIN.network_passphrase(),
    )?;
    Ok(v1.signatures.iter().any(|signature| {
        signature.hint.0 == signer_key[28..32]
            && <[u8; 64]>::try_from(signature.signature.0.as_slice())
                .is_ok_and(|bytes| signature_verifies(signer_key, &payload, &bytes))
    }))
}

/// Refuses a legacy V0 envelope with the same error the signing path uses.
///
/// Called before the endpoint identity probe so a V0 envelope costs no round
/// trip.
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

    /// Signing and verification share exact SEP-23 domain bytes across
    /// fixed vectors, same-chain checked signatures, cross-chain
    /// negatives, outer/inner fee-bump signatures, V0/unsigned/hint/strict-ed25519
    /// refusals, muxed base keys, earlier-created sponsored sources, and
    /// generic checked-chain `grant_signer_signed<C>`.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn signing_and_verification_share_exact_domain_bytes() {
        use std::time::Duration;

        use ed25519_dalek::{Signer as _, SigningKey};
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        use stellar_agent_test_support::signed_envelope::{
            SignedTestEnvelope, public_key_for_seed,
        };
        use stellar_xdr::{
            AccountId, CreateAccountOp, FeeBumpTransaction, FeeBumpTransactionEnvelope,
            FeeBumpTransactionExt, FeeBumpTransactionInnerTx, Limits, Memo, MuxedAccount,
            MuxedAccountMed25519, Operation, OperationBody, Preconditions, PublicKey, ReadXdr as _,
            SequenceNumber, Transaction, TransactionExt, TransactionV0, TransactionV0Envelope,
            TransactionV0Ext, TransactionV1Envelope, Uint256, VecM,
        };

        use crate::mainnet::MainnetConsumer;
        use crate::signing::SoftwareSigningKey;
        use crate::signing::envelope_signing::attach_signature_authorized;
        use crate::signing::payload::TxSigningPayload;
        use crate::signing::payload::tests::TESTNET_SIGNER_SEED;
        use crate::signing::payload::tests::checked_testnet::TestnetClassicFixture;
        use crate::submit::bytes_to_hex;

        // Independent literal transaction and fee-bump vectors match tagged_hash directly.
        const KAT_TX: &str = "fc59ffb4787862170d118466cb791eb39d1b81991409a4c3e2ac3c34bdd1c97d";
        const KAT_FEE_BUMP: &str =
            "89ac70849a33bb0e68b6bd431ee3cf8d08c6f8d3dcc54b6f505a604c7c52323c";

        let kat_inner = TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([0x11; 32])),
                fee: 100,
                seq_num: SequenceNumber(4242),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: VecM::default(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        };
        let kat_tx_tagged = TransactionSignaturePayloadTaggedTransaction::Tx(kat_inner.tx.clone());
        let kat_tx_hash = tagged_hash(&kat_tx_tagged, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(bytes_to_hex(&kat_tx_hash), KAT_TX);
        assert_eq!(
            *TxSigningPayload::for_envelope(
                &TransactionEnvelope::Tx(kat_inner.clone()),
                TESTNET_PASSPHRASE
            )
            .unwrap()
            .as_bytes(),
            kat_tx_hash
        );

        let kat_fb = FeeBumpTransaction {
            fee_source: MuxedAccount::Ed25519(Uint256([0x22; 32])),
            fee: 200,
            inner_tx: FeeBumpTransactionInnerTx::Tx(kat_inner.clone()),
            ext: FeeBumpTransactionExt::V0,
        };
        let kat_fb_tagged = TransactionSignaturePayloadTaggedTransaction::TxFeeBump(kat_fb.clone());
        let kat_fb_hash = tagged_hash(&kat_fb_tagged, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(bytes_to_hex(&kat_fb_hash), KAT_FEE_BUMP);
        assert_eq!(
            *TxSigningPayload::for_tagged(&kat_fb_tagged, TESTNET_PASSPHRASE)
                .unwrap()
                .as_bytes(),
            kat_fb_hash
        );

        // 2. Ordinary outer signatures do not change Tx bytes; fee-bump inner signatures DO change
        //    outer fee-bump bytes; outer fee-bump signatures do NOT change outer fee-bump bytes.
        let dummy_sig = DecoratedSignature {
            hint: SignatureHint([1, 2, 3, 4]),
            signature: Signature(BytesM::try_from(vec![0xaa; 64]).unwrap()),
        };
        let mut inner_with_sig = kat_inner.clone();
        inner_with_sig.signatures = vec![dummy_sig.clone()].try_into().unwrap();
        assert_eq!(
            *TxSigningPayload::for_envelope(
                &TransactionEnvelope::Tx(inner_with_sig.clone()),
                TESTNET_PASSPHRASE
            )
            .unwrap()
            .as_bytes(),
            kat_tx_hash,
            "outer Tx signatures must not change SEP-23 Tx bytes"
        );
        let fb_with_signed_inner = FeeBumpTransaction {
            inner_tx: FeeBumpTransactionInnerTx::Tx(inner_with_sig),
            ..kat_fb.clone()
        };
        let fb_signed_inner_hash = tagged_hash(
            &TransactionSignaturePayloadTaggedTransaction::TxFeeBump(fb_with_signed_inner.clone()),
            TESTNET_PASSPHRASE,
        )
        .unwrap();
        assert_ne!(
            fb_signed_inner_hash, kat_fb_hash,
            "inner signatures are committed inside TxFeeBump outer payload"
        );
        let fb_with_outer_sig = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
            tx: fb_with_signed_inner,
            signatures: vec![dummy_sig.clone()].try_into().unwrap(),
        });
        assert_eq!(
            *TxSigningPayload::for_envelope(&fb_with_outer_sig, TESTNET_PASSPHRASE)
                .unwrap()
                .as_bytes(),
            fb_signed_inner_hash,
            "outer fee-bump signatures must not change outer TxFeeBump bytes"
        );

        // 3. Same-chain real checked Testnet signature passes verify_signature_network_binding and
        //    grant_signer_signed::<Testnet>, while failing grant_signer_signed::<Mainnet>.
        let fx = TestnetClassicFixture::new("r6-verify-binding").await;
        let auth = fx.resolve_ordinary().await;
        let sw = SoftwareSigningKey::new_from_bytes(TESTNET_SIGNER_SEED);
        let signed_xdr = attach_signature_authorized(
            fx.source.envelope_xdr(),
            &sw,
            TESTNET_PASSPHRASE,
            MainnetConsumer::CliPay,
            &auth,
        )
        .await
        .unwrap();
        let checked_env =
            TransactionEnvelope::from_xdr_base64(&signed_xdr, Limits::none()).unwrap();
        let agent_key = public_key_for_seed(TESTNET_SIGNER_SEED);
        assert!(grant_signer_signed::<crate::Testnet>(&checked_env, &agent_key).unwrap());
        assert!(!grant_signer_signed::<crate::Mainnet>(&checked_env, &agent_key).unwrap());
        assert!(!grant_signer_signed::<crate::Testnet>(&checked_env, &[0x99; 32]).unwrap());
        assert!(!grant_signer_signed::<crate::Testnet>(&fb_with_outer_sig, &agent_key).unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        verify_signature_network_binding(&fx.client, &checked_env, TESTNET_PASSPHRASE, deadline)
            .await
            .unwrap();

        // Mainnet-signed envelope triggers EnvelopeSignedForMainnet under Testnet endpoint,
        // passes grant_signer_signed::<Mainnet>, and fails grant_signer_signed::<Testnet>.
        let mainnet_signed = SignedTestEnvelope::builder(TESTNET_SIGNER_SEED)
            .network_passphrase(MAINNET_PASSPHRASE)
            .build();
        let mainnet_env =
            TransactionEnvelope::from_xdr_base64(mainnet_signed.envelope_xdr(), Limits::none())
                .unwrap();
        assert!(grant_signer_signed::<crate::Mainnet>(&mainnet_env, &agent_key).unwrap());
        assert!(!grant_signer_signed::<crate::Testnet>(&mainnet_env, &agent_key).unwrap());
        let mainnet_err = verify_signature_network_binding(
            &fx.client,
            &mainnet_env,
            TESTNET_PASSPHRASE,
            deadline,
        )
        .await
        .unwrap_err();
        assert_eq!(mainnet_err.code(), "network.envelope_signed_for_mainnet");

        // 4. V0, unsigned Tx, unsigned fee-bump inner/outer, hint collision, wrong key, and
        //    strict-invalid (non-canonical / small-order) signature errors remain intact.
        let v0 = TransactionEnvelope::TxV0(TransactionV0Envelope {
            tx: TransactionV0 {
                source_account_ed25519: Uint256([1; 32]),
                fee: 100,
                seq_num: SequenceNumber(1),
                time_bounds: None,
                memo: Memo::None,
                operations: VecM::default(),
                ext: TransactionV0Ext::V0,
            },
            signatures: VecM::default(),
        });
        assert_eq!(
            verify_signature_network_binding(&fx.client, &v0, TESTNET_PASSPHRASE, deadline)
                .await
                .unwrap_err()
                .code(),
            "protocol.xdr_codec_failed"
        );
        assert!(!grant_signer_signed::<crate::Testnet>(&v0, &agent_key).unwrap());
        assert_eq!(
            verify_signature_network_binding(
                &fx.client,
                &fx.envelope,
                TESTNET_PASSPHRASE,
                deadline
            )
            .await
            .unwrap_err()
            .code(),
            "network.envelope_unsigned"
        );
        // Fee-bump with outer signature but empty inner signatures -> EnvelopeUnsigned.
        let fb_missing_inner = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
            tx: kat_fb.clone(),
            signatures: vec![dummy_sig.clone()].try_into().unwrap(),
        });
        assert_eq!(
            verify_signature_network_binding(
                &fx.client,
                &fb_missing_inner,
                TESTNET_PASSPHRASE,
                deadline
            )
            .await
            .unwrap_err()
            .code(),
            "network.envelope_unsigned"
        );
        // Fee-bump with inner signature but empty outer signatures -> EnvelopeUnsigned.
        let fb_missing_outer = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
            tx: FeeBumpTransaction {
                inner_tx: FeeBumpTransactionInnerTx::Tx(TransactionV1Envelope {
                    signatures: vec![dummy_sig].try_into().unwrap(),
                    ..kat_inner
                }),
                ..kat_fb
            },
            signatures: VecM::default(),
        });
        assert_eq!(
            verify_signature_network_binding(
                &fx.client,
                &fb_missing_outer,
                TESTNET_PASSPHRASE,
                deadline
            )
            .await
            .unwrap_err()
            .code(),
            "network.envelope_unsigned"
        );

        // Hint collision: colliding wrong key shares last 4 bytes with right key; right key verifies.
        let right_signing = SigningKey::from_bytes(&TESTNET_SIGNER_SEED);
        let right_key = right_signing.verifying_key().to_bytes();
        let mut colliding_key = [0x44u8; 32];
        colliding_key[28..32].copy_from_slice(&right_key[28..32]);
        let right_sig_bytes = right_signing.sign(&kat_tx_hash).to_bytes();
        let right_decorated = DecoratedSignature {
            hint: SignatureHint(right_key[28..32].try_into().unwrap()),
            signature: Signature(BytesM::try_from(right_sig_bytes.to_vec()).unwrap()),
        };
        verify_one_signature(
            &right_decorated,
            &[colliding_key, right_key],
            &kat_tx_hash,
            &[0xfe; 32],
        )
        .unwrap();
        // Strict-invalid small-order key (all zeros / identity point) never verifies.
        assert!(!signature_verifies(&[0u8; 32], &kat_tx_hash, &[0u8; 64]));
        assert_eq!(
            verify_one_signature(
                &DecoratedSignature {
                    hint: SignatureHint([0, 0, 0, 0]),
                    signature: Signature(BytesM::try_from(vec![0u8; 64]).unwrap()),
                },
                &[[0u8; 32]],
                &kat_tx_hash,
                &[0xfe; 32],
            )
            .unwrap_err()
            .code(),
            "network.envelope_signature_unverifiable"
        );

        // 5. Muxed base key + earlier-created sponsored source account (CreateAccount followed by
        //    op with new account as source) verified against mock RPC.
        let sponsor_signing = SigningKey::from_bytes(&TESTNET_SIGNER_SEED);
        let sponsor_key = sponsor_signing.verifying_key().to_bytes();
        let new_account_signing = SigningKey::from_bytes(&[0x55; 32]);
        let new_account_key = new_account_signing.verifying_key().to_bytes();
        let sponsored_tx = Transaction {
            source_account: MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
                id: 77,
                ed25519: Uint256(sponsor_key),
            }),
            fee: 200,
            seq_num: SequenceNumber(2),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![
                Operation {
                    source_account: None,
                    body: OperationBody::CreateAccount(CreateAccountOp {
                        destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                            new_account_key,
                        ))),
                        starting_balance: 10_000_000,
                    }),
                },
                Operation {
                    source_account: Some(MuxedAccount::Ed25519(Uint256(new_account_key))),
                    body: OperationBody::EndSponsoringFutureReserves,
                },
            ]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        };
        let sponsored_hash = tagged_hash(
            &TransactionSignaturePayloadTaggedTransaction::Tx(sponsored_tx.clone()),
            TESTNET_PASSPHRASE,
        )
        .unwrap();
        let sponsored_env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: sponsored_tx,
            signatures: vec![
                DecoratedSignature {
                    hint: SignatureHint(sponsor_key[28..32].try_into().unwrap()),
                    signature: Signature(
                        BytesM::try_from(sponsor_signing.sign(&sponsored_hash).to_bytes().to_vec())
                            .unwrap(),
                    ),
                },
                DecoratedSignature {
                    hint: SignatureHint(new_account_key[28..32].try_into().unwrap()),
                    signature: Signature(
                        BytesM::try_from(
                            new_account_signing
                                .sign(&sponsored_hash)
                                .to_bytes()
                                .to_vec(),
                        )
                        .unwrap(),
                    ),
                },
            ]
            .try_into()
            .unwrap(),
        });
        verify_signature_network_binding(&fx.client, &sponsored_env, TESTNET_PASSPHRASE, deadline)
            .await
            .unwrap();
    }
}
