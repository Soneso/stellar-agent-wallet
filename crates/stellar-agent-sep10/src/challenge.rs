//! Parser and validator for SEP-10 challenge transactions.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use ed25519_dalek::{Signature as DalekSignature, VerifyingKey};
use sha2::{Digest, Sha256};
use stellar_agent_core::protocol_consts::MAX_TRANSACTION_SIGNATURES;
use stellar_xdr::{
    Hash, Limits, MuxedAccount, Operation, OperationBody, ReadXdr, Transaction,
    TransactionEnvelope, TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
    TransactionV1Envelope, WriteXdr,
};

use crate::error::Sep10Error;

/// Size in bytes of the XDR type `String64`.
const MAX_MANAGE_DATA_KEY_LEN: usize = 64;

/// Length in bytes of the base64 form of a nonce.
const NONCE_ENCODED_LEN: usize = 64;

/// Length in bytes of a nonce.
const NONCE_RAW_LEN: usize = 48;

pub(crate) enum ChallengeEnvelopeDecodeError {
    Xdr(stellar_xdr::Error),
    NotV1(&'static str),
}

/// Decodes the envelope of a challenge under the limits for untrusted XDR.
pub(crate) fn decode_v1_challenge_envelope(
    xdr_b64: &str,
) -> Result<TransactionV1Envelope, ChallengeEnvelopeDecodeError> {
    let envelope = TransactionEnvelope::from_xdr_base64(
        xdr_b64,
        stellar_agent_xdr_limits::untrusted_decode_limits(xdr_b64.len()),
    )
    .map_err(ChallengeEnvelopeDecodeError::Xdr)?;

    match envelope {
        TransactionEnvelope::Tx(v1) => Ok(v1),
        TransactionEnvelope::TxV0(_) => Err(ChallengeEnvelopeDecodeError::NotV1("TxV0")),
        TransactionEnvelope::TxFeeBump(_) => Err(ChallengeEnvelopeDecodeError::NotV1("TxFeeBump")),
    }
}

/// Returns the network ID, the SHA-256 of the passphrase.
pub(crate) fn network_id(network_passphrase: &str) -> [u8; 32] {
    Sha256::digest(network_passphrase.as_bytes()).into()
}

/// Returns the hash that a signature of `tx` covers on the given network.
pub(crate) fn signature_payload_hash(
    tx: &Transaction,
    network_passphrase: &str,
) -> Result<[u8; 32], stellar_xdr::Error> {
    let network_id_hash = Hash(network_id(network_passphrase));
    let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
    let sig_payload = TransactionSignaturePayload {
        network_id: network_id_hash,
        tagged_transaction: tagged_tx,
    };
    let payload_bytes = sig_payload.to_xdr(Limits::none())?;
    Ok(Sha256::digest(&payload_bytes).into())
}

/// A SEP-10 challenge that passed [`Challenge::parse_and_validate`].
///
/// The account and the memo are not compared with a request here.
/// [`Sep10Client::fetch_challenge`](crate::Sep10Client::fetch_challenge) does that.
///
/// The time bounds can run out after the validation. [`Challenge::check_time`]
/// checks them again.
#[derive(Debug, Clone)]
pub struct Challenge {
    /// The validated envelope as base64 XDR, as the server sent it. The login signs
    /// the transaction in it, so it must not be changed after validation.
    pub envelope_xdr: String,

    /// The server key, whose signature was verified.
    pub(super) server_account: stellar_strkey::ed25519::PublicKey,

    pub(super) web_auth_domain: String,

    /// Source account of the first operation, a G-strkey or an M-strkey.
    pub(super) client_account: String,

    pub(super) memo: stellar_xdr::Memo,

    /// First second at which the challenge is valid, in Unix seconds.
    pub(super) min_time: u64,

    /// First second at which the challenge is expired, in Unix seconds.
    pub(super) max_time: u64,
}

impl Challenge {
    /// Parses a challenge and checks that signing it is safe.
    ///
    /// The checks and their reasons:
    ///
    /// - Sequence number zero: the signed transaction can never run on the ledger.
    /// - Server key as source, with a valid signature: the holder of that key
    ///   issued the challenge.
    /// - Home domain and web auth domain as expected: a server cannot pass on the
    ///   challenge of another service.
    /// - Time bounds around `now_unix`: the server refuses an expired challenge. A
    ///   caller that signs later calls [`Challenge::check_time`] first.
    /// - `ManageData` operations only: the transaction would move no funds.
    /// - A 48-byte nonce, the size that SEP-10 requires.
    ///
    /// The caller must compare the account and the memo with its request.
    ///
    /// `expected_server_signing_key` is the `SIGNING_KEY` from the `stellar.toml` of
    /// the home domain. It must not come from the answer that carries the challenge.
    /// `now_unix` is in Unix seconds and must be below the upper time bound.
    ///
    /// # Errors
    ///
    /// Returns the first failed check, in this order:
    ///
    /// - [`Sep10Error::XdrDecodeError`]
    /// - [`Sep10Error::InvalidSequenceNumber`]
    /// - [`Sep10Error::InvalidTimeBounds`], [`Sep10Error::ChallengeNotYetValid`], or
    ///   [`Sep10Error::ChallengeExpired`]
    /// - [`Sep10Error::InvalidSourceAccount`]
    /// - [`Sep10Error::MissingOperations`] or [`Sep10Error::InvalidFirstOperation`]
    /// - [`Sep10Error::InvalidManageDataKey`]
    /// - [`Sep10Error::InvalidNonceLength`] or [`Sep10Error::InvalidNonceFormat`]
    /// - [`Sep10Error::UnexpectedOperationSource`],
    ///   [`Sep10Error::WebAuthDomainMismatch`], or
    ///   [`Sep10Error::InvalidClientDomainOp`], in the order of the operations
    /// - [`Sep10Error::MissingWebAuthDomainOp`]
    /// - [`Sep10Error::MissingServerSignature`], [`Sep10Error::XdrDecodeError`] for a
    ///   full signature list, or [`Sep10Error::InvalidServerSignature`]
    pub fn parse_and_validate(
        xdr_b64: &str,
        network_passphrase: &str,
        expected_home_domain: &str,
        expected_web_auth_domain: &str,
        expected_server_signing_key: &str,
        now_unix: u64,
    ) -> Result<Self, Sep10Error> {
        // The limits keep a crafted chain of nested `sub_invocations` from
        // exhausting the stack.
        let v1_envelope = decode_v1_challenge_envelope(xdr_b64).map_err(|err| match err {
            ChallengeEnvelopeDecodeError::Xdr(e) => Sep10Error::XdrDecodeError {
                detail: format!("TransactionEnvelope decode failed: {e}"),
            },
            ChallengeEnvelopeDecodeError::NotV1(kind) => Sep10Error::XdrDecodeError {
                detail: format!(
                    "SEP-10 challenge must be TransactionEnvelope::Tx (V1), got {kind}"
                ),
            },
        })?;
        let tx = &v1_envelope.tx;

        // A transaction with sequence number zero can never run on the ledger.
        let seq_num: i64 = tx.seq_num.0;
        if seq_num != 0 {
            return Err(Sep10Error::InvalidSequenceNumber { found: seq_num });
        }

        let (min_time, max_time) = extract_time_bounds(tx)?;
        check_time_bounds(min_time, max_time, now_unix)?;

        let server_pk = parse_server_signing_key(expected_server_signing_key)?;
        let tx_source_strkey = muxed_account_to_strkey(&tx.source_account);
        if tx_source_strkey != expected_server_signing_key {
            return Err(Sep10Error::InvalidSourceAccount {
                detail: format!(
                    "tx source account does not match expected server signing key \
                     (source has hint {:?})",
                    tx_source_strkey.get(..5).unwrap_or_default()
                ),
            });
        }

        let ops: &[Operation] = &tx.operations;
        if ops.is_empty() {
            return Err(Sep10Error::MissingOperations);
        }

        let first_op = &ops[0];
        let manage_data_0 = match &first_op.body {
            OperationBody::ManageData(md) => md,
            other => {
                return Err(Sep10Error::InvalidFirstOperation {
                    detail: format!("first operation must be ManageData, got {:?}", other.name()),
                });
            }
        };
        let client_account_muxed =
            first_op
                .source_account
                .as_ref()
                .ok_or_else(|| Sep10Error::InvalidFirstOperation {
                    detail:
                        "first ManageData operation has no source account (client account required)"
                            .to_owned(),
                })?;
        let client_account_strkey = muxed_account_to_strkey(client_account_muxed);

        let expected_key = format!("{expected_home_domain} auth");
        if expected_key.len() > MAX_MANAGE_DATA_KEY_LEN {
            return Err(Sep10Error::InvalidManageDataKey {
                detail: format!(
                    "key \"{expected_key}\" is {} chars (max {MAX_MANAGE_DATA_KEY_LEN})",
                    expected_key.len()
                ),
            });
        }
        let actual_key = manage_data_0.data_name.to_string();
        if actual_key != expected_key {
            return Err(Sep10Error::InvalidManageDataKey {
                detail: format!("expected key \"{expected_key}\", got \"{actual_key}\""),
            });
        }

        let nonce_raw =
            manage_data_0
                .data_value
                .as_ref()
                .ok_or(Sep10Error::InvalidNonceLength {
                    found: 0,
                    expected: NONCE_ENCODED_LEN,
                })?;
        let nonce_bytes: &[u8] = nonce_raw.as_slice();
        if nonce_bytes.len() != NONCE_ENCODED_LEN {
            return Err(Sep10Error::InvalidNonceLength {
                found: nonce_bytes.len(),
                expected: NONCE_ENCODED_LEN,
            });
        }
        let nonce_decoded =
            BASE64_STANDARD
                .decode(nonce_bytes)
                .map_err(|e| Sep10Error::InvalidNonceFormat {
                    detail: format!("nonce base64 decode failed: {e}"),
                })?;
        if nonce_decoded.len() != NONCE_RAW_LEN {
            return Err(Sep10Error::InvalidNonceFormat {
                detail: format!(
                    "nonce base64 decoded to {} bytes (expected {NONCE_RAW_LEN})",
                    nonce_decoded.len()
                ),
            });
        }

        let web_auth_domain =
            scan_subsequent_ops(ops, expected_server_signing_key, expected_web_auth_domain)?;

        verify_server_signature(&v1_envelope, tx, network_passphrase, &server_pk)?;

        Ok(Self {
            envelope_xdr: xdr_b64.to_owned(),
            server_account: server_pk,
            web_auth_domain,
            client_account: client_account_strkey,
            memo: tx.memo.clone(),
            min_time,
            max_time,
        })
    }

    /// Checks the time bounds again at `now_unix`, in Unix seconds.
    ///
    /// The server chooses how long the challenge lives. A caller that waits between
    /// the validation and the signature calls this before it signs.
    ///
    /// # Errors
    ///
    /// - [`Sep10Error::ChallengeExpired`] at or past the upper time bound.
    /// - [`Sep10Error::ChallengeNotYetValid`] before the lower time bound.
    pub fn check_time(&self, now_unix: u64) -> Result<(), Sep10Error> {
        check_time_bounds(self.min_time, self.max_time, now_unix)
    }
}

/// Returns the time bounds in Unix seconds, lower bound first.
fn extract_time_bounds(tx: &stellar_xdr::Transaction) -> Result<(u64, u64), Sep10Error> {
    use stellar_xdr::Preconditions;
    match &tx.cond {
        Preconditions::Time(tb) => Ok((tb.min_time.0, tb.max_time.0)),
        Preconditions::V2(v2) => {
            let tb = v2
                .time_bounds
                .as_ref()
                .ok_or_else(|| Sep10Error::InvalidTimeBounds {
                    detail: "PreconditionsV2 has no time_bounds field".to_owned(),
                })?;
            Ok((tb.min_time.0, tb.max_time.0))
        }
        Preconditions::None => Err(Sep10Error::InvalidTimeBounds {
            detail: "challenge transaction has no time bounds (Preconditions::None)".to_owned(),
        }),
    }
}

fn check_time_bounds(min_time: u64, max_time: u64, now_unix: u64) -> Result<(), Sep10Error> {
    if now_unix < min_time {
        return Err(Sep10Error::ChallengeNotYetValid {
            min_unix: min_time,
            now_unix,
        });
    }
    // At the bound itself, the server could already refuse the answer.
    if now_unix >= max_time {
        return Err(Sep10Error::ChallengeExpired {
            exp_unix: max_time,
            now_unix,
        });
    }
    Ok(())
}

fn parse_server_signing_key(
    strkey: &str,
) -> Result<stellar_strkey::ed25519::PublicKey, Sep10Error> {
    strkey
        .parse::<stellar_strkey::ed25519::PublicKey>()
        .map_err(|e| Sep10Error::InvalidSourceAccount {
            detail: format!("expected_server_signing_key is not a valid G-strkey: {e}"),
        })
}

/// Returns the G-strkey or M-strkey of an account.
fn muxed_account_to_strkey(muxed: &MuxedAccount) -> String {
    match muxed {
        MuxedAccount::Ed25519(key_bytes) => {
            let pk = stellar_strkey::ed25519::PublicKey(key_bytes.0);
            format!("{pk}")
        }
        MuxedAccount::MuxedEd25519(mux) => {
            let muxed_pk = stellar_strkey::ed25519::MuxedAccount {
                id: mux.id,
                ed25519: mux.ed25519.0,
            };
            format!("{muxed_pk}")
        }
    }
}

/// Checks the operations after the first and returns the `web_auth_domain`.
///
/// All must be `ManageData`. The server must be the source of each one except
/// `client_domain`, whose source must be another account. An operation can
/// repeat, and each occurrence is checked.
fn scan_subsequent_ops(
    ops: &[Operation],
    server_signing_key: &str,
    expected_web_auth_domain: &str,
) -> Result<String, Sep10Error> {
    let mut found_web_auth_domain: Option<String> = None;

    for (raw_idx, op) in ops.iter().enumerate().skip(1) {
        let md = match &op.body {
            OperationBody::ManageData(md) => md,
            other => {
                return Err(Sep10Error::UnexpectedOperationSource {
                    op_index: raw_idx,
                    detail: format!(
                        "subsequent operations must be ManageData; got {:?}",
                        other.name()
                    ),
                });
            }
        };

        let key = md.data_name.to_string();
        let op_source_strkey = op.source_account.as_ref().map(muxed_account_to_strkey);

        if key == "web_auth_domain" {
            match &op_source_strkey {
                Some(src) if src != server_signing_key => {
                    return Err(Sep10Error::UnexpectedOperationSource {
                        op_index: raw_idx,
                        detail: format!(
                            "web_auth_domain op source must be server account; \
                             got hint {:?}",
                            src.get(..5).unwrap_or_default()
                        ),
                    });
                }
                None => {
                    return Err(Sep10Error::UnexpectedOperationSource {
                        op_index: raw_idx,
                        detail: "web_auth_domain op has no source account".to_owned(),
                    });
                }
                Some(_) => {}
            }

            let value_bytes =
                md.data_value
                    .as_ref()
                    .ok_or_else(|| Sep10Error::WebAuthDomainMismatch {
                        found: String::new(),
                        expected: expected_web_auth_domain.to_owned(),
                    })?;
            let value = String::from_utf8(value_bytes.as_slice().to_vec()).map_err(|_| {
                Sep10Error::WebAuthDomainMismatch {
                    found: "<non-utf8>".to_owned(),
                    expected: expected_web_auth_domain.to_owned(),
                }
            })?;
            if value != expected_web_auth_domain {
                return Err(Sep10Error::WebAuthDomainMismatch {
                    found: value,
                    expected: expected_web_auth_domain.to_owned(),
                });
            }
            found_web_auth_domain = Some(value);
        } else if key == "client_domain" {
            match &op_source_strkey {
                Some(src) if src == server_signing_key => {
                    return Err(Sep10Error::InvalidClientDomainOp {
                        detail: "client_domain op source must not be the server account".to_owned(),
                    });
                }
                None => {
                    return Err(Sep10Error::InvalidClientDomainOp {
                        detail: "client_domain op has no source account".to_owned(),
                    });
                }
                Some(_) => {}
            }

            let value_bytes =
                md.data_value
                    .as_ref()
                    .ok_or_else(|| Sep10Error::InvalidClientDomainOp {
                        detail: "client_domain op has no value".to_owned(),
                    })?;
            if std::str::from_utf8(value_bytes.as_slice()).is_err() {
                return Err(Sep10Error::InvalidClientDomainOp {
                    detail: "client_domain op value is not valid UTF-8".to_owned(),
                });
            }
        } else {
            match &op_source_strkey {
                Some(src) if src != server_signing_key => {
                    return Err(Sep10Error::UnexpectedOperationSource {
                        op_index: raw_idx,
                        detail: format!(
                            "operation at index {raw_idx} source must be server account; \
                             got hint {:?}",
                            src.get(..5).unwrap_or_default()
                        ),
                    });
                }
                None => {
                    return Err(Sep10Error::UnexpectedOperationSource {
                        op_index: raw_idx,
                        detail: format!(
                            "operation at index {raw_idx} has no source account \
                             (server account required)"
                        ),
                    });
                }
                Some(_) => {}
            }
        }
    }

    found_web_auth_domain.ok_or(Sep10Error::MissingWebAuthDomainOp)
}

/// Requires a signature of the server over the transaction. Other signatures
/// are ignored.
///
/// A full signature list is refused, because the client could not add its own.
fn verify_server_signature(
    envelope: &stellar_xdr::TransactionV1Envelope,
    tx: &stellar_xdr::Transaction,
    network_passphrase: &str,
    server_pk: &stellar_strkey::ed25519::PublicKey,
) -> Result<(), Sep10Error> {
    let sigs = &envelope.signatures;
    if sigs.is_empty() {
        return Err(Sep10Error::MissingServerSignature);
    }
    if sigs.len() >= MAX_TRANSACTION_SIGNATURES as usize {
        return Err(Sep10Error::XdrDecodeError {
            detail: format!(
                "SEP-10 challenge must leave a free place for the client's signature, got \
                 {} of at most {MAX_TRANSACTION_SIGNATURES} signatures",
                sigs.len()
            ),
        });
    }

    let tx_hash = signature_payload_hash(tx, network_passphrase).map_err(|e| {
        Sep10Error::InvalidServerSignature {
            detail: format!("TransactionSignaturePayload XDR encode failed: {e}"),
        }
    })?;

    let verifying_key =
        VerifyingKey::from_bytes(&server_pk.0).map_err(|e| Sep10Error::InvalidServerSignature {
            detail: format!("server public key is not a valid ed25519 key: {e}"),
        })?;

    // A signature hint is the last four bytes of the public key.
    let [.., h0, h1, h2, h3] = server_pk.0;
    let server_hint = [h0, h1, h2, h3];

    let mut found_server_sig = false;
    for dec_sig in sigs.iter() {
        if dec_sig.hint.0 != server_hint {
            continue;
        }
        let Ok(sig_arr) = <[u8; 64]>::try_from(dec_sig.signature.as_slice()) else {
            continue;
        };
        let dalek_sig = DalekSignature::from_bytes(&sig_arr);
        if verifying_key.verify_strict(&tx_hash, &dalek_sig).is_ok() {
            found_server_sig = true;
            break;
        }
    }

    if !found_server_sig {
        return Err(Sep10Error::InvalidServerSignature {
            detail: "no signature from the server account verified against the \
                     TransactionSignaturePayload hash"
                .to_owned(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    //! Unit tests for [`Challenge::parse_and_validate`].
    //!
    //! All tests use fixture-only data (no HTTP I/O).
    //!
    //! Server keypair used in fixtures (test-only, never mainnet):
    //! - Seed: `[1u8; 32]`
    //! - Public key: `GBPWRXPKTKWBFKZW5ELRNZAGBXN2QG63B4DC7BXMMQARME2MH2BWRP3`
    //!
    //! Client keypair:
    //! - Seed: `[2u8; 32]`
    //! - Public key: `GDFZJNXAEFGBXFX4QKVLASFLSM3E6JBZ3JWTTODGRFLH7VMMYLFFNYS`

    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};
    use stellar_agent_core::protocol_consts::MAX_TRANSACTION_OPERATIONS;
    use stellar_xdr::{
        BytesM, DataValue, DecoratedSignature, Hash, Limits, ManageDataOp, Memo, MuxedAccount,
        Operation, OperationBody, Preconditions, SequenceNumber, Signature, SignatureHint, StringM,
        TimeBounds, TimePoint, Transaction, TransactionEnvelope, TransactionExt,
        TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
        TransactionV1Envelope, VecM, WriteXdr,
    };

    /// Converts a `&str` to a `String64` (XDR `StringM<64>` newtype).
    fn str_to_string64(s: &str) -> stellar_xdr::String64 {
        StringM::<64>::try_from(s.as_bytes().to_vec())
            .unwrap()
            .into()
    }

    /// Converts a byte slice to a `DataValue` (XDR `BytesM<64>` newtype).
    fn bytes_to_data_value(b: &[u8]) -> DataValue {
        DataValue(BytesM::<64>::try_from(b.to_vec()).unwrap())
    }

    use super::*;

    const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
    const HOME_DOMAIN: &str = "testanchor.stellar.org";
    const WEB_AUTH_DOMAIN: &str = "testanchor.stellar.org";

    // ── Key material for fixtures (test-only, never mainnet) ─────────────────

    fn server_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[1u8; 32])
    }

    fn server_pub_key() -> stellar_strkey::ed25519::PublicKey {
        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        stellar_strkey::ed25519::PublicKey(vk.to_bytes())
    }

    fn client_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[2u8; 32])
    }

    fn client_pub_key() -> stellar_strkey::ed25519::PublicKey {
        let sk = client_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        stellar_strkey::ed25519::PublicKey(vk.to_bytes())
    }

    // ── Fixture builder ───────────────────────────────────────────────────────

    struct FixtureParams {
        seq_num: i64,
        min_time: u64,
        max_time: u64,
        server_key: stellar_strkey::ed25519::PublicKey,
        client_key: stellar_strkey::ed25519::PublicKey,
        first_op_key: String,
        nonce: Vec<u8>,
        include_web_auth_domain: bool,
        web_auth_domain_value: String,
        web_auth_domain_source: stellar_strkey::ed25519::PublicKey,
        include_client_domain: bool,
        client_domain_source: Option<stellar_strkey::ed25519::PublicKey>,
        sign_with: Option<SigningKey>,
        /// Signatures of other keys beside the server's.
        other_signatures: usize,
        extra_ops: Vec<Operation>,
    }

    impl Default for FixtureParams {
        fn default() -> Self {
            let nonce_raw = [0xABu8; NONCE_RAW_LEN];
            let nonce_b64 = BASE64_STANDARD.encode(nonce_raw);
            Self {
                seq_num: 0,
                min_time: 1_000_000_000,
                max_time: 1_000_000_900, // 900-second window for test stability
                server_key: server_pub_key(),
                client_key: client_pub_key(),
                first_op_key: format!("{HOME_DOMAIN} auth"),
                nonce: nonce_b64.into_bytes(),
                include_web_auth_domain: true,
                web_auth_domain_value: WEB_AUTH_DOMAIN.to_owned(),
                web_auth_domain_source: server_pub_key(),
                include_client_domain: false,
                client_domain_source: None,
                sign_with: Some(server_signing_key()),
                other_signatures: 0,
                extra_ops: Vec::new(),
            }
        }
    }

    fn build_fixture(p: FixtureParams) -> String {
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(p.server_key.0));
        let client_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(p.client_key.0));
        let web_auth_source =
            MuxedAccount::Ed25519(stellar_xdr::Uint256(p.web_auth_domain_source.0));

        let first_op = Operation {
            source_account: Some(client_muxed.clone()),
            body: OperationBody::ManageData(ManageDataOp {
                data_name: str_to_string64(&p.first_op_key),
                data_value: Some(bytes_to_data_value(&p.nonce)),
            }),
        };

        let mut ops: Vec<Operation> = vec![first_op];

        if p.include_web_auth_domain {
            ops.push(Operation {
                source_account: Some(web_auth_source),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: Some(bytes_to_data_value(p.web_auth_domain_value.as_bytes())),
                }),
            });
        }

        if p.include_client_domain {
            let cd_source = p.client_domain_source.unwrap_or_else(client_pub_key);
            let cd_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(cd_source.0));
            ops.push(Operation {
                source_account: Some(cd_muxed),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("client_domain"),
                    data_value: Some(bytes_to_data_value(b"client.example.com")),
                }),
            });
        }

        for op in p.extra_ops {
            ops.push(op);
        }

        let operations: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = ops.try_into().unwrap();

        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(p.seq_num),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(p.min_time),
                max_time: TimePoint(p.max_time),
            }),
            memo: Memo::None,
            operations,
            ext: TransactionExt::V0,
        };

        let mut signatures: Vec<DecoratedSignature> = Vec::new();
        if let Some(sk) = p.sign_with {
            let vk = ed25519_dalek::VerifyingKey::from(&sk);
            let pk = stellar_strkey::ed25519::PublicKey(vk.to_bytes());
            let hint: [u8; 4] = pk.0[28..32].try_into().unwrap();

            let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
            let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
            let sig_payload = TransactionSignaturePayload {
                network_id: network_id_hash,
                tagged_transaction: tagged_tx,
            };
            let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
            let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();

            use ed25519_dalek::Signer as _;
            let sig = sk.sign(&tx_hash);
            let sig_bytes: Vec<u8> = sig.to_bytes().to_vec();
            signatures.push(DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(sig_bytes.try_into().unwrap()),
            });
        }
        signatures.resize(
            signatures.len() + p.other_signatures,
            DecoratedSignature::default(),
        );
        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            signatures.try_into().unwrap();

        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        envelope.to_xdr_base64(Limits::none()).unwrap()
    }

    fn now_in_window() -> u64 {
        1_000_000_500u64 // midpoint of the 1_000_000_000..1_000_000_900 window
    }

    fn server_strkey() -> String {
        format!("{}", server_pub_key())
    }

    // ── Happy path ────────────────────────────────────────────────────────────

    #[test]
    fn happy_path_parse_and_validate_succeeds() {
        assert_eq!(MAX_MANAGE_DATA_KEY_LEN, 64);
        assert_eq!(NONCE_ENCODED_LEN, 64);
        assert_eq!(NONCE_RAW_LEN, 48);
        let xdr = build_fixture(FixtureParams::default());
        let challenge = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap();
        assert_eq!(challenge.web_auth_domain, WEB_AUTH_DOMAIN);
    }

    // ── Step 3: sequence number ────────────────────────────────────────────────

    #[test]
    fn reject_non_zero_sequence_number() {
        let xdr = build_fixture(FixtureParams {
            seq_num: 1,
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidSequenceNumber { found: 1 }),
            "expected InvalidSequenceNumber got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.invalid_sequence_number");
    }

    /// Boundary coverage for `seq_num` validation.
    ///
    /// Guards against future `as u64` or `> 0` refactors.
    #[test]
    fn reject_non_zero_sequence_number_boundaries() {
        let boundary_values: &[i64] = &[-1, i64::MAX, i64::MIN];
        for &seq in boundary_values {
            let xdr = build_fixture(FixtureParams {
                seq_num: seq,
                ..Default::default()
            });
            let err = Challenge::parse_and_validate(
                &xdr,
                TESTNET_PASSPHRASE,
                HOME_DOMAIN,
                WEB_AUTH_DOMAIN,
                &server_strkey(),
                now_in_window(),
            )
            .unwrap_err();
            assert!(
                matches!(err, Sep10Error::InvalidSequenceNumber { found } if found == seq),
                "seq_num={seq}: expected InvalidSequenceNumber {{ found: {seq} }}, got {err:?}"
            );
            assert_eq!(
                err.wire_code(),
                "sep10.invalid_sequence_number",
                "wire_code mismatch for seq_num={seq}"
            );
        }
    }

    // ── Step 4: time bounds ───────────────────────────────────────────────────

    #[test]
    fn reject_expired_challenge() {
        let xdr = build_fixture(FixtureParams::default());
        // now_unix is past the max_time of 1_000_000_900
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            1_000_001_000,
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::ChallengeExpired { .. }),
            "expected ChallengeExpired got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.challenge_expired");
    }

    #[test]
    fn reject_not_yet_valid_challenge() {
        let xdr = build_fixture(FixtureParams::default());
        // now_unix is before the min_time of 1_000_000_000
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            999_999_999,
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::ChallengeNotYetValid { .. }),
            "expected ChallengeNotYetValid got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.challenge_not_yet_valid");
    }

    /// Regression lock for `Preconditions::None` path.
    #[test]
    fn reject_missing_time_bounds() {
        use stellar_xdr::{
            DecoratedSignature, Hash, Limits, Memo, MuxedAccount, Preconditions, Signature,
            SignatureHint, Transaction, TransactionEnvelope, TransactionExt,
            TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
            TransactionV1Envelope, VecM, WriteXdr,
        };
        let server = server_pub_key();
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: stellar_xdr::SequenceNumber(0),
            cond: Preconditions::None, // no time bounds at all
            memo: Memo::None,
            operations: VecM::default(),
            ext: TransactionExt::V0,
        };
        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let pk = stellar_strkey::ed25519::PublicKey(vk.to_bytes());
        let hint: [u8; 4] = pk.0[28..32].try_into().unwrap();
        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let sigs: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> = vec![DecoratedSignature {
            hint: SignatureHint(hint),
            signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
        }]
        .try_into()
        .unwrap();
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs,
        });
        let xdr = env.to_xdr_base64(Limits::none()).unwrap();
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidTimeBounds { .. }),
            "expected InvalidTimeBounds for Preconditions::None, got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.invalid_time_bounds");
    }

    /// Regression lock for `Preconditions::V2` with `time_bounds: None`.
    #[test]
    fn reject_v2_preconditions_with_no_time_bounds() {
        use stellar_xdr::{
            DecoratedSignature, Hash, LedgerBounds, Limits, Memo, MuxedAccount, PreconditionsV2,
            Signature, SignatureHint, Transaction, TransactionEnvelope, TransactionExt,
            TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
            TransactionV1Envelope, VecM, WriteXdr,
        };
        let server = server_pub_key();
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: stellar_xdr::SequenceNumber(0),
            cond: stellar_xdr::Preconditions::V2(PreconditionsV2 {
                time_bounds: None, // V2 present but no time_bounds
                ledger_bounds: Some(LedgerBounds {
                    min_ledger: 0,
                    max_ledger: 0,
                }),
                min_seq_num: None,
                min_seq_age: stellar_xdr::Duration(0),
                min_seq_ledger_gap: 0,
                extra_signers: VecM::default(),
            }),
            memo: Memo::None,
            operations: VecM::default(),
            ext: TransactionExt::V0,
        };
        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let pk = stellar_strkey::ed25519::PublicKey(vk.to_bytes());
        let hint: [u8; 4] = pk.0[28..32].try_into().unwrap();
        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let sigs: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> = vec![DecoratedSignature {
            hint: SignatureHint(hint),
            signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
        }]
        .try_into()
        .unwrap();
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs,
        });
        let xdr = env.to_xdr_base64(Limits::none()).unwrap();
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidTimeBounds { .. }),
            "expected InvalidTimeBounds for PreconditionsV2 with no time_bounds, got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.invalid_time_bounds");
    }

    // ── Step 5: source account ────────────────────────────────────────────────

    #[test]
    fn reject_wrong_source_account() {
        let xdr = build_fixture(FixtureParams::default());
        // Use a different key as the expected server key
        let wrong_key = client_pub_key().to_string();
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &wrong_key,
            now_in_window(),
        )
        .unwrap_err();
        // Step 5 (source account check) fires before signature verification.
        assert!(
            matches!(err, Sep10Error::InvalidSourceAccount { .. }),
            "expected InvalidSourceAccount got {err:?}"
        );
    }

    // ── Step 6: missing operations ────────────────────────────────────────────

    #[test]
    fn reject_missing_operations() {
        use stellar_xdr::{
            DecoratedSignature, Hash, Limits, Memo, MuxedAccount, Preconditions, SequenceNumber,
            Signature, SignatureHint, TimeBounds, TimePoint, Transaction, TransactionEnvelope,
            TransactionExt, TransactionSignaturePayload,
            TransactionSignaturePayloadTaggedTransaction, TransactionV1Envelope, VecM, WriteXdr,
        };
        let server = server_pub_key();
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_000_000_000),
                max_time: TimePoint(1_000_000_900),
            }),
            memo: Memo::None,
            operations: VecM::default(),
            ext: TransactionExt::V0,
        };
        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let pk = stellar_strkey::ed25519::PublicKey(vk.to_bytes());
        let hint: [u8; 4] = pk.0[28..32].try_into().unwrap();
        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let sigs: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> = vec![DecoratedSignature {
            hint: SignatureHint(hint),
            signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
        }]
        .try_into()
        .unwrap();
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs,
        });
        let xdr = env.to_xdr_base64(Limits::none()).unwrap();
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::MissingOperations),
            "expected MissingOperations got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.missing_operations");
    }

    // ── Step 8: ManageData key format ─────────────────────────────────────────

    #[test]
    fn reject_wrong_manage_data_key() {
        let xdr = build_fixture(FixtureParams {
            first_op_key: "wrongdomain.com auth".to_owned(),
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidManageDataKey { .. }),
            "expected InvalidManageDataKey got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.invalid_manage_data_key");
    }

    // ── Step 9: nonce length ──────────────────────────────────────────────────

    #[test]
    fn reject_nonce_wrong_length() {
        let xdr = build_fixture(FixtureParams {
            nonce: b"tooshort".to_vec(),
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                Sep10Error::InvalidNonceLength { .. } | Sep10Error::InvalidNonceFormat { .. }
            ),
            "expected InvalidNonceLength or InvalidNonceFormat got {err:?}"
        );
    }

    #[test]
    fn reject_nonce_not_base64() {
        // Exactly 64 bytes that are not valid standard base64 (all '!' characters).
        // '!' is not in the standard base64 alphabet, so BASE64_STANDARD.decode will fail.
        let bad_nonce = vec![b'!'; NONCE_ENCODED_LEN];
        let xdr = build_fixture(FixtureParams {
            nonce: bad_nonce,
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                Sep10Error::InvalidNonceFormat { .. } | Sep10Error::InvalidNonceLength { .. }
            ),
            "expected InvalidNonceFormat or InvalidNonceLength got {err:?}"
        );
    }

    // ── Step 10: web_auth_domain ──────────────────────────────────────────────

    #[test]
    fn reject_missing_web_auth_domain_op() {
        let xdr = build_fixture(FixtureParams {
            include_web_auth_domain: false,
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::MissingWebAuthDomainOp),
            "expected MissingWebAuthDomainOp got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.missing_web_auth_domain_op");
    }

    #[test]
    fn reject_web_auth_domain_mismatch() {
        let xdr = build_fixture(FixtureParams {
            web_auth_domain_value: "evil.example.com".to_owned(),
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::WebAuthDomainMismatch { .. }),
            "expected WebAuthDomainMismatch got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.web_auth_domain_mismatch");
    }

    // ── Step 11: client_domain op ─────────────────────────────────────────────

    #[test]
    fn reject_client_domain_op_with_server_source() {
        let xdr = build_fixture(FixtureParams {
            include_client_domain: true,
            client_domain_source: Some(server_pub_key()),
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidClientDomainOp { .. }),
            "expected InvalidClientDomainOp got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.invalid_client_domain_op");
    }

    // ── Step 12: unexpected operation source ──────────────────────────────────

    #[test]
    fn reject_extra_op_with_non_server_source() {
        let client = client_pub_key();
        let extra_op = Operation {
            source_account: Some(MuxedAccount::Ed25519(stellar_xdr::Uint256(client.0))),
            body: OperationBody::ManageData(ManageDataOp {
                data_name: str_to_string64("custom_key"),
                data_value: None,
            }),
        };
        let xdr = build_fixture(FixtureParams {
            extra_ops: vec![extra_op],
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::UnexpectedOperationSource { .. }),
            "expected UnexpectedOperationSource got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.unexpected_operation_source");
    }

    // ── Step 13: server signature ─────────────────────────────────────────────

    #[test]
    fn reject_missing_server_signature() {
        let xdr = build_fixture(FixtureParams {
            sign_with: None,
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::MissingServerSignature),
            "expected MissingServerSignature got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.missing_server_signature");
    }

    /// The client's signature needs a free place: 20 signatures with the
    /// server's among them are refused, and 19 pass.
    #[test]
    fn reject_full_signature_list() {
        let validate = |other_signatures| {
            let xdr = build_fixture(FixtureParams {
                other_signatures,
                ..Default::default()
            });
            Challenge::parse_and_validate(
                &xdr,
                TESTNET_PASSPHRASE,
                HOME_DOMAIN,
                WEB_AUTH_DOMAIN,
                &server_strkey(),
                now_in_window(),
            )
        };
        let err = validate(MAX_TRANSACTION_SIGNATURES as usize - 1).unwrap_err();
        assert!(
            matches!(
                &err,
                Sep10Error::XdrDecodeError { detail }
                    if detail.ends_with("got 20 of at most 20 signatures")
            ),
            "got: {err:?}"
        );
        validate(MAX_TRANSACTION_SIGNATURES as usize - 2).unwrap();
    }

    #[test]
    fn reject_invalid_server_signature() {
        // Sign with the client key instead of the server key
        let xdr = build_fixture(FixtureParams {
            sign_with: Some(client_signing_key()),
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        // The client key hint doesn't match the server hint, so no matching
        // signature is found → found_server_sig stays false → InvalidServerSignature.
        assert!(
            matches!(err, Sep10Error::InvalidServerSignature { .. }),
            "expected InvalidServerSignature got {err:?}"
        );
    }

    /// Covers the cryptographic-verify-fail arm: injects a `DecoratedSignature`
    /// carrying the correct server hint but 64 garbage bytes, forcing
    /// `verify_strict` to run and return an error.
    #[test]
    fn reject_invalid_server_signature_with_matching_hint() {
        use stellar_xdr::{
            DecoratedSignature, Limits, Signature, SignatureHint, TransactionEnvelope,
            TransactionV1Envelope, VecM, WriteXdr,
        };

        let xdr_unsigned = build_fixture(FixtureParams {
            sign_with: None,
            ..Default::default()
        });
        let mut envelope =
            TransactionEnvelope::from_xdr_base64(&xdr_unsigned, Limits::none()).unwrap();

        let server_pk = server_pub_key();
        let server_hint: [u8; 4] = server_pk.0[28..32].try_into().unwrap();

        let garbage_sig_bytes = [0xDEu8; 64];
        let forged_dec_sig = DecoratedSignature {
            hint: SignatureHint(server_hint),
            signature: Signature(garbage_sig_bytes.to_vec().try_into().unwrap()),
        };

        let v1_env = match &mut envelope {
            TransactionEnvelope::Tx(v1) => v1,
            _ => panic!("expected Tx envelope"),
        };
        let sigs: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![forged_dec_sig].try_into().unwrap();
        *v1_env = TransactionV1Envelope {
            tx: v1_env.tx.clone(),
            signatures: sigs,
        };
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidServerSignature { .. }),
            "expected InvalidServerSignature got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.invalid_server_signature");
    }

    // ── XDR decode error ──────────────────────────────────────────────────────

    #[test]
    fn reject_garbage_input() {
        let err = Challenge::parse_and_validate(
            "not-valid-base64!!!",
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::XdrDecodeError { .. }),
            "expected XdrDecodeError got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.xdr_decode_error");
    }

    // ── client_domain happy path ──────────────────────────────────────────────

    #[test]
    fn happy_path_with_client_domain() {
        let xdr = build_fixture(FixtureParams {
            include_client_domain: true,
            // client_domain_source defaults to client_pub_key (≠ server)
            ..Default::default()
        });
        let challenge = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap();
        assert_eq!(challenge.web_auth_domain, WEB_AUTH_DOMAIN);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Negative-path coverage: uncovered rejection branches
    // ─────────────────────────────────────────────────────────────────────────

    // ── 1. TxV0 envelope rejected ─────────────────────────────────────────────

    /// A `TransactionV0Envelope` XDR must be rejected with `XdrDecodeError`
    /// (only V1 envelopes are valid for SEP-10).
    #[test]
    fn reject_txv0_envelope() {
        use stellar_xdr::{TransactionV0, TransactionV0Envelope, TransactionV0Ext, Uint256, VecM};

        // Build a minimal TxV0 (sequence = 0, time bounds cover now_in_window).
        let server = server_pub_key();
        let client = client_pub_key();
        let nonce_raw = [0xABu8; NONCE_RAW_LEN];
        let nonce_b64 = BASE64_STANDARD.encode(nonce_raw);

        let client_muxed = MuxedAccount::Ed25519(Uint256(client.0));
        let server_muxed_src = MuxedAccount::Ed25519(Uint256(server.0));

        let ops: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            Operation {
                source_account: Some(client_muxed),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64(&format!("{HOME_DOMAIN} auth")),
                    data_value: Some(bytes_to_data_value(nonce_b64.as_bytes())),
                }),
            },
            Operation {
                source_account: Some(server_muxed_src),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: Some(bytes_to_data_value(WEB_AUTH_DOMAIN.as_bytes())),
                }),
            },
        ]
        .try_into()
        .unwrap();

        let tx_v0 = TransactionV0 {
            source_account_ed25519: Uint256(server.0),
            fee: 100,
            seq_num: SequenceNumber(0),
            time_bounds: Some(TimeBounds {
                min_time: TimePoint(1_000_000_000),
                max_time: TimePoint(1_000_000_900),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionV0Ext::V0,
        };
        let envelope = TransactionEnvelope::TxV0(TransactionV0Envelope {
            tx: tx_v0,
            signatures: VecM::default(),
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::XdrDecodeError { ref detail } if detail.contains("TxV0")),
            "expected XdrDecodeError(TxV0), got {err:?}"
        );
    }

    // ── 2. FeeBump envelope rejected ──────────────────────────────────────────

    /// A `FeeBumpTransactionEnvelope` XDR must be rejected with `XdrDecodeError`.
    #[test]
    fn reject_fee_bump_envelope() {
        use stellar_xdr::{
            FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
            FeeBumpTransactionInnerTx, Uint256, VecM,
        };

        // Build a minimal inner V1 tx (the outer FeeBump wraps it).
        let inner_v1_xdr = build_fixture(FixtureParams::default());
        let inner_v1 = if let TransactionEnvelope::Tx(v1) =
            TransactionEnvelope::from_xdr_base64(&inner_v1_xdr, Limits::none()).unwrap()
        {
            v1
        } else {
            panic!("expected V1 envelope from build_fixture")
        };

        let fee_source = MuxedAccount::Ed25519(Uint256(server_pub_key().0));
        let fee_bump_tx = FeeBumpTransaction {
            fee_source,
            fee: 200,
            inner_tx: FeeBumpTransactionInnerTx::Tx(inner_v1),
            ext: FeeBumpTransactionExt::V0,
        };
        let envelope = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
            tx: fee_bump_tx,
            signatures: VecM::default(),
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::XdrDecodeError { ref detail } if detail.contains("TxFeeBump")),
            "expected XdrDecodeError(TxFeeBump), got {err:?}"
        );
    }

    // ── 3. First op is not ManageData → InvalidFirstOperation ────────────────

    /// When op[0] is a `BumpSequence` (not ManageData), the validator must
    /// return `InvalidFirstOperation`.
    #[test]
    fn reject_first_op_not_manage_data() {
        use stellar_xdr::{BumpSequenceOp, VecM};

        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server_pub_key().0));
        let server_muxed2 = MuxedAccount::Ed25519(stellar_xdr::Uint256(server_pub_key().0));

        // Build a fixture using extra_ops but put the bad op first manually.
        // Since build_fixture always builds the first op as ManageData, we
        // construct the full envelope directly.
        let ops: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            // First op: BumpSequence (not ManageData)
            Operation {
                source_account: Some(server_muxed.clone()),
                body: OperationBody::BumpSequence(BumpSequenceOp {
                    bump_to: SequenceNumber(0),
                }),
            },
            Operation {
                source_account: Some(server_muxed2),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: Some(bytes_to_data_value(WEB_AUTH_DOMAIN.as_bytes())),
                }),
            },
        ]
        .try_into()
        .unwrap();

        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_000_000_000),
                max_time: TimePoint(1_000_000_900),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionExt::V0,
        };

        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let hint: [u8; 4] = vk.to_bytes()[28..32].try_into().unwrap();
        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
            }]
            .try_into()
            .unwrap();

        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidFirstOperation { .. }),
            "expected InvalidFirstOperation for BumpSequence op[0], got {err:?}"
        );
    }

    // ── 4. First ManageData op with no source account → InvalidFirstOperation ─

    /// The first ManageData op must have a source account (the client account).
    /// Absent source must be rejected with `InvalidFirstOperation`.
    #[test]
    fn reject_first_op_missing_source_account() {
        let nonce_raw = [0xABu8; NONCE_RAW_LEN];
        let nonce_b64 = BASE64_STANDARD.encode(nonce_raw);
        let server = server_pub_key();
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let server_muxed2 = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));

        let ops: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            // source_account = None
            Operation {
                source_account: None,
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64(&format!("{HOME_DOMAIN} auth")),
                    data_value: Some(bytes_to_data_value(nonce_b64.as_bytes())),
                }),
            },
            Operation {
                source_account: Some(server_muxed2),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: Some(bytes_to_data_value(WEB_AUTH_DOMAIN.as_bytes())),
                }),
            },
        ]
        .try_into()
        .unwrap();

        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_000_000_000),
                max_time: TimePoint(1_000_000_900),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionExt::V0,
        };

        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let hint: [u8; 4] = vk.to_bytes()[28..32].try_into().unwrap();
        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
            }]
            .try_into()
            .unwrap();

        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidFirstOperation { ref detail }
                if detail.contains("no source account")),
            "expected InvalidFirstOperation(no source account), got {err:?}"
        );
    }

    // ── 5. Nonce decodes to ≠ 48 bytes → InvalidNonceFormat ──────────────────

    /// A nonce that is 64 bytes and valid base64, but decodes to ≠ 48 bytes,
    /// must be rejected with `InvalidNonceFormat` (not `InvalidNonceLength`).
    ///
    /// Standard-base64 encodes 3 bytes → 4 chars, so 64 chars would normally
    /// decode to 48 bytes. We synthesise a 64-char string that is valid base64
    /// but uses `=` padding to encode fewer bytes: base64 of 46 bytes is 64
    /// chars when the final group carries 2-byte padding (`==` → 2 padding
    /// chars makes 64 total). We construct the nonce bytes as 46 bytes, b64-
    /// encode them (giving 64 chars with `==` at the end), then put that in the
    /// ManageData value.
    #[test]
    fn reject_nonce_decodes_to_wrong_byte_count() {
        // 46 raw bytes → 64-char base64 with "==" padding.
        let raw = [0xCCu8; 46];
        let nonce_b64 = BASE64_STANDARD.encode(raw);
        assert_eq!(
            nonce_b64.len(),
            NONCE_ENCODED_LEN,
            "prerequisite: 46 bytes → 64 b64 chars"
        );
        assert!(
            BASE64_STANDARD.decode(&nonce_b64).unwrap().len() != NONCE_RAW_LEN,
            "prerequisite: must decode to ≠48 bytes"
        );

        let xdr = build_fixture(FixtureParams {
            nonce: nonce_b64.into_bytes(),
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidNonceFormat { ref detail }
                if detail.contains("decoded to")),
            "expected InvalidNonceFormat(decoded to N bytes), got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.invalid_nonce_format");
    }

    // ── 6. Subsequent op is not ManageData → UnexpectedOperationSource ────────

    /// A subsequent operation (index ≥ 1) that is NOT ManageData must be
    /// rejected with `UnexpectedOperationSource`.
    #[test]
    fn reject_subsequent_op_not_manage_data() {
        use stellar_xdr::BumpSequenceOp;

        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server_pub_key().0));

        let bump_op = Operation {
            source_account: Some(server_muxed),
            body: OperationBody::BumpSequence(BumpSequenceOp {
                bump_to: SequenceNumber(0),
            }),
        };
        let xdr = build_fixture(FixtureParams {
            extra_ops: vec![bump_op],
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::UnexpectedOperationSource { ref detail, .. }
                if detail.contains("must be ManageData")),
            "expected UnexpectedOperationSource(must be ManageData), got {err:?}"
        );
    }

    // ── 7. web_auth_domain op with source ≠ server → UnexpectedOperationSource

    /// A `web_auth_domain` ManageData op whose source account is NOT the server
    /// account must be rejected with `UnexpectedOperationSource`.
    #[test]
    fn reject_web_auth_domain_op_wrong_source() {
        let xdr = build_fixture(FixtureParams {
            // web_auth_domain_source set to the client key (≠ server)
            web_auth_domain_source: client_pub_key(),
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::UnexpectedOperationSource { ref detail, .. }
                if detail.contains("web_auth_domain op source must be server account")),
            "expected UnexpectedOperationSource(web_auth_domain source mismatch), got {err:?}"
        );
    }

    // ── 8. web_auth_domain op with no source account → UnexpectedOperationSource

    /// A `web_auth_domain` ManageData op with no source account at all must be
    /// rejected with `UnexpectedOperationSource`.
    #[test]
    fn reject_web_auth_domain_op_no_source() {
        let nonce_raw = [0xABu8; 48];
        let nonce_b64 = BASE64_STANDARD.encode(nonce_raw);
        let server = server_pub_key();
        let client = client_pub_key();
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let client_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(client.0));

        let ops: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            Operation {
                source_account: Some(client_muxed),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64(&format!("{HOME_DOMAIN} auth")),
                    data_value: Some(bytes_to_data_value(nonce_b64.as_bytes())),
                }),
            },
            // web_auth_domain op with source_account = None
            Operation {
                source_account: None,
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: Some(bytes_to_data_value(WEB_AUTH_DOMAIN.as_bytes())),
                }),
            },
        ]
        .try_into()
        .unwrap();

        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_000_000_000),
                max_time: TimePoint(1_000_000_900),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionExt::V0,
        };
        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let hint: [u8; 4] = vk.to_bytes()[28..32].try_into().unwrap();
        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
            }]
            .try_into()
            .unwrap();
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::UnexpectedOperationSource { ref detail, .. }
                if detail.contains("web_auth_domain op has no source account")),
            "expected UnexpectedOperationSource(no source on web_auth_domain), got {err:?}"
        );
    }

    // ── 9. web_auth_domain op with absent/non-UTF8 value → WebAuthDomainMismatch

    /// A `web_auth_domain` op whose value field is absent must produce
    /// `WebAuthDomainMismatch`.
    #[test]
    fn reject_web_auth_domain_op_absent_value() {
        let nonce_raw = [0xABu8; 48];
        let nonce_b64 = BASE64_STANDARD.encode(nonce_raw);
        let server = server_pub_key();
        let client = client_pub_key();
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let client_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(client.0));
        let server_muxed2 = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));

        let ops: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            Operation {
                source_account: Some(client_muxed),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64(&format!("{HOME_DOMAIN} auth")),
                    data_value: Some(bytes_to_data_value(nonce_b64.as_bytes())),
                }),
            },
            // web_auth_domain value = None
            Operation {
                source_account: Some(server_muxed2),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: None,
                }),
            },
        ]
        .try_into()
        .unwrap();

        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_000_000_000),
                max_time: TimePoint(1_000_000_900),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionExt::V0,
        };
        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let hint: [u8; 4] = vk.to_bytes()[28..32].try_into().unwrap();
        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
            }]
            .try_into()
            .unwrap();
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::WebAuthDomainMismatch { .. }),
            "expected WebAuthDomainMismatch for absent web_auth_domain value, got {err:?}"
        );
    }

    // ── 10. client_domain op with no source account → InvalidClientDomainOp ───

    /// A `client_domain` op that has no source account at all must be rejected
    /// with `InvalidClientDomainOp`. (The same-source case is already tested in
    /// `reject_client_domain_op_with_server_source`.)
    #[test]
    fn reject_client_domain_op_no_source() {
        let nonce_raw = [0xABu8; 48];
        let nonce_b64 = BASE64_STANDARD.encode(nonce_raw);
        let server = server_pub_key();
        let client = client_pub_key();
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let client_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(client.0));
        let server_muxed2 = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));

        let ops: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            Operation {
                source_account: Some(client_muxed),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64(&format!("{HOME_DOMAIN} auth")),
                    data_value: Some(bytes_to_data_value(nonce_b64.as_bytes())),
                }),
            },
            Operation {
                source_account: Some(server_muxed2),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: Some(bytes_to_data_value(WEB_AUTH_DOMAIN.as_bytes())),
                }),
            },
            // client_domain with no source account
            Operation {
                source_account: None,
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("client_domain"),
                    data_value: Some(bytes_to_data_value(b"client.example.com")),
                }),
            },
        ]
        .try_into()
        .unwrap();

        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_000_000_000),
                max_time: TimePoint(1_000_000_900),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionExt::V0,
        };
        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let hint: [u8; 4] = vk.to_bytes()[28..32].try_into().unwrap();
        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
            }]
            .try_into()
            .unwrap();
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidClientDomainOp { ref detail }
                if detail.contains("no source account")),
            "expected InvalidClientDomainOp(no source account), got {err:?}"
        );
    }

    // ── 11. client_domain op with absent value → InvalidClientDomainOp ────────

    /// A `client_domain` op whose ManageData value is absent must be rejected
    /// with `InvalidClientDomainOp`.
    #[test]
    fn reject_client_domain_op_absent_value() {
        let nonce_raw = [0xABu8; 48];
        let nonce_b64 = BASE64_STANDARD.encode(nonce_raw);
        let server = server_pub_key();
        let client = client_pub_key();
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let client_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(client.0));
        let server_muxed2 = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let client_muxed2 = MuxedAccount::Ed25519(stellar_xdr::Uint256(client.0));

        let ops: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            Operation {
                source_account: Some(client_muxed),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64(&format!("{HOME_DOMAIN} auth")),
                    data_value: Some(bytes_to_data_value(nonce_b64.as_bytes())),
                }),
            },
            Operation {
                source_account: Some(server_muxed2),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: Some(bytes_to_data_value(WEB_AUTH_DOMAIN.as_bytes())),
                }),
            },
            // client_domain with source ≠ server but value absent
            Operation {
                source_account: Some(client_muxed2),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("client_domain"),
                    data_value: None,
                }),
            },
        ]
        .try_into()
        .unwrap();

        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_000_000_000),
                max_time: TimePoint(1_000_000_900),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionExt::V0,
        };
        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let hint: [u8; 4] = vk.to_bytes()[28..32].try_into().unwrap();
        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
            }]
            .try_into()
            .unwrap();
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidClientDomainOp { ref detail }
                if detail.contains("no value")),
            "expected InvalidClientDomainOp(no value), got {err:?}"
        );
    }

    #[test]
    fn reject_client_domain_op_non_utf8_value() {
        let xdr = build_fixture(FixtureParams {
            extra_ops: vec![Operation {
                source_account: Some(MuxedAccount::Ed25519(stellar_xdr::Uint256(
                    client_pub_key().0,
                ))),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("client_domain"),
                    data_value: Some(bytes_to_data_value(&[0xff])),
                }),
            }],
            ..FixtureParams::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::InvalidClientDomainOp { ref detail }
                if detail == "client_domain op value is not valid UTF-8"),
            "expected InvalidClientDomainOp(not valid UTF-8), got {err:?}"
        );
    }

    // ── 12. "other" subsequent op with no source account → UnexpectedOperationSource

    /// A subsequent ManageData op with an unrecognised key (not web_auth_domain
    /// or client_domain) and NO source account must be rejected with
    /// `UnexpectedOperationSource`.
    #[test]
    fn reject_other_subsequent_op_no_source() {
        // Extra op: valid ManageData key but no source_account.
        let extra = Operation {
            source_account: None,
            body: OperationBody::ManageData(ManageDataOp {
                data_name: str_to_string64("some_other_key"),
                data_value: Some(bytes_to_data_value(b"value")),
            }),
        };
        let xdr = build_fixture(FixtureParams {
            extra_ops: vec![extra],
            ..Default::default()
        });
        let err = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap_err();
        assert!(
            matches!(err, Sep10Error::UnexpectedOperationSource { ref detail, .. }
                if detail.contains("has no source account")),
            "expected UnexpectedOperationSource(has no source account), got {err:?}"
        );
    }

    // ── 13. Muxed M-key client account round-trips correctly ─────────────────

    /// A challenge whose first-op source is an M-key (muxed ed25519) must parse
    /// successfully and expose the M-key strkey as `client_account`. Exercises
    /// the `MuxedEd25519` arm of `muxed_account_to_strkey`.
    #[test]
    fn accept_muxed_m_key_client_account() {
        use stellar_xdr::{MuxedAccountMed25519, Uint256};

        let nonce_raw = [0xABu8; 48];
        let nonce_b64 = BASE64_STANDARD.encode(nonce_raw);
        let server = server_pub_key();
        let client = client_pub_key();
        let server_muxed = MuxedAccount::Ed25519(Uint256(server.0));
        let server_muxed2 = MuxedAccount::Ed25519(Uint256(server.0));

        // M-key: same ed25519 bytes as client_pub_key but with mux id = 42.
        let mux_id: u64 = 42;
        let muxed_client = MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
            id: mux_id,
            ed25519: Uint256(client.0),
        });

        let ops: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            Operation {
                source_account: Some(muxed_client),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64(&format!("{HOME_DOMAIN} auth")),
                    data_value: Some(bytes_to_data_value(nonce_b64.as_bytes())),
                }),
            },
            Operation {
                source_account: Some(server_muxed2),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: Some(bytes_to_data_value(WEB_AUTH_DOMAIN.as_bytes())),
                }),
            },
        ]
        .try_into()
        .unwrap();

        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_000_000_000),
                max_time: TimePoint(1_000_000_900),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionExt::V0,
        };
        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let hint: [u8; 4] = vk.to_bytes()[28..32].try_into().unwrap();
        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
            }]
            .try_into()
            .unwrap();
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let challenge = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap();

        // The M-key strkey starts with 'M'.
        assert!(
            challenge.client_account.starts_with('M'),
            "muxed M-key client account must start with 'M', got {}",
            challenge.client_account
        );
        // The M-key round-trips: parsing it back gives the same mux id.
        let parsed_m: stellar_strkey::ed25519::MuxedAccount =
            challenge.client_account.parse().unwrap();
        assert_eq!(parsed_m.id, mux_id);
        assert_eq!(parsed_m.ed25519, client.0);
    }

    // ── 14. PreconditionsV2 with time_bounds present → valid happy path ───────

    /// A challenge using `Preconditions::V2` WITH `time_bounds` set must parse
    /// and validate successfully. Exercises the V2-with-timebounds success
    /// branch in `extract_time_bounds`.
    #[test]
    fn accept_preconditions_v2_with_time_bounds() {
        use stellar_xdr::{Duration, PreconditionsV2, VecM};

        let nonce_raw = [0xABu8; 48];
        let nonce_b64 = BASE64_STANDARD.encode(nonce_raw);
        let server = server_pub_key();
        let client = client_pub_key();
        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let server_muxed2 = MuxedAccount::Ed25519(stellar_xdr::Uint256(server.0));
        let client_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(client.0));

        let ops: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            Operation {
                source_account: Some(client_muxed),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64(&format!("{HOME_DOMAIN} auth")),
                    data_value: Some(bytes_to_data_value(nonce_b64.as_bytes())),
                }),
            },
            Operation {
                source_account: Some(server_muxed2),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str_to_string64("web_auth_domain"),
                    data_value: Some(bytes_to_data_value(WEB_AUTH_DOMAIN.as_bytes())),
                }),
            },
        ]
        .try_into()
        .unwrap();

        let sk = server_signing_key();
        let vk = ed25519_dalek::VerifyingKey::from(&sk);
        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            // Use PreconditionsV2 with time_bounds present.
            cond: Preconditions::V2(PreconditionsV2 {
                time_bounds: Some(TimeBounds {
                    min_time: TimePoint(1_000_000_000),
                    max_time: TimePoint(1_000_000_900),
                }),
                ledger_bounds: None,
                min_seq_num: None,
                min_seq_age: Duration(0),
                min_seq_ledger_gap: 0,
                extra_signers: VecM::default(),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionExt::V0,
        };
        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(&tx_hash);
        let hint: [u8; 4] = vk.to_bytes()[28..32].try_into().unwrap();
        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(sig.to_bytes().to_vec().try_into().unwrap()),
            }]
            .try_into()
            .unwrap();
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let challenge = Challenge::parse_and_validate(
            &xdr,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .unwrap();
        assert_eq!(challenge.web_auth_domain, WEB_AUTH_DOMAIN);
    }

    // ── Depth-bomb regression ─────────────────────────────────────────────────

    /// A `TransactionEnvelope::Tx` with a 600-deep
    /// `SorobanAuthorizedInvocation.sub_invocations` chain is rejected by
    /// `parse_and_validate` with `Sep10Error::XdrDecodeError`.
    ///
    /// The depth (600) exceeds `XDR_DECODE_MAX_DEPTH` (500). The bounded
    /// decoder in `parse_and_validate` returns an error at step 1 (XDR
    /// decode) before the signer is reached or any other field is validated.
    ///
    /// The fixture is encoded with `Limits::none()` (write-side; writing 600
    /// levels fits the test stack). Only the bounded production path decodes
    /// it.
    #[test]
    fn deep_sub_invocations_chain_rejected_at_challenge_parse() {
        use stellar_xdr::{
            ContractId, Hash, HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Limits, Memo,
            MuxedAccount, Operation, OperationBody, Preconditions, ScAddress, SequenceNumber,
            SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
            SorobanCredentials, Transaction, TransactionExt, TransactionV1Envelope, Uint256, VecM,
            WriteXdr,
        };

        let leaf_fn = SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0xABu8; 32]))),
            function_name: "f".try_into().expect("short name"),
            args: VecM::default(),
        });

        // Build a 600-deep chain iteratively (innermost first, wrap outward).
        let mut inner = SorobanAuthorizedInvocation {
            function: leaf_fn.clone(),
            sub_invocations: VecM::default(),
        };
        for _ in 0..599 {
            inner = SorobanAuthorizedInvocation {
                function: leaf_fn.clone(),
                sub_invocations: vec![inner].try_into().expect("single-element VecM"),
            };
        }

        let auth_entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: inner,
        };

        let op = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: HostFunction::InvokeContract(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([0xABu8; 32]))),
                    function_name: "f".try_into().expect("short name"),
                    args: VecM::default(),
                }),
                auth: vec![auth_entry].try_into().expect("single auth entry"),
            }),
        };

        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![op].try_into().expect("single operation"),
            ext: TransactionExt::V0,
        };

        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });

        // ENCODE with Limits::none() (write-side); does not invoke the bounded
        // read path. Writing 600 levels of nesting fits the test stack.
        let deep_xdr_b64 = envelope
            .to_xdr_base64(Limits::none())
            .expect("encoding a deep structure must succeed");

        let err = Challenge::parse_and_validate(
            &deep_xdr_b64,
            TESTNET_PASSPHRASE,
            HOME_DOMAIN,
            WEB_AUTH_DOMAIN,
            &server_strkey(),
            now_in_window(),
        )
        .expect_err("600-deep chain must be rejected before stack exhaustion");

        assert!(
            matches!(err, Sep10Error::XdrDecodeError { .. }),
            "expected XdrDecodeError; got {err:?}"
        );
    }
}
