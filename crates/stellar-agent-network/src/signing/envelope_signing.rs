//! SEP-23 envelope signing helper.
//!
//! `attach_signature` is the single call site for SEP-23
//! payload-construction + signature-attachment logic. Both
//! `ClassicOpBuilder::build_and_sign` and the CLI `pay.rs::sign_envelope`
//! function delegate here.
//!
//! # Signing discipline
//!
//! The helper decodes the base64 envelope, builds its SEP-23 payload with
//! [`TxSigningPayload::for_envelope`], calls `signer.sign_tx_payload` exactly
//! once, attaches the resulting
//! `DecoratedSignature`, and re-encodes the signed envelope as base64.
//! Signing is fully off-chain.
//!
//! Retries in the submit layer operate on the already-signed bytes;
//! this function is never called again after initial signing.
//!
//! # Checked chains and Mainnet
//!
//! `attach_signature` refuses the mainnet passphrase before any key access.
//! A checked-chain signature is produced by [`attach_signature_authorized`],
//! which checks a transaction authorization and durably claims it before
//! calling the signer, then rechecks freshness and verifies the signature
//! before attaching it.

use stellar_agent_core::envelope_decode::TRANSACTION_ENVELOPE_XDR_FORM;
use stellar_agent_core::error::{NetworkError, ProtocolError, WalletError};
use stellar_agent_core::profile::caip2::Caip2;
use stellar_xdr::{
    DecoratedSignature, Limits, ReadXdr, Signature, SignatureHint, TransactionEnvelope, WriteXdr,
};

use crate::CheckedChain;
use crate::mainnet::authorization::{Authorization, Transaction};
use crate::mainnet::digest::approval_subject_classic;
use crate::mainnet::refusal::{AuthorizedPathError, require};
use crate::mainnet::{MainnetConsumer, MainnetPrecondition, SignerRole};
use crate::signing::verify_binding::signature_verifies;
use crate::signing::{Signer, TxSigningPayload};
use crate::submit::{MAINNET_PASSPHRASE, replay_identity};

/// Decodes a base64 `TransactionEnvelope`, attaches an ed25519 signature
/// constructed via `signer`, and returns the re-encoded signed envelope.
///
/// This is the single SEP-23 signing call site. It handles both `Tx` (V1) and
/// `TxFeeBump` envelopes (the SEP-23 tagged-transaction variants); legacy `TxV0`
/// envelopes are rejected.
///
/// The mainnet passphrase is refused before the envelope is decoded and
/// before any call on `signer`, for every envelope kind;
/// [`attach_signature_authorized`] is the mainnet signing path.
///
/// # Errors
///
/// - [`WalletError::Network`] wrapping [`NetworkError::MainnetWriteForbidden`]
///   if `network_passphrase` is the mainnet passphrase.
/// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`] if
///   the envelope cannot be decoded or re-encoded, or is a legacy `TxV0`
///   envelope.
/// - [`WalletError::Auth`] or [`WalletError::WalletState`] from the signer.
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::signing::SoftwareSigningKey;
/// use stellar_agent_network::signing::envelope_signing::attach_signature;
///
/// # async fn run(unsigned_xdr: &str) -> Result<(), stellar_agent_core::WalletError> {
/// let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
/// let signed = attach_signature(unsigned_xdr, &key, "Test SDF Network ; September 2015").await?;
/// # Ok(()) }
/// ```
pub async fn attach_signature(
    unsigned_envelope_xdr: &str,
    signer: &dyn Signer,
    network_passphrase: &str,
) -> Result<String, WalletError> {
    if network_passphrase == MAINNET_PASSPHRASE {
        return Err(WalletError::Network(NetworkError::MainnetWriteForbidden));
    }
    let envelope = decode_envelope(unsigned_envelope_xdr)?;
    let payload = TxSigningPayload::for_envelope(&envelope, network_passphrase)?;

    // Invoke the signer exactly once, then read the key for the hint.
    #[cfg(feature = "test-hooks")]
    record_sign_request_for_test();
    let sig_bytes = signer.sign_tx_payload(&payload).await?;
    let public_key = signer.public_key().await?;
    append_signature(envelope, &public_key.0, &sig_bytes)
}

/// Signs a classic `Tx` envelope under a checked transaction authorization,
/// and returns the re-encoded signed envelope.
///
/// A fee-bump envelope is refused first, after decoding and before reading the
/// clock. Before any signer call, checks start with the chain: both the
/// passphrase and the bound chain must match `C::CHAIN` (an unknown passphrase
/// refuses with `ChainNotMainnet` for mainnet and `ChainMismatch` for testnet).
/// The consumer must then match the bound verb. Next comes expiry on
/// [`crate::clock::now_ms`], followed by the digest of the unsigned envelope
/// text. Checks then compare the transaction hash under
/// `C::CHAIN.network_passphrase()`, the source account, the sequence, and the
/// bound agent signer role. The window store durably claims the authorization
/// before any call on `signer`; the signing call itself is the only call on
/// `signer` (no separate `public_key` read is issued here). A late signature is
/// discarded; a refusal after the claim keeps its spend counted. After signing,
/// the signature must verify under the transaction's checked payload against
/// the authorization's bound signer key before it is attached with that key's
/// hint.
///
/// Compiled in every build; checked testnet signing executes in both builds,
/// while without `mainnet-write` the `Mainnet` marker is empty so no mainnet
/// authorization value exists.
///
/// # Compile-time contract
///
/// Both checked chains type-check through the same entry, while non-transaction
/// authorization uses are refused at compile time:
///
/// ```
/// use stellar_agent_network::mainnet::MainnetConsumer;
/// use stellar_agent_network::mainnet::authorization::{
///     Authorization, MainnetTxSignAuthorization, Transaction,
/// };
/// use stellar_agent_network::signing::Signer;
/// use stellar_agent_network::signing::envelope_signing::attach_signature_authorized;
/// use stellar_agent_network::Testnet;
///
/// fn _checked_chains_compile(
///     xdr: &str,
///     signer: &dyn Signer,
///     passphrase: &str,
///     testnet: &Authorization<Testnet, Transaction>,
///     mainnet: &MainnetTxSignAuthorization,
/// ) {
///     let _ = attach_signature_authorized(xdr, signer, passphrase, MainnetConsumer::CliPay, testnet);
///     let _ = attach_signature_authorized(xdr, signer, passphrase, MainnetConsumer::CliPay, mainnet);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use stellar_agent_network::mainnet::MainnetConsumer;
/// use stellar_agent_network::mainnet::authorization::{Authorization, SorobanIntent};
/// use stellar_agent_network::signing::Signer;
/// use stellar_agent_network::signing::envelope_signing::attach_signature_authorized;
/// use stellar_agent_network::Testnet;
///
/// fn wrong_use(
///     xdr: &str,
///     signer: &dyn Signer,
///     passphrase: &str,
///     authorization: &Authorization<Testnet, SorobanIntent>,
/// ) {
///     let _ = attach_signature_authorized(xdr, signer, passphrase, MainnetConsumer::CliPay, authorization);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use stellar_agent_network::mainnet::MainnetConsumer;
/// use stellar_agent_network::mainnet::authorization::{Authorization, SignedSorobanIntent};
/// use stellar_agent_network::signing::Signer;
/// use stellar_agent_network::signing::envelope_signing::attach_signature_authorized;
/// use stellar_agent_network::Testnet;
///
/// fn signed_soroban_use(
///     xdr: &str,
///     signer: &dyn Signer,
///     passphrase: &str,
///     authorization: &Authorization<Testnet, SignedSorobanIntent>,
/// ) {
///     let _ = attach_signature_authorized(xdr, signer, passphrase, MainnetConsumer::CliPay, authorization);
/// }
/// ```
///
/// # Errors
///
/// - [`WalletError::Network`] wrapping
///   [`NetworkError::MainnetAuthorizationRefused`] if a check fails, the
///   passphrase does not match `C::CHAIN`, the envelope is a fee bump, or the
///   signature does not verify. The broken precondition is logged.
/// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`] if
///   the envelope cannot be decoded or re-encoded, or is a legacy `TxV0`
///   envelope.
/// - `wallet.clock_error` if the clock cannot be read.
/// - [`WalletError::Auth`] or [`WalletError::WalletState`] from the signer.
///
/// # Panics
///
/// Never panics.
pub async fn attach_signature_authorized<C: CheckedChain>(
    unsigned_envelope_xdr: &str,
    signer: &dyn Signer,
    network_passphrase: &str,
    consumer: MainnetConsumer,
    authorization: &Authorization<C, Transaction>,
) -> Result<String, WalletError> {
    authorized_signature(
        unsigned_envelope_xdr,
        signer,
        network_passphrase,
        consumer,
        authorization,
    )
    .await
    .map_err(|error| error.report("attach_signature_authorized"))
}

/// [`attach_signature_authorized`] with the broken precondition kept for the
/// caller.
pub(crate) async fn authorized_signature<C: CheckedChain>(
    unsigned_envelope_xdr: &str,
    signer: &dyn Signer,
    network_passphrase: &str,
    consumer: MainnetConsumer,
    authorization: &Authorization<C, Transaction>,
) -> Result<String, AuthorizedPathError> {
    let envelope = decode_envelope(unsigned_envelope_xdr)?;
    // A transaction authorization covers a transaction envelope; a fee bump
    // is a domain of its own.
    if matches!(envelope, TransactionEnvelope::TxFeeBump(_)) {
        return Err(AuthorizedPathError::Refused(
            MainnetPrecondition::BindingMismatch,
        ));
    }

    let unknown_chain_refusal = if C::CHAIN.is_mainnet() {
        MainnetPrecondition::ChainNotMainnet
    } else {
        MainnetPrecondition::ChainMismatch
    };
    let chain = Caip2::from_passphrase(network_passphrase)
        .ok_or(AuthorizedPathError::Refused(unknown_chain_refusal))?;
    authorization.check_chain(chain)?;
    authorization.check_consumer(consumer)?;
    authorization.check_not_expired(crate::clock::now_ms()?)?;

    authorization.check_unsigned_envelope(&approval_subject_classic(unsigned_envelope_xdr))?;
    let payload = TxSigningPayload::authorized(&envelope, authorization)?;
    let (source, sequence) = replay_identity(&envelope)?;
    authorization.check_source_sequence(&source, sequence)?;

    let bound_key = authorization.signer_public_key();
    authorization.check_signer(&bound_key, SignerRole::AgentSigner)?;
    authorization.claim()?;
    #[cfg(feature = "test-hooks")]
    record_sign_request_for_test();
    let sig_bytes = signer.sign_tx_payload(&payload).await?;
    authorization.check_not_expired(crate::clock::now_ms()?)?;
    require(
        signature_verifies(&bound_key, payload.as_bytes(), &sig_bytes),
        MainnetPrecondition::SignatureInvalid,
    )?;
    Ok(append_signature(envelope, &bound_key, &sig_bytes)?)
}

#[cfg(feature = "test-hooks")]
thread_local! {
    static SIGN_REQUESTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[must_use]
pub fn sign_requests_on_this_thread() -> usize {
    SIGN_REQUESTS.with(std::cell::Cell::get)
}

#[cfg(feature = "test-hooks")]
#[allow(
    clippy::expect_used,
    reason = "an enabled acceptance observer must record every sign request"
)]
fn record_sign_request_for_test() {
    SIGN_REQUESTS.with(|count| count.set(count.get() + 1));
    if std::env::var_os("STELLAR_AGENT_TEST_COUNT_SIGNS").is_some() {
        use std::io::Write as _;
        let home = stellar_agent_core::profile::schema::sandboxed_override("STELLAR_AGENT_HOME")
            .expect("the sign observer requires an isolated acceptance home");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(home.join("sign-requests"))
            .expect("acceptance sign counter");
        writeln!(file, "sign").expect("append acceptance sign count");
    }
}

/// Refuses a decoded W address before an intake persists or accesses a key.
/// Malformed XDR remains subject to the caller's existing validation order.
///
/// # Errors
///
/// Returns `protocol.xdr_codec_failed` for a CAP-84 muxed contract address.
pub fn check_envelope_address_forms(envelope_xdr: &str) -> Result<(), WalletError> {
    if let Ok(envelope) = TransactionEnvelope::from_xdr_base64(
        envelope_xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(envelope_xdr.len()),
    ) {
        refuse_muxed_contract(&envelope)?;
    }
    Ok(())
}

/// Refuses a decoded envelope that carries a muxed contract address.
pub(crate) fn refuse_muxed_contract(envelope: &TransactionEnvelope) -> Result<(), WalletError> {
    if stellar_agent_core::sc_address::envelope_has_muxed_contract(envelope) {
        return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: stellar_agent_core::sc_address::MUXED_CONTRACT_REFUSAL.to_owned(),
        }));
    }
    Ok(())
}

/// Decodes a caller-supplied envelope under the untrusted-input limits.
fn decode_envelope(envelope_xdr: &str) -> Result<TransactionEnvelope, WalletError> {
    // The unsigned envelope is caller-supplied and untrusted; bounded limits
    // prevent a deeply nested auth-invocation tree from exhausting the stack.
    let envelope = TransactionEnvelope::from_xdr_base64(
        envelope_xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(envelope_xdr.len()),
    )
    .map_err(|_| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!(
                "failed to decode TransactionEnvelope: {TRANSACTION_ENVELOPE_XDR_FORM}"
            ),
        })
    })?;
    refuse_muxed_contract(&envelope)?;
    Ok(envelope)
}

/// Appends the signature by `public_key` to the envelope's signature list and
/// re-encodes the envelope.
fn append_signature(
    mut envelope: TransactionEnvelope,
    public_key: &[u8; 32],
    sig_bytes: &[u8; 64],
) -> Result<String, WalletError> {
    // The hint is the last 4 bytes of the 32-byte public key.
    let hint_bytes: [u8; 4] = [
        public_key[28],
        public_key[29],
        public_key[30],
        public_key[31],
    ];

    let decorated = DecoratedSignature {
        hint: SignatureHint(hint_bytes),
        // sig_bytes is [u8; 64]; BytesM<64> only exposes a fallible TryFrom, so
        // the conversion is mapped through `?` even though it cannot fail here.
        signature: Signature(sig_bytes.to_vec().try_into().map_err(|_| {
            WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: "signature is not 64 bytes".to_owned(),
            })
        })?),
    };

    // Append the decorated signature to the matching envelope's signature list.
    let too_many = |_| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: "too many signatures for VecM<DecoratedSignature, 20>".to_owned(),
        })
    };
    match &mut envelope {
        TransactionEnvelope::Tx(v1) => {
            let mut sigs: Vec<DecoratedSignature> = v1.signatures.to_vec();
            sigs.push(decorated);
            v1.signatures = sigs.try_into().map_err(too_many)?;
        }
        TransactionEnvelope::TxFeeBump(fb) => {
            let mut sigs: Vec<DecoratedSignature> = fb.signatures.to_vec();
            sigs.push(decorated);
            fb.signatures = sigs.try_into().map_err(too_many)?;
        }
        TransactionEnvelope::TxV0(_) => {
            return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: "legacy V0 transaction envelopes are not supported".to_owned(),
            }));
        }
    }

    envelope.to_xdr_base64(Limits::none()).map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("signed TransactionEnvelope XDR base64 encode failed: {e}"),
        })
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only"
)]
mod tests {
    use super::*;
    use crate::signing::SoftwareSigningKey;
    use crate::signing::test_doubles::CountingSigner;
    use ed25519_dalek::{Signature as DalekSignature, Verifier, VerifyingKey};
    use sha2::{Digest, Sha256};
    use stellar_agent_core::error::{ProtocolError, WalletError};
    use stellar_xdr::{
        FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
        FeeBumpTransactionInnerTx, Hash, Limits, Memo, MuxedAccount, Preconditions, ReadXdr,
        SequenceNumber, Transaction, TransactionEnvelope, TransactionExt,
        TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction, TransactionV0,
        TransactionV0Envelope, TransactionV0Ext, TransactionV1Envelope, Uint256, WriteXdr,
    };

    // ── Fixture helpers ───────────────────────────────────────────────────────

    const TESTNET: &str = "Test SDF Network ; September 2015";
    const MAINNET: &str = "Public Global Stellar Network ; September 2015";
    /// A third network, for properties that compare two non-mainnet ones.
    const FUTURENET: &str = "Test SDF Future Network ; October 2022";

    /// Builds a minimal, unsigned `TransactionEnvelope::Tx` (V1) containing a
    /// single Payment operation and returns its base64 XDR.
    ///
    /// The source account is derived from seed `[1u8; 32]` (public test fixture).
    fn unsigned_v1_envelope_b64() -> String {
        use stellar_agent_core::StellarAmount;

        let mut builder = crate::builder::ClassicOpBuilder::new(
            // G-strkey for seed [1u8; 32] via ed25519-dalek:
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            101,
            TESTNET,
            100,
        );
        builder
            .payment(
                "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
                StellarAmount::from_stroops(10_000_000),
                &crate::builder::Asset::Native,
            )
            .expect("payment op");
        builder.build().expect("build unsigned envelope")
    }

    #[tokio::test]
    async fn muxed_contract_envelope_refuses_before_signature() {
        let signer = CountingSigner::new([5; 32]);
        let mut tx = stellar_xdr::TransactionV1Envelope::default();
        tx.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::InvokeHostFunction(
                stellar_xdr::InvokeHostFunctionOp {
                    host_function: stellar_xdr::HostFunction::InvokeContract(
                        stellar_xdr::InvokeContractArgs {
                            contract_address: stellar_xdr::ScAddress::MuxedContract(
                                stellar_xdr::MuxedContract {
                                    id: 7,
                                    contract_id: stellar_xdr::ContractId(stellar_xdr::Hash(
                                        [3; 32],
                                    )),
                                },
                            ),
                            ..Default::default()
                        },
                    ),
                    auth: Default::default(),
                },
            ),
        }]
        .try_into()
        .unwrap();
        let encoded = TransactionEnvelope::Tx(tx)
            .to_xdr_base64(Limits::none())
            .unwrap();
        let result = attach_signature(&encoded, &signer, TESTNET).await;
        assert_eq!(signer.sign_calls(), 0);
        let error = result.unwrap_err();
        assert_eq!(error.code(), "protocol.xdr_codec_failed");
        assert!(
            error
                .to_string()
                .ends_with("a muxed contract address (W) is not accepted on this path")
        );
    }

    /// Builds a `TransactionEnvelope::TxV0` and returns its base64 XDR.
    fn v0_envelope_b64() -> String {
        let envelope = TransactionEnvelope::TxV0(TransactionV0Envelope {
            tx: TransactionV0 {
                source_account_ed25519: Uint256([0u8; 32]),
                fee: 100,
                seq_num: SequenceNumber(1),
                time_bounds: None,
                memo: Memo::None,
                operations: vec![].try_into().expect("empty ops"),
                ext: TransactionV0Ext::V0,
            },
            signatures: vec![].try_into().expect("empty sigs"),
        });
        envelope.to_xdr_base64(Limits::none()).expect("encode v0")
    }

    /// Builds a `TransactionEnvelope::TxFeeBump` and returns its base64 XDR.
    fn fee_bump_envelope_b64() -> String {
        let inner_v1 = TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
                fee: 100,
                seq_num: SequenceNumber(1),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: vec![].try_into().expect("empty ops"),
                ext: TransactionExt::V0,
            },
            signatures: vec![].try_into().expect("empty sigs"),
        };
        let fb_envelope = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
            tx: FeeBumpTransaction {
                fee_source: MuxedAccount::Ed25519(Uint256([0u8; 32])),
                fee: 200,
                inner_tx: FeeBumpTransactionInnerTx::Tx(inner_v1),
                ext: FeeBumpTransactionExt::V0,
            },
            signatures: vec![].try_into().expect("empty sigs"),
        });
        fb_envelope
            .to_xdr_base64(Limits::none())
            .expect("encode fee-bump")
    }

    // ── Happy-path tests ──────────────────────────────────────────────────────

    /// `attach_signature` on a valid unsigned V1 envelope returns a base64
    /// string that decodes to a `TransactionEnvelope::Tx` with exactly one
    /// `DecoratedSignature`.
    #[tokio::test]
    async fn happy_path_produces_one_decorated_signature() {
        let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
        let unsigned = unsigned_v1_envelope_b64();

        let signed = attach_signature(&unsigned, &key, TESTNET)
            .await
            .expect("attach_signature must succeed");

        let envelope = TransactionEnvelope::from_xdr_base64(&signed, Limits::none())
            .expect("signed envelope must decode");

        match envelope {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(
                    v1.signatures.len(),
                    1,
                    "exactly one DecoratedSignature expected"
                );
            }
            other => panic!(
                "expected TransactionEnvelope::Tx, got discriminant {:?}",
                other.discriminant()
            ),
        }
    }

    /// The attached signature is a valid ed25519 signature over the SEP-23
    /// `TransactionSignaturePayload` hash.
    ///
    /// Verifies end-to-end: construct the same SEP-23 payload, SHA-256 hash it,
    /// and assert the attached signature verifies under the signer's public key.
    #[tokio::test]
    async fn attached_signature_verifies_under_sep23_payload() {
        let seed = [3u8; 32];
        let key = SoftwareSigningKey::new_from_bytes(seed);
        let unsigned = unsigned_v1_envelope_b64();

        let signed_b64 = attach_signature(&unsigned, &key, TESTNET)
            .await
            .expect("attach_signature must succeed");

        // Reconstruct the SEP-23 hash independently.
        let unsigned_env =
            TransactionEnvelope::from_xdr_base64(&unsigned, Limits::none()).expect("decode");
        let tx = match &unsigned_env {
            TransactionEnvelope::Tx(v1) => v1.tx.clone(),
            _ => panic!("expected Tx"),
        };
        let network_id_hash = Hash(Sha256::digest(TESTNET.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx);
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).expect("encode payload");
        let expected_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();

        // Extract the attached signature from the signed envelope.
        let signed_env = TransactionEnvelope::from_xdr_base64(&signed_b64, Limits::none())
            .expect("decode signed");
        let sig_bytes = match &signed_env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.signatures.len(), 1);
                v1.signatures[0].signature.0.as_slice().to_vec()
            }
            _ => panic!("expected Tx"),
        };

        // Verify with ed25519-dalek.
        let pk_strkey = key.public_key().await.expect("public_key");
        let vk = VerifyingKey::from_bytes(&pk_strkey.0).expect("verifying key");
        let sig_arr: [u8; 64] = sig_bytes.try_into().expect("signature must be 64 bytes");
        let sig = DalekSignature::from_bytes(&sig_arr);
        vk.verify(&expected_hash, &sig)
            .expect("signature must verify against reconstructed SEP-23 payload hash");
    }

    /// The hint bytes are the last 4 bytes of the ed25519 public key.
    ///
    /// Stellar hint convention: `DecoratedSignature.hint = public_key[28..32]`.
    #[tokio::test]
    async fn hint_bytes_are_last_four_bytes_of_public_key() {
        let key = SoftwareSigningKey::new_from_bytes([7u8; 32]);
        let unsigned = unsigned_v1_envelope_b64();

        let signed_b64 = attach_signature(&unsigned, &key, TESTNET)
            .await
            .expect("attach_signature must succeed");

        let expected_pk = key.public_key().await.expect("public_key");
        let expected_hint: [u8; 4] = expected_pk.0[28..32].try_into().expect("slice len");

        let signed_env =
            TransactionEnvelope::from_xdr_base64(&signed_b64, Limits::none()).expect("decode");
        match &signed_env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.signatures.len(), 1, "exactly one signature");
                assert_eq!(
                    v1.signatures[0].hint.0, expected_hint,
                    "hint must be last 4 bytes of public key"
                );
            }
            _ => panic!("expected Tx"),
        }
    }

    /// `attach_signature` is deterministic: the same key, passphrase, and
    /// unsigned envelope always produce the identical signed base64 string.
    ///
    /// ed25519 is a deterministic signature scheme (RFC 8032 §5.1); this test
    /// confirms the SEP-23 payload construction path is also deterministic.
    #[tokio::test]
    async fn signing_is_deterministic() {
        let key = SoftwareSigningKey::new_from_bytes([42u8; 32]);
        let unsigned = unsigned_v1_envelope_b64();

        let signed_1 = attach_signature(&unsigned, &key, TESTNET)
            .await
            .expect("first call");
        let signed_2 = attach_signature(&unsigned, &key, TESTNET)
            .await
            .expect("second call");

        assert_eq!(
            signed_1, signed_2,
            "identical inputs must produce identical signed envelopes"
        );
    }

    /// Different network passphrases produce different signatures over the same
    /// envelope and key.
    ///
    /// The SEP-23 `TransactionSignaturePayload.network_id` is `SHA-256(passphrase)`,
    /// so a different passphrase changes the pre-image and therefore the hash and
    /// the ed25519 signature.
    #[tokio::test]
    async fn different_passphrase_produces_different_signature() {
        let key = SoftwareSigningKey::new_from_bytes([5u8; 32]);
        let unsigned = unsigned_v1_envelope_b64();

        let signed_testnet = attach_signature(&unsigned, &key, TESTNET)
            .await
            .expect("testnet sign");
        let signed_futurenet = attach_signature(&unsigned, &key, FUTURENET)
            .await
            .expect("futurenet sign");

        // Different network_id hash → different SEP-23 payload hash → different signature.
        assert_ne!(
            signed_testnet, signed_futurenet,
            "different passphrases must produce different signatures"
        );
    }

    /// The mainnet passphrase is refused before the signer is asked for its
    /// key or a signature.
    #[tokio::test]
    async fn a_mainnet_passphrase_is_refused_before_any_key_access() {
        let signer = CountingSigner::new([5u8; 32]);

        let err = attach_signature(&unsigned_v1_envelope_b64(), &signer, MAINNET)
            .await
            .expect_err("mainnet must be refused");

        assert_eq!(err.code(), "network.mainnet_write_forbidden");
        assert_eq!(signer.key_accesses(), 0, "no key access before the refusal");
    }

    /// A fee-bump envelope on mainnet is refused before any key access, as a
    /// transaction envelope is.
    #[tokio::test]
    async fn a_mainnet_fee_bump_is_refused_before_any_key_access() {
        let signer = CountingSigner::new([5u8; 32]);

        let err = attach_signature(&fee_bump_envelope_b64(), &signer, MAINNET)
            .await
            .expect_err("mainnet must be refused");

        assert_eq!(err.code(), "network.mainnet_write_forbidden");
        assert_eq!(signer.key_accesses(), 0, "no key access before the refusal");
    }

    /// Two sequential calls to `attach_signature` accumulate two signatures.
    ///
    /// The second call operates on the already-signed envelope from the first
    /// call. Both `DecoratedSignature` entries must be present and have the
    /// correct hints for their respective signing keys.
    #[tokio::test]
    async fn sequential_sign_accumulates_signatures() {
        let key_a = SoftwareSigningKey::new_from_bytes([1u8; 32]);
        let key_b = SoftwareSigningKey::new_from_bytes([2u8; 32]);
        let unsigned = unsigned_v1_envelope_b64();

        let once_signed = attach_signature(&unsigned, &key_a, TESTNET)
            .await
            .expect("first sign");
        let twice_signed = attach_signature(&once_signed, &key_b, TESTNET)
            .await
            .expect("second sign");

        let envelope =
            TransactionEnvelope::from_xdr_base64(&twice_signed, Limits::none()).expect("decode");

        match envelope {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(
                    v1.signatures.len(),
                    2,
                    "two sequential signers must produce two DecoratedSignatures"
                );
                // Verify hints match the respective public keys.
                let pk_a = key_a.public_key().await.expect("pk_a");
                let pk_b = key_b.public_key().await.expect("pk_b");
                let hint_a: [u8; 4] = pk_a.0[28..32].try_into().expect("4 bytes");
                let hint_b: [u8; 4] = pk_b.0[28..32].try_into().expect("4 bytes");
                assert_eq!(v1.signatures[0].hint.0, hint_a, "first hint must be key_a");
                assert_eq!(v1.signatures[1].hint.0, hint_b, "second hint must be key_b");
            }
            _ => panic!("expected Tx"),
        }
    }

    /// The 21st call to `attach_signature` on the same envelope triggers a
    /// `WalletError::Protocol(ProtocolError::XdrCodecFailed)` with a detail
    /// message containing "too many signatures".
    ///
    /// `VecM<DecoratedSignature, 20>` is the Stellar XDR limit.
    #[tokio::test]
    async fn twenty_first_signature_exceeds_stellar_limit() {
        let key = SoftwareSigningKey::new_from_bytes([9u8; 32]);
        let unsigned = unsigned_v1_envelope_b64();

        // Attach 20 signatures using the same key (no real uniqueness required;
        // the limit check fires on the count, not on uniqueness of signers).
        let mut current = unsigned;
        for i in 0..20 {
            current = attach_signature(&current, &key, TESTNET)
                .await
                .unwrap_or_else(|e| panic!("signature {i} failed: {e:?}"));
        }

        // The 21st call must fail with XdrCodecFailed / too many signatures.
        let err = attach_signature(&current, &key, TESTNET)
            .await
            .expect_err("21st signature must exceed VecM<_, 20> limit");

        assert!(
            matches!(
                &err,
                WalletError::Protocol(ProtocolError::XdrCodecFailed { detail })
                    if detail.contains("too many signatures")
            ),
            "expected XdrCodecFailed with 'too many signatures', got: {err:?}"
        );
    }

    // ── Error-path tests ──────────────────────────────────────────────────────

    /// Invalid base64 returns `WalletError::Protocol(ProtocolError::XdrCodecFailed)`
    /// with a detail containing "failed to decode TransactionEnvelope".
    #[tokio::test]
    async fn invalid_base64_returns_xdr_codec_failed() {
        let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);

        let err = attach_signature("not-valid-base64!!!", &key, TESTNET)
            .await
            .expect_err("invalid base64 must fail");

        assert!(
            matches!(
                &err,
                WalletError::Protocol(ProtocolError::XdrCodecFailed { detail })
                    if detail == DECODE_REFUSAL
            ),
            "expected XdrCodecFailed with decode message, got: {err:?}"
        );
    }

    /// The decode refusal of both failure classes: it states the accepted form
    /// and no decoder diagnostic.
    const DECODE_REFUSAL: &str =
        "failed to decode TransactionEnvelope: must be base64-encoded TransactionEnvelope XDR";

    /// Valid base64 that does not decode to any recognized XDR type returns
    /// `XdrCodecFailed` with [`DECODE_REFUSAL`].
    #[tokio::test]
    async fn random_base64_not_xdr_returns_xdr_codec_failed() {
        use base64::Engine as _;
        let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
        // 64 random bytes that are valid base64 but not a valid TransactionEnvelope XDR.
        let garbage_b64 = base64::engine::general_purpose::STANDARD.encode([0xAA_u8; 64]);

        let err = attach_signature(&garbage_b64, &key, TESTNET)
            .await
            .expect_err("garbage XDR must fail");

        assert!(
            matches!(
                &err,
                WalletError::Protocol(ProtocolError::XdrCodecFailed { detail })
                    if detail == DECODE_REFUSAL
            ),
            "expected XdrCodecFailed for garbage XDR bytes, got: {err:?}"
        );
    }

    /// A `TransactionEnvelope::TxV0` (legacy format) is rejected with
    /// `XdrCodecFailed`.
    ///
    /// TxV0 is a legacy format from before Protocol 13 and is not part of the
    /// SEP-23 tagged-transaction set. `attach_signature` rejects it immediately
    /// to prevent signing a format the network no longer accepts.
    #[tokio::test]
    async fn txv0_envelope_returns_xdr_codec_failed() {
        let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
        let v0_b64 = v0_envelope_b64();

        let err = attach_signature(&v0_b64, &key, TESTNET)
            .await
            .expect_err("TxV0 must be rejected");

        assert!(
            matches!(
                &err,
                WalletError::Protocol(ProtocolError::XdrCodecFailed { detail })
                    if detail.contains("legacy V0")
            ),
            "expected XdrCodecFailed mentioning legacy V0, got: {err:?}"
        );
    }

    /// A `TransactionEnvelope::TxFeeBump` is signed over the SEP-23
    /// `TxFeeBump`-tagged payload, and the attached signature verifies under the
    /// signer's public key.
    #[tokio::test]
    async fn txfeebump_envelope_is_signed_over_feebump_payload() {
        let seed = [5u8; 32];
        let key = SoftwareSigningKey::new_from_bytes(seed);
        let fb_b64 = fee_bump_envelope_b64();

        let signed_b64 = attach_signature(&fb_b64, &key, TESTNET)
            .await
            .expect("fee-bump envelope must be signed");

        // Reconstruct the SEP-23 hash over the TxFeeBump-tagged payload.
        let unsigned_env =
            TransactionEnvelope::from_xdr_base64(&fb_b64, Limits::none()).expect("decode");
        let fb_tx = match &unsigned_env {
            TransactionEnvelope::TxFeeBump(fb) => fb.tx.clone(),
            _ => panic!("expected TxFeeBump"),
        };
        let network_id_hash = Hash(Sha256::digest(TESTNET.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::TxFeeBump(fb_tx);
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).expect("encode payload");
        let expected_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();

        // Extract the attached signature from the signed fee-bump envelope.
        let signed_env = TransactionEnvelope::from_xdr_base64(&signed_b64, Limits::none())
            .expect("decode signed");
        let sig_bytes = match &signed_env {
            TransactionEnvelope::TxFeeBump(fb) => {
                assert_eq!(
                    fb.signatures.len(),
                    1,
                    "exactly one signature on the fee-bump"
                );
                fb.signatures[0].signature.0.as_slice().to_vec()
            }
            _ => panic!("expected TxFeeBump"),
        };

        let pk_strkey = key.public_key().await.expect("public_key");
        let vk = VerifyingKey::from_bytes(&pk_strkey.0).expect("verifying key");
        let sig_arr: [u8; 64] = sig_bytes.try_into().expect("signature must be 64 bytes");
        let sig = DalekSignature::from_bytes(&sig_arr);
        vk.verify(&expected_hash, &sig)
            .expect("fee-bump signature must verify over the TxFeeBump SEP-23 payload");
    }

    /// The attached signature is exactly 64 bytes (ed25519 wire format).
    #[tokio::test]
    async fn attached_signature_is_64_bytes() {
        let key = SoftwareSigningKey::new_from_bytes([11u8; 32]);
        let unsigned = unsigned_v1_envelope_b64();

        let signed_b64 = attach_signature(&unsigned, &key, TESTNET)
            .await
            .expect("must succeed");

        let env =
            TransactionEnvelope::from_xdr_base64(&signed_b64, Limits::none()).expect("decode");
        match env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.signatures.len(), 1);
                assert_eq!(
                    v1.signatures[0].signature.0.len(),
                    64,
                    "ed25519 signature must be exactly 64 bytes"
                );
            }
            _ => panic!("expected Tx"),
        }
    }

    /// Signing with two different keys over the same unsigned envelope produces
    /// two different signatures (sanity-check that key uniqueness is preserved).
    #[tokio::test]
    async fn different_keys_produce_different_signatures() {
        let key_a = SoftwareSigningKey::new_from_bytes([10u8; 32]);
        let key_b = SoftwareSigningKey::new_from_bytes([20u8; 32]);
        let unsigned = unsigned_v1_envelope_b64();

        let signed_a = attach_signature(&unsigned, &key_a, TESTNET)
            .await
            .expect("key_a sign");
        let signed_b = attach_signature(&unsigned, &key_b, TESTNET)
            .await
            .expect("key_b sign");

        // Different keys over the same transaction must produce different envelopes.
        assert_ne!(
            signed_a, signed_b,
            "different signing keys must produce different decorated signatures"
        );
    }

    /// The output envelope is valid XDR and decodes symmetrically:
    /// re-encoding the decoded envelope produces the same base64 bytes.
    #[tokio::test]
    async fn signed_envelope_round_trips_to_identical_bytes() {
        let key = SoftwareSigningKey::new_from_bytes([13u8; 32]);
        let unsigned = unsigned_v1_envelope_b64();

        let signed_b64 = attach_signature(&unsigned, &key, TESTNET)
            .await
            .expect("sign");

        let env =
            TransactionEnvelope::from_xdr_base64(&signed_b64, Limits::none()).expect("decode");
        let re_encoded = env.to_xdr_base64(Limits::none()).expect("re-encode");

        assert_eq!(
            signed_b64, re_encoded,
            "decoded-then-re-encoded envelope must be byte-for-byte identical"
        );
    }

    // ── Depth-bomb regression ─────────────────────────────────────────────────

    /// A `TransactionEnvelope` carrying a 600-deep `sub_invocations` chain is
    /// rejected by `attach_signature` before the signer is invoked.
    ///
    /// The bounded decoder at the start of `attach_signature` caps recursion at
    /// 500 and returns an `XdrCodecFailed` error, so the signer is never
    /// reached and the test stack is not exhausted.
    ///
    /// The deep fixture is encoded with `Limits::none()` (write-side; writing
    /// 600 levels fits the test stack). Only the bounded production path decodes.
    #[tokio::test]
    async fn attach_signature_deep_sub_invocations_rejected_before_signer() {
        use stellar_xdr::{
            ContractId, InvokeContractArgs, InvokeHostFunctionOp, ScAddress,
            SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
            SorobanCredentials,
        };

        let leaf_fn = SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0xABu8; 32]))),
            function_name: "g".try_into().expect("short name"),
            args: stellar_xdr::VecM::default(),
        });

        // Build the 600-deep chain iteratively (outermost built last).
        let mut inner = SorobanAuthorizedInvocation {
            function: leaf_fn.clone(),
            sub_invocations: stellar_xdr::VecM::default(),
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

        let invoke_op = stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: stellar_xdr::HostFunction::InvokeContract(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([0xCDu8; 32]))),
                    function_name: "go".try_into().expect("short name"),
                    args: stellar_xdr::VecM::default(),
                }),
                auth: vec![auth_entry].try_into().expect("single-entry VecM"),
            }),
        };

        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![invoke_op].try_into().expect("single op"),
            ext: TransactionExt::V0,
        };
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: stellar_xdr::VecM::default(),
        });

        // Encode with Limits::none() (write-side; does not decode).
        let deep_b64 = envelope
            .to_xdr_base64(Limits::none())
            .expect("encoding a deep structure must succeed");

        let key = SoftwareSigningKey::new_from_bytes([99u8; 32]);
        let result = attach_signature(&deep_b64, &key, TESTNET).await;

        assert!(
            result.is_err(),
            "a 600-deep sub_invocations chain must be rejected by attach_signature"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Protocol(ProtocolError::XdrCodecFailed { .. })
            ),
            "expected XdrCodecFailed from depth-exceeded decode, got: {err:?}"
        );
    }

    #[cfg(feature = "test-hooks")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn attach_signature_increments_sign_requests_without_writing_file_when_env_unset() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert!(std::env::var_os("STELLAR_AGENT_TEST_COUNT_SIGNS").is_none());
        let before = sign_requests_on_this_thread();
        let signer = CountingSigner::new([0x41; 32]);
        let unsigned = unsigned_v1_envelope_b64();
        attach_signature(&unsigned, &signer, TESTNET)
            .await
            .expect("testnet signing must succeed");
        assert_eq!(sign_requests_on_this_thread(), before + 1);
        assert!(
            !storage_sandbox.path().join("sign-requests").exists(),
            "sign-requests file must not be created when STELLAR_AGENT_TEST_COUNT_SIGNS is unset"
        );
    }

    // Checked Testnet envelope signing in both feature states.

    /// Envelope admission checks precede durable claim and any signer call
    /// across all eight classic consumers, policy and approval authority,
    /// ordinary and canonical mints; unknown/Futurenet/custom/Mainnet
    /// passphrases yield `ChainMismatch` for checked Testnet; corrupted headers
    /// refuse before claim; raw Mainnet refuses before any key.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn checked_envelope_admission_precedes_claim() {
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
        use stellar_xdr::{
            Memo, SequenceNumber, TransactionEnvelope, TransactionV0, TransactionV0Envelope,
            TransactionV0Ext, Uint256, VecM, WriteXdr as _,
        };

        use crate::mainnet::MainnetPrecondition as P;
        use crate::policy_state::DomainBinding;
        use crate::signing::payload::tests::checked_testnet::{
            TestnetClassicFixture, other_pubkey,
        };
        use crate::signing::payload::tests::{TESTNET_FIXED_NOW, TESTNET_SIGNER_SEED};

        // 1. All eight classic consumers: verify each bound consumer signs under its own verb
        //    and refuses every other classic verb with ConsumerMismatch and zero signer calls,
        //    covering policy/approval and ordinary/canonical mints.
        let all_classic_consumers = [
            MainnetConsumer::CliPay,
            MainnetConsumer::CliClaim,
            MainnetConsumer::CliCreateAccount,
            MainnetConsumer::CliTrustline,
            MainnetConsumer::McpPay,
            MainnetConsumer::McpClaim,
            MainnetConsumer::McpCreateAccount,
            MainnetConsumer::McpTrustline,
        ];
        for (index, consumer) in all_classic_consumers.into_iter().enumerate() {
            for approved in [false, true] {
                for canonical in [false, true] {
                    use crate::mainnet::resolve::final_tests::{
                        CONSUMER_SIGNER_SEED, ClassicCase, checked,
                    };
                    use ed25519_dalek::{Signature, VerifyingKey};

                    let label = format!("attach-{index}-{approved}-{canonical}");
                    let case =
                        ClassicCase::new(&label, Caip2::Testnet, consumer, |f| Ok(checked(f)))
                            .await
                            .unwrap();
                    let auth = case.signing_authorization(canonical, approved).await;
                    assert_eq!(auth.header.consumer, consumer, "{label}");
                    let signer = CountingSigner::new(CONSUMER_SIGNER_SEED);
                    let signed = attach_signature_authorized(
                        &case.rebuilt.unsigned_envelope_b64,
                        &signer,
                        TESTNET,
                        consumer,
                        &auth,
                    )
                    .await;
                    assert!(
                        signed.is_ok(),
                        "{label}: public attach must succeed: {signed:?}"
                    );
                    let signed = signed.unwrap();
                    let TransactionEnvelope::Tx(tx) =
                        TransactionEnvelope::from_xdr_base64(&signed, Limits::none()).unwrap()
                    else {
                        panic!("{label}: classic envelope")
                    };
                    assert_eq!(tx.signatures.len(), 1, "{label}");
                    let key = auth.signer_public_key();
                    let signature = &tx.signatures[0];
                    assert_eq!(signature.hint.0, key[28..], "{label}");
                    let DomainBinding::Transaction { tx_hash, .. } = &auth.payload.binding else {
                        panic!("transaction binding")
                    };
                    VerifyingKey::from_bytes(&key)
                        .unwrap()
                        .verify_strict(
                            tx_hash,
                            &Signature::from_slice(&signature.signature).unwrap(),
                        )
                        .unwrap();
                    assert_eq!(signer.public_key_calls(), 0, "{label}");
                    assert_eq!(signer.sign_calls(), 1, "{label}");
                    let bytes = std::fs::read(case.store.path()).unwrap();
                    let body: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
                    assert_eq!(body["authorizations"][0]["state"], "claimed", "{label}");
                }
            }
        }
        {
            let fx = TestnetClassicFixture::new("r2-ordinary-and-canonical").await;
            let signer = CountingSigner::new(TESTNET_SIGNER_SEED);

            // Ordinary mint (policy authority): test every mismatched consumer among the 8 classic verbs.
            let ordinary_auth = fx.resolve_ordinary().await;
            for other in all_classic_consumers {
                if other == MainnetConsumer::CliPay {
                    continue;
                }
                assert!(
                    matches!(
                        authorized_signature(
                            fx.source.envelope_xdr(),
                            &signer,
                            TESTNET,
                            other,
                            &ordinary_auth,
                        )
                        .await,
                        Err(AuthorizedPathError::Refused(P::ConsumerMismatch))
                    ),
                    "{other:?}"
                );
            }
            assert_eq!(signer.key_accesses(), 0);
            assert_eq!(fx.store_json()["authorizations"][0]["state"], "open");
            // Invalidate ordinary auth, then verify canonical mint signs cleanly.
            fx.invalidate_unused(ordinary_auth.id());

            let canonical_auth = fx.resolve_canonical("r2-canonical-bid").await;
            let signed = attach_signature_authorized(
                fx.source.envelope_xdr(),
                &signer,
                TESTNET,
                MainnetConsumer::CliPay,
                &canonical_auth,
            )
            .await
            .unwrap();
            assert!(!signed.is_empty());
            assert_eq!(signer.public_key_calls(), 0);
            assert_eq!(signer.sign_calls(), 1);
        }

        // Corrupted consumer headers refuse mismatched callers before claim.
        // A matching caller still refuses when the header differs from the stored mint.
        {
            let fx = TestnetClassicFixture::new("r2-eight-consumers").await;
            let mut auth = fx.resolve_ordinary().await;
            let signer = CountingSigner::new(TESTNET_SIGNER_SEED);
            for bound_consumer in all_classic_consumers {
                auth.header.consumer = bound_consumer;
                for candidate in all_classic_consumers {
                    if candidate == bound_consumer {
                        continue;
                    }
                    assert!(
                        matches!(
                            authorized_signature(
                                fx.source.envelope_xdr(),
                                &signer,
                                TESTNET,
                                candidate,
                                &auth,
                            )
                            .await,
                            Err(AuthorizedPathError::Refused(P::ConsumerMismatch))
                        ),
                        "bound={bound_consumer:?} candidate={candidate:?}"
                    );
                }
                if bound_consumer != MainnetConsumer::CliPay {
                    // Matching consumer passes check_consumer and fails at claim's ledger header check.
                    assert!(
                        matches!(
                            authorized_signature(
                                fx.source.envelope_xdr(),
                                &signer,
                                TESTNET,
                                bound_consumer,
                                &auth,
                            )
                            .await,
                            Err(AuthorizedPathError::Refused(P::ConsumerMismatch))
                        ),
                        "bound={bound_consumer:?}"
                    );
                }
            }
            // Restore original minted consumer (`CliPay`): passes admission, claims, and signs once.
            auth.header.consumer = MainnetConsumer::CliPay;
            attach_signature_authorized(
                fx.source.envelope_xdr(),
                &signer,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await
            .unwrap();
            assert_eq!(signer.public_key_calls(), 0);
            assert_eq!(signer.sign_calls(), 1);
        }

        // 2. Stage order and refusal taxonomy before claim (zero key/sign calls, record stays Open).
        let fx = TestnetClassicFixture::new("r2-admission-order").await;
        let mut auth = fx.resolve_ordinary().await;
        let signer = CountingSigner::new(TESTNET_SIGNER_SEED);
        let store_before = fx.store_bytes();

        // Malformed XDR + expired + wrong chain -> XdrCodecFailed first (decode precedes everything).
        fx.clock.set(auth.expires_at_ms() + 1);
        assert!(matches!(
            authorized_signature(
                "not-valid-base64!!!",
                &signer,
                "Unknown Custom Network",
                MainnetConsumer::McpPay,
                &auth,
            )
            .await,
            Err(AuthorizedPathError::Wallet(WalletError::Protocol(
                ProtocolError::XdrCodecFailed { .. }
            )))
        ));

        // Muxed contract address W... -> XdrCodecFailed before chain/clock.
        assert!(matches!(
            authorized_signature(
                &stellar_agent_test_support::xdr_fixtures::muxed_contract_envelope(),
                &signer,
                "Unknown Custom Network",
                MainnetConsumer::McpPay,
                &auth,
            )
            .await,
            Err(AuthorizedPathError::Wallet(WalletError::Protocol(
                ProtocolError::XdrCodecFailed { .. }
            )))
        ));

        // Fee bump + unknown passphrase + wrong consumer + expired -> BindingMismatch first.
        let fee_bump = SignedTestEnvelope::builder(TESTNET_SIGNER_SEED)
            .network_passphrase(TESTNET)
            .sequence(2)
            .fee_bump(TESTNET_SIGNER_SEED)
            .build();
        assert!(matches!(
            authorized_signature(
                fee_bump.envelope_xdr(),
                &signer,
                "Test SDF Future Network ; October 2022",
                MainnetConsumer::McpPay,
                &auth,
            )
            .await,
            Err(AuthorizedPathError::Refused(P::BindingMismatch))
        ));

        // Unknown / Futurenet / custom / Mainnet passphrase on checked Testnet + wrong consumer
        // + expired -> ChainMismatch before consumer and clock checks.
        for foreign_passphrase in [
            "Test SDF Future Network ; October 2022",
            "Custom Standalone Network ; 2026",
            "",
            MAINNET,
        ] {
            assert!(
                matches!(
                    authorized_signature(
                        fx.source.envelope_xdr(),
                        &signer,
                        foreign_passphrase,
                        MainnetConsumer::McpPay,
                        &auth,
                    )
                    .await,
                    Err(AuthorizedPathError::Refused(P::ChainMismatch))
                ),
                "passphrase={foreign_passphrase:?}"
            );
        }

        // Valid Testnet passphrase + wrong consumer + expired -> ConsumerMismatch precedes clock.
        assert!(matches!(
            authorized_signature(
                fx.source.envelope_xdr(),
                &signer,
                TESTNET,
                MainnetConsumer::McpPay,
                &auth,
            )
            .await,
            Err(AuthorizedPathError::Refused(P::ConsumerMismatch))
        ));

        // Valid Testnet passphrase + matching consumer + expired -> Expired precedes unsigned digest.
        let different_unsigned = SignedTestEnvelope::builder(TESTNET_SIGNER_SEED)
            .network_passphrase(TESTNET)
            .sequence(99)
            .unsigned()
            .build();
        assert!(matches!(
            authorized_signature(
                different_unsigned.envelope_xdr(),
                &signer,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await,
            Err(AuthorizedPathError::Refused(P::Expired))
        ));

        // Pre-issue -> NotYetValid.
        fx.clock.set(TESTNET_FIXED_NOW - 1);
        assert!(matches!(
            authorized_signature(
                fx.source.envelope_xdr(),
                &signer,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await,
            Err(AuthorizedPathError::Refused(P::NotYetValid))
        ));
        fx.clock.set(TESTNET_FIXED_NOW);

        // Pre-signed copy of same tx -> UnsignedEnvelope.
        let presigned = SignedTestEnvelope::builder(TESTNET_SIGNER_SEED)
            .network_passphrase(TESTNET)
            .time_bounds(0, TESTNET_FIXED_NOW / 1000 + 100)
            .amount_stroops(10)
            .sequence(2)
            .build();
        assert!(matches!(
            authorized_signature(
                presigned.envelope_xdr(),
                &signer,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await,
            Err(AuthorizedPathError::Refused(P::UnsignedEnvelope))
        ));

        // Legacy V0 envelope with matching unsigned digest -> XdrCodecFailed.
        let v0_xdr = TransactionEnvelope::TxV0(TransactionV0Envelope {
            tx: TransactionV0 {
                source_account_ed25519: Uint256([1; 32]),
                fee: 100,
                seq_num: SequenceNumber(2),
                time_bounds: None,
                memo: Memo::None,
                operations: VecM::default(),
                ext: TransactionV0Ext::V0,
            },
            signatures: VecM::default(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        {
            let saved = match &mut auth.payload.binding {
                DomainBinding::Transaction {
                    unsigned_envelope_sha256,
                    ..
                } => std::mem::replace(unsigned_envelope_sha256, approval_subject_classic(&v0_xdr)),
                _ => panic!("tx binding"),
            };
            assert!(matches!(
                authorized_signature(&v0_xdr, &signer, TESTNET, MainnetConsumer::CliPay, &auth)
                    .await,
                Err(AuthorizedPathError::Wallet(WalletError::Protocol(
                    ProtocolError::XdrCodecFailed { .. }
                )))
            ));
            if let DomainBinding::Transaction {
                unsigned_envelope_sha256,
                ..
            } = &mut auth.payload.binding
            {
                *unsigned_envelope_sha256 = saved;
            }
        }

        // Corrupted tx hash, source, sequence, header chain, header role -> each refuses before claim.
        {
            if let DomainBinding::Transaction { tx_hash, .. } = &mut auth.payload.binding {
                tx_hash[0] ^= 0xff;
            }
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &signer,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::TxHash))
            ));
            if let DomainBinding::Transaction { tx_hash, .. } = &mut auth.payload.binding {
                tx_hash[0] ^= 0xff;
            }

            let saved_source = match &mut auth.payload.binding {
                DomainBinding::Transaction { source, .. } => std::mem::replace(
                    source,
                    format!("{}", stellar_strkey::ed25519::PublicKey(other_pubkey())),
                ),
                _ => panic!("tx binding"),
            };
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &signer,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::SourceAccount))
            ));
            if let DomainBinding::Transaction { source, .. } = &mut auth.payload.binding {
                *source = saved_source;
            }

            if let DomainBinding::Transaction { sequence, .. } = &mut auth.payload.binding {
                *sequence += 1;
            }
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &signer,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::Sequence))
            ));
            if let DomainBinding::Transaction { sequence, .. } = &mut auth.payload.binding {
                *sequence -= 1;
            }

            auth.header.chain = Caip2::Mainnet;
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &signer,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::ChainMismatch))
            ));
            auth.header.chain = Caip2::Testnet;

            auth.header.signer.role = SignerRole::FeePayer;
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &signer,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::SignerRoleMismatch))
            ));
            auth.header.signer.role = SignerRole::AgentSigner;
        }

        assert_eq!(signer.key_accesses(), 0);
        assert_eq!(fx.store_bytes(), store_before);

        // 3. Raw Mainnet path still refuses MainnetWriteForbidden before any key access for
        //    malformed, V0, and fee-bump envelopes alike.
        for raw_input in [
            "not-valid-base64!!!",
            v0_xdr.as_str(),
            fee_bump.envelope_xdr(),
        ] {
            let err = attach_signature(raw_input, &signer, MAINNET)
                .await
                .unwrap_err();
            assert_eq!(err.code(), "network.mainnet_write_forbidden");
        }
        assert_eq!(signer.key_accesses(), 0);
    }

    /// Durable claim precedes all transaction signer calls on checked Testnet;
    /// valid callback observes Claimed persisted with 0 `public_key` calls;
    /// invalidated, repeated, write-failed, and expired cases make 0 signer
    /// calls; wrong key after claim leaves claimed spend and 0 sign commands.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn checked_claim_precedes_all_signer_calls() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::mainnet::MainnetPrecondition as P;
        use crate::signing::payload::tests::checked_testnet::{
            TestnetClassicFixture, other_pubkey, signer_pubkey,
        };
        use crate::signing::payload::tests::{
            ScriptedLedgerExchange, TESTNET_FIXED_NOW, TESTNET_OTHER_SEED, TESTNET_SIGNER_SEED,
        };

        struct ObservingTxSigner {
            inner: crate::signing::SoftwareSigningKey,
            store_path: std::path::PathBuf,
            profile: stellar_agent_core::profile::Profile,
            pk_calls: AtomicUsize,
            sign_calls: AtomicUsize,
            saw_claimed: std::sync::Mutex<Vec<bool>>,
        }

        #[async_trait::async_trait]
        impl Signer for ObservingTxSigner {
            async fn sign_tx_payload(&self, p: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
                self.sign_calls.fetch_add(1, Ordering::SeqCst);
                let store =
                    crate::policy_state::PersistedWindowStore::at_path(self.store_path.clone());
                let open = store
                    .open_authorizations(&self.profile, TESTNET_FIXED_NOW)
                    .unwrap();
                self.saw_claimed
                    .lock()
                    .unwrap()
                    .push(open.iter().any(|entry| entry.claimed_at_ms.is_some()));
                self.inner.sign_tx_payload(p).await
            }
            async fn sign_auth_digest(
                &self,
                d: &crate::signing::SmartAccountAuthDigest,
            ) -> Result<[u8; 64], WalletError> {
                self.inner.sign_auth_digest(d).await
            }
            async fn sign_soroban_address_auth_payload(
                &self,
                p: &crate::signing::SorobanAuthPayload,
            ) -> Result<[u8; 64], WalletError> {
                self.inner.sign_soroban_address_auth_payload(p).await
            }
            async fn sign_message(
                &self,
                p: &crate::signing::MessagePayload,
            ) -> Result<[u8; 64], WalletError> {
                self.inner.sign_message(p).await
            }
            async fn sign_webauthn_assertion(
                &self,
                d: &crate::signing::SmartAccountAuthDigest,
                id: &[u8],
            ) -> Result<crate::signing::WebAuthnAssertion, WalletError> {
                self.inner.sign_webauthn_assertion(d, id).await
            }
            async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
                self.pk_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.public_key().await
            }
        }

        // 1. Valid callback observes Claimed persisted before signing, with 0 public_key calls;
        //    repeated attempt fails NotOpen with 0 extra calls.
        {
            let fx = TestnetClassicFixture::new("r3-tx-valid").await;
            let auth = fx.resolve_ordinary().await;
            let signer = ObservingTxSigner {
                inner: crate::signing::SoftwareSigningKey::new_from_bytes(TESTNET_SIGNER_SEED),
                store_path: fx.store.path().to_path_buf(),
                profile: fx.f.profile().clone(),
                pk_calls: AtomicUsize::new(0),
                sign_calls: AtomicUsize::new(0),
                saw_claimed: std::sync::Mutex::new(Vec::new()),
            };
            attach_signature_authorized(
                fx.source.envelope_xdr(),
                &signer,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await
            .unwrap();
            assert_eq!(signer.pk_calls.load(Ordering::SeqCst), 0);
            assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1);
            assert_eq!(*signer.saw_claimed.lock().unwrap(), [true]);

            // Repeated call with wrong-key signer fails NotOpen with 0 calls.
            let wrong = CountingSigner::new(TESTNET_OTHER_SEED);
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &wrong,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::NotOpen))
            ));
            assert_eq!(wrong.key_accesses(), 0);
        }

        // 2. Invalidated authorization + wrong-key signer -> 0 calls.
        {
            let fx = TestnetClassicFixture::new("r3-tx-invalidated").await;
            let auth = fx.resolve_ordinary().await;
            fx.invalidate_unused(auth.id());
            let wrong = CountingSigner::new(TESTNET_OTHER_SEED);
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &wrong,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::NotOpen))
            ));
            assert_eq!(wrong.key_accesses(), 0);
        }

        // 3. Write-failed claim + wrong-key signer -> StoreUnavailable, 0 calls, record stays Open.
        {
            let fx = TestnetClassicFixture::new("r3-tx-write-fail").await;
            let auth = fx.resolve_ordinary().await;
            let wrong = CountingSigner::new(TESTNET_OTHER_SEED);
            let armed = crate::policy_state::store::fail_store_writes();
            let err = attach_signature_authorized(
                fx.source.envelope_xdr(),
                &wrong,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await
            .unwrap_err();
            drop(armed);
            assert_eq!(err.code(), "network.mainnet_authorization_refused");
            assert_eq!(wrong.key_accesses(), 0);
            assert_eq!(fx.store_json()["authorizations"][0]["state"], "open");
        }

        // 4. Expired authorization + refusing device -> Expired before claim, 0 device calls, stays Open.
        {
            let fx = TestnetClassicFixture::new("r3-tx-expired").await;
            let auth = fx.resolve_ordinary().await;
            fx.clock.set(auth.expires_at_ms());
            let (ex, ins_seen) = ScriptedLedgerExchange::retcode_after_key(signer_pubkey(), 0x6985);
            let device = crate::signing::HardwareSigningKey::new(ex);
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &device,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::Expired))
            ));
            assert!(ins_seen.lock().unwrap().is_empty());
            assert_eq!(fx.store_json()["authorizations"][0]["state"], "open");
        }

        // 5. Wrong hardware key after claim -> leaves Claimed spend and 0 sign APDUs (only 0x02).
        {
            let fx = TestnetClassicFixture::new("r3-tx-wrong-hw").await;
            let auth = fx.resolve_ordinary().await;
            let (ex, ins_seen) =
                ScriptedLedgerExchange::from_answers(vec![other_pubkey().to_vec()]);
            let device = crate::signing::HardwareSigningKey::new(ex);
            let (warnings, _guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let err = attach_signature_authorized(
                fx.source.envelope_xdr(),
                &device,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await
            .unwrap_err();
            assert_eq!(err.code(), "network.mainnet_authorization_refused");
            assert_eq!(
                crate::signing::test_doubles::refused_preconditions(&warnings),
                ["signer_key_mismatch"]
            );
            assert_eq!(ins_seen.lock().unwrap().as_slice(), &[0x02]);
            assert_eq!(fx.store_json()["authorizations"][0]["state"], "claimed");
        }
    }

    /// Hardware user refusal, device error, timeout, bad response,
    /// and a cancelled post-claim future yield no signed envelope and preserve
    /// claimed spend across store reopen; replay yields 0 extra device calls;
    /// competing concurrent Tx calls claim once and sign at most once.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn checked_attempt_is_single_use_after_refusal() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::mainnet::MainnetPrecondition as P;
        use crate::signing::payload::tests::checked_testnet::{
            TestnetClassicFixture, signer_pubkey,
        };
        use crate::signing::payload::tests::{
            CountedDevice, ScriptedLedgerExchange, TESTNET_FIXED_NOW, TESTNET_SIGNER_SEED,
        };

        let agent_key = signer_pubkey();

        // 1. Hardware refusal, device error, timeout, bad response -> claimed, no result, replay 0 calls.
        for (label, expected_code) in [
            ("r4-tx-refused", "auth.hardware_user_refused"),
            ("r4-tx-dev-err", "wallet_state.hardware_not_found"),
            ("r4-tx-timeout", "wallet_state.hardware_timeout"),
            ("r4-tx-bad-resp", "internal.unexpected_state"),
        ] {
            let fx = TestnetClassicFixture::new(label).await;
            let auth = fx.resolve_ordinary().await;
            let holds_before = fx.store_json()["holds"].clone();
            let (device, ins_seen) = match label {
                "r4-tx-refused" => {
                    let (ex, seen) = ScriptedLedgerExchange::retcode_after_key(agent_key, 0x6985);
                    (crate::signing::HardwareSigningKey::new(ex), seen)
                }
                "r4-tx-dev-err" => {
                    let (ex, seen) = ScriptedLedgerExchange::from_answers(vec![]);
                    (crate::signing::HardwareSigningKey::new(ex), seen)
                }
                "r4-tx-timeout" => {
                    let (ex, seen) = ScriptedLedgerExchange::stalling();
                    (
                        crate::signing::HardwareSigningKey::new(ex)
                            .with_timeout(std::time::Duration::from_millis(10)),
                        seen,
                    )
                }
                _ => {
                    let (ex, seen) = ScriptedLedgerExchange::from_answers(vec![
                        agent_key.to_vec(),
                        vec![0x5a; 12],
                        agent_key.to_vec(),
                        vec![0x5a; 12],
                    ]);
                    (crate::signing::HardwareSigningKey::new(ex), seen)
                }
            };
            let device = CountedDevice {
                device,
                calls: AtomicUsize::new(0),
            };
            let err = attach_signature_authorized(
                fx.source.envelope_xdr(),
                &device,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await
            .unwrap_err();
            assert_eq!(err.code(), expected_code, "{label}");
            assert_eq!(
                device.calls.load(Ordering::SeqCst),
                1,
                "{label}: initial typed signing calls"
            );
            let expected_commands: &[u8] = match label {
                "r4-tx-refused" | "r4-tx-bad-resp" => &[0x02, 0x08],
                _ => &[0x02],
            };
            assert_eq!(
                ins_seen.lock().unwrap().as_slice(),
                expected_commands,
                "{label}: initial device commands"
            );
            assert_eq!(fx.store_json()["holds"], holds_before, "{label}: holds");
            assert_eq!(
                fx.store_json()["authorizations"][0]["state"],
                "claimed",
                "{label}"
            );

            // Replay on same auth makes zero additional device APDUs.
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &device,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::NotOpen))
            ));
            assert_eq!(device.calls.load(Ordering::SeqCst), 1, "{label}: replay");
            assert_eq!(
                ins_seen.lock().unwrap().as_slice(),
                expected_commands,
                "{label}: replay"
            );

            // Reopening store confirms durable Claimed state.
            let reopened =
                crate::policy_state::PersistedWindowStore::at_path(fx.store.path().to_path_buf());
            let open = reopened
                .open_authorizations(fx.f.profile(), TESTNET_FIXED_NOW)
                .unwrap();
            assert_eq!(open.len(), 1, "{label}");
            assert!(open[0].claimed_at_ms.is_some(), "{label}");
        }

        // 2. Cancelled post-claim future leaves record durably Claimed; replay makes 0 calls.
        {
            struct BlockingTxSigner {
                entered: tokio::sync::Notify,
                gate: tokio::sync::Notify,
                calls: AtomicUsize,
            }

            #[async_trait::async_trait]
            impl Signer for BlockingTxSigner {
                async fn sign_tx_payload(
                    &self,
                    _: &TxSigningPayload,
                ) -> Result<[u8; 64], WalletError> {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    self.entered.notify_one();
                    self.gate.notified().await;
                    Ok([0; 64])
                }
                async fn sign_auth_digest(
                    &self,
                    _: &crate::signing::SmartAccountAuthDigest,
                ) -> Result<[u8; 64], WalletError> {
                    unreachable!()
                }
                async fn sign_soroban_address_auth_payload(
                    &self,
                    _: &crate::signing::SorobanAuthPayload,
                ) -> Result<[u8; 64], WalletError> {
                    unreachable!()
                }
                async fn sign_message(
                    &self,
                    _: &crate::signing::MessagePayload,
                ) -> Result<[u8; 64], WalletError> {
                    unreachable!()
                }
                async fn sign_webauthn_assertion(
                    &self,
                    _: &crate::signing::SmartAccountAuthDigest,
                    _: &[u8],
                ) -> Result<crate::signing::WebAuthnAssertion, WalletError> {
                    unreachable!()
                }
                async fn public_key(
                    &self,
                ) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
                    unreachable!()
                }
            }

            let fx = TestnetClassicFixture::new("r4-tx-cancel").await;
            let auth = fx.resolve_ordinary().await;
            let signer = std::sync::Arc::new(BlockingTxSigner {
                entered: tokio::sync::Notify::new(),
                gate: tokio::sync::Notify::new(),
                calls: AtomicUsize::new(0),
            });
            {
                let fut = attach_signature_authorized(
                    fx.source.envelope_xdr(),
                    signer.as_ref(),
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                );
                tokio::pin!(fut);
                tokio::select! {
                    _ = &mut fut => panic!("blocking signer must not finish"),
                    () = signer.entered.notified() => {}
                }
            }
            assert_eq!(fx.store_json()["authorizations"][0]["state"], "claimed");
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    signer.as_ref(),
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::NotOpen))
            ));
            assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
        }

        // 3. Competing concurrent Tx calls: exactly one claims and signs, loser fails NotOpen with 0 calls.
        {
            let fx = TestnetClassicFixture::new("r4-tx-competing").await;
            let auth = fx.resolve_ordinary().await;
            let signer_a = CountingSigner::new(TESTNET_SIGNER_SEED);
            let signer_b = CountingSigner::new(TESTNET_SIGNER_SEED);
            let (res_a, res_b) = tokio::join!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &signer_a,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                ),
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &signer_b,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
            );
            match (res_a, res_b) {
                (Ok(_), Err(AuthorizedPathError::Refused(P::NotOpen))) => {
                    assert_eq!(signer_a.sign_calls(), 1);
                    assert_eq!(signer_b.key_accesses(), 0);
                }
                (Err(AuthorizedPathError::Refused(P::NotOpen)), Ok(_)) => {
                    assert_eq!(signer_b.sign_calls(), 1);
                    assert_eq!(signer_a.key_accesses(), 0);
                }
                other => panic!("expected exactly one winner and one NotOpen loser, got {other:?}"),
            }
        }
    }

    /// Software and mock hardware transaction signatures verify against independent
    /// bytes and bound hint; wrong-key custom signer, corrupted, other-domain,
    /// and other-chain signatures refuse `SignatureInvalid`; time boundaries
    /// (`issued`, `issued - 1`, `expires - 1`, `expires`), post-sign expiry and
    /// clock error, late+corrupt yielding `Expired` first, and full 20-sig
    /// append failure keeping claimed spend are all enforced.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn checked_results_require_fresh_valid_signatures() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use stellar_xdr::{BytesM, DecoratedSignature, Signature, SignatureHint, WriteXdr as _};

        use crate::mainnet::MainnetPrecondition as P;
        use crate::policy_state::DomainBinding;
        use crate::signing::payload::tests::checked_testnet::{
            TestnetClassicFixture, signer_pubkey,
        };
        use crate::signing::payload::tests::{
            ScriptedLedgerExchange, TESTNET_FIXED_NOW, TESTNET_OTHER_SEED, TESTNET_SIGNER_SEED,
        };

        struct CustomTxSigner<F: Fn(&TxSigningPayload) -> [u8; 64] + Send + Sync> {
            produce: F,
        }

        #[async_trait::async_trait]
        impl<F: Fn(&TxSigningPayload) -> [u8; 64] + Send + Sync> Signer for CustomTxSigner<F> {
            async fn sign_tx_payload(&self, p: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
                Ok((self.produce)(p))
            }
            async fn sign_auth_digest(
                &self,
                _: &crate::signing::SmartAccountAuthDigest,
            ) -> Result<[u8; 64], WalletError> {
                unreachable!()
            }
            async fn sign_soroban_address_auth_payload(
                &self,
                _: &crate::signing::SorobanAuthPayload,
            ) -> Result<[u8; 64], WalletError> {
                unreachable!()
            }
            async fn sign_message(
                &self,
                _: &crate::signing::MessagePayload,
            ) -> Result<[u8; 64], WalletError> {
                unreachable!()
            }
            async fn sign_webauthn_assertion(
                &self,
                _: &crate::signing::SmartAccountAuthDigest,
                _: &[u8],
            ) -> Result<crate::signing::WebAuthnAssertion, WalletError> {
                unreachable!()
            }
            async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
                unreachable!("wrapper must not call public_key")
            }
        }

        let agent_key = signer_pubkey();
        let agent_dalek = SigningKey::from_bytes(&TESTNET_SIGNER_SEED);
        let other_dalek = SigningKey::from_bytes(&TESTNET_OTHER_SEED);

        // 1. Software (at issued) and mock hardware (at expires - 1) succeed with exact bytes and hint.
        for (label, use_hw, at_end_minus_one) in [
            ("r5-tx-sw-issued", false, false),
            ("r5-tx-hw-end", true, true),
        ] {
            let fx = TestnetClassicFixture::new(label).await;
            let auth = fx.resolve_ordinary().await;
            let expected_hash = *TxSigningPayload::for_envelope(&fx.envelope, TESTNET)
                .unwrap()
                .as_bytes();
            let expected_sig = agent_dalek.sign(&expected_hash).to_bytes();
            if at_end_minus_one {
                fx.clock.set(auth.expires_at_ms() - 1);
            }
            let signed_xdr = if use_hw {
                let (ex, ins_seen) = ScriptedLedgerExchange::from_answers(vec![
                    agent_key.to_vec(),
                    expected_sig.to_vec(),
                ]);
                let hw = crate::signing::HardwareSigningKey::new(ex);
                let out = attach_signature_authorized(
                    fx.source.envelope_xdr(),
                    &hw,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await
                .unwrap();
                assert_eq!(ins_seen.lock().unwrap().as_slice(), &[0x02, 0x08]);
                out
            } else {
                let sw = crate::signing::SoftwareSigningKey::new_from_bytes(TESTNET_SIGNER_SEED);
                attach_signature_authorized(
                    fx.source.envelope_xdr(),
                    &sw,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await
                .unwrap()
            };
            let TransactionEnvelope::Tx(v1) =
                TransactionEnvelope::from_xdr_base64(&signed_xdr, Limits::none()).unwrap()
            else {
                panic!("expected Tx");
            };
            assert_eq!(v1.signatures.len(), 1, "{label}");
            assert_eq!(v1.signatures[0].hint.0, agent_key[28..32], "{label}");
            assert_eq!(
                v1.signatures[0].signature.0.as_slice(),
                expected_sig,
                "{label}"
            );
        }

        // 2. Wrong-key custom signer, corrupted sig, other-domain sig, other-chain sig all refuse SignatureInvalid.
        for kind in ["wrong_key", "corrupt", "other_domain", "other_chain"] {
            let fx = TestnetClassicFixture::new(&format!("r5-tx-bad-{kind}")).await;
            let auth = fx.resolve_ordinary().await;
            let other_chain_hash = crate::signing::payload::tagged_hash(
                &match &fx.envelope {
                    TransactionEnvelope::Tx(v1) => {
                        stellar_xdr::TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone())
                    }
                    _ => unreachable!(),
                },
                MAINNET,
            )
            .unwrap();
            let agent_ref = &agent_dalek;
            let other_ref = &other_dalek;
            let custom = CustomTxSigner {
                produce: move |p: &TxSigningPayload| match kind {
                    "wrong_key" => other_ref.sign(p.as_bytes()).to_bytes(),
                    "corrupt" => {
                        let mut sig = agent_ref.sign(p.as_bytes()).to_bytes();
                        sig[0] ^= 0xff;
                        sig
                    }
                    "other_domain" => {
                        let msg = crate::signing::MessagePayload::sep53(p.as_bytes());
                        agent_ref.sign(msg.as_bytes()).to_bytes()
                    }
                    _ => agent_ref.sign(&other_chain_hash).to_bytes(),
                },
            };
            assert!(
                matches!(
                    authorized_signature(
                        fx.source.envelope_xdr(),
                        &custom,
                        TESTNET,
                        MainnetConsumer::CliPay,
                        &auth,
                    )
                    .await,
                    Err(AuthorizedPathError::Refused(P::SignatureInvalid))
                ),
                "{kind}"
            );
            assert_eq!(
                fx.store_json()["authorizations"][0]["state"],
                "claimed",
                "{kind}"
            );
        }

        // 3. Late + corrupt yields Expired FIRST; post-sign clock error yields ClockError; both stay Claimed.
        {
            let fx = TestnetClassicFixture::new("r5-tx-late-corrupt").await;
            let auth = fx.resolve_ordinary().await;
            let expires = auth.expires_at_ms();
            let clock = &fx.clock;
            let agent_ref = &agent_dalek;
            let late_corrupt = CustomTxSigner {
                produce: move |p: &TxSigningPayload| {
                    clock.set(expires);
                    let mut sig = agent_ref.sign(p.as_bytes()).to_bytes();
                    sig[0] ^= 0xff;
                    sig
                },
            };
            assert!(matches!(
                authorized_signature(
                    fx.source.envelope_xdr(),
                    &late_corrupt,
                    TESTNET,
                    MainnetConsumer::CliPay,
                    &auth,
                )
                .await,
                Err(AuthorizedPathError::Refused(P::Expired))
            ));
            assert_eq!(fx.store_json()["authorizations"][0]["state"], "claimed");
        }
        {
            let fx = TestnetClassicFixture::new("r5-tx-post-clock-err").await;
            let auth = fx.resolve_ordinary().await;
            let clock_slot: std::sync::Mutex<Option<crate::clock::TestClockGuard>> =
                std::sync::Mutex::new(None);
            let clock_err = CustomTxSigner {
                produce: |p: &TxSigningPayload| {
                    *clock_slot.lock().unwrap() = Some(crate::clock::set_clock_error_for_test());
                    agent_dalek.sign(p.as_bytes()).to_bytes()
                },
            };
            let err = authorized_signature(
                fx.source.envelope_xdr(),
                &clock_err,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await
            .unwrap_err();
            drop(clock_slot);
            assert!(matches!(
                err,
                AuthorizedPathError::Wallet(WalletError::WalletState(
                    stellar_agent_core::error::WalletStateError::ClockError { .. }
                ))
            ));
            assert_eq!(fx.store_json()["authorizations"][0]["state"], "claimed");
        }

        // 4. Full 20-signature vector append failure still spends the attempt (stays Claimed).
        {
            let fx = TestnetClassicFixture::new("r5-tx-full-sigs").await;
            let TransactionEnvelope::Tx(mut full_v1) = fx.envelope.clone() else {
                panic!("expected Tx");
            };
            let filler = DecoratedSignature {
                hint: SignatureHint([1, 2, 3, 4]),
                signature: Signature(BytesM::try_from(vec![0xaa; 64]).unwrap()),
            };
            full_v1.signatures = vec![filler; 20].try_into().unwrap();
            let full_xdr = TransactionEnvelope::Tx(full_v1)
                .to_xdr_base64(Limits::none())
                .unwrap();
            let mut auth = fx.resolve_ordinary().await;
            let DomainBinding::Transaction {
                unsigned_envelope_sha256,
                ..
            } = &mut auth.payload.binding
            else {
                panic!("tx binding");
            };
            *unsigned_envelope_sha256 = approval_subject_classic(&full_xdr);
            let sw = CountingSigner::new(TESTNET_SIGNER_SEED);
            let err = attach_signature_authorized(
                &full_xdr,
                &sw,
                TESTNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await
            .unwrap_err();
            assert_eq!(err.code(), "protocol.xdr_codec_failed");
            assert_eq!(sw.sign_calls(), 1);
            assert_eq!(fx.store_json()["authorizations"][0]["state"], "claimed");
            // Subsequent replay refuses NotOpen with zero extra sign calls.
            assert!(matches!(
                authorized_signature(&full_xdr, &sw, TESTNET, MainnetConsumer::CliPay, &auth,)
                    .await,
                Err(AuthorizedPathError::Refused(P::NotOpen))
            ));
            assert_eq!(sw.sign_calls(), 1);
            let _ = TESTNET_FIXED_NOW;
        }
    }

    // ── The authorized sibling ────────────────────────────────────────────────

    #[cfg(feature = "mainnet-write")]
    mod authorized {
        use std::sync::{Arc, Mutex};

        use serial_test::serial;
        use stellar_agent_core::audit_log::AuditWriter;
        use stellar_agent_core::audit_log::writer::VerifiedTipFacts;
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
        use tempfile::TempDir;

        use super::*;
        use crate::clock::set_now_ms_for_test;
        use crate::mainnet::authorization::{Header, MainnetTxSignAuthorization};
        use crate::mainnet::fixtures::{self, SEQUENCE, SIGNER_SEED, TTL_MS};
        use crate::mainnet::{MainnetConsumer, MainnetPrecondition as P};
        use crate::policy_state::DomainBinding;
        use crate::submission_record::AuditWriterHandle;

        const NOW: u64 = 1_800_000_000_000;
        const OTHER_SEED: [u8; 32] = [0x3b; 32];

        /// An unsigned mainnet envelope and an audit writer the authorization's
        /// proof holds. Its Approval headers carry the store access their
        /// expiry check reads under the enforcement.
        struct Case {
            _dir: TempDir,
            writer: AuditWriterHandle,
            unsigned: SignedTestEnvelope,
            /// The store access of the first header built; a later header's
            /// guard drops at once and restores this store.
            store: std::cell::RefCell<
                Option<stellar_agent_test_support::keyring_mock::DefaultStoreGuard>,
            >,
        }

        impl Case {
            fn new() -> Self {
                let dir = TempDir::new().unwrap();
                let writer = Arc::new(Mutex::new(
                    AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
                ));
                Self {
                    _dir: dir,
                    writer,
                    unsigned: fixtures::unsigned_envelope(),
                    store: std::cell::RefCell::new(None),
                }
            }

            /// An authorization over the unsigned envelope with every fact
            /// valid, after `edit`.
            fn authorization(
                &self,
                edit: impl FnOnce(&mut Header<crate::Mainnet>, &mut DomainBinding),
            ) -> MainnetTxSignAuthorization {
                self.authorization_over(&self.unsigned, edit)
            }

            fn minted_authorization(&self) -> MainnetTxSignAuthorization {
                stellar_agent_test_support::keyring_mock::install().unwrap();
                let mut auth = self.authorization(|_, _| {});
                fixtures::mint_header(&mut auth.header, &auth.payload.binding, &[]);
                auth
            }

            fn authorization_over(
                &self,
                envelope: &SignedTestEnvelope,
                edit: impl FnOnce(&mut Header<crate::Mainnet>, &mut DomainBinding),
            ) -> MainnetTxSignAuthorization {
                let facts = VerifiedTipFacts {
                    segment_start_hash: [0; 32],
                    entry_count: 0,
                    tip_hash: [0; 32],
                    log_path_sha256: [5; 32],
                    anchor_covers_tip: true,
                    entry_tags_in_force: true,
                };
                let (mut header, access) = fixtures::approval_header(
                    fixtures::claim_target(self._dir.path(), "fixture"),
                    "fixture",
                    None,
                    &self.writer,
                    facts,
                    NOW,
                );
                let _ = self.store.borrow_mut().get_or_insert(access);
                let mut binding =
                    fixtures::tx_binding(envelope.envelope_xdr(), envelope.tx_hash_hex());
                edit(&mut header, &mut binding);
                fixtures::tx_authorization(header, binding)
            }
        }

        /// Signs `xdr` under `authorization` and returns the precondition of
        /// its refusal, after asserting that the signer was never asked for a
        /// signature.
        async fn refusal(
            xdr: &str,
            signer: &CountingSigner,
            passphrase: &str,
            consumer: MainnetConsumer,
            authorization: &MainnetTxSignAuthorization,
        ) -> P {
            let result =
                authorized_signature(xdr, signer, passphrase, consumer, authorization).await;
            assert_eq!(signer.sign_calls(), 0, "no signature before the refusal");
            match result {
                Err(AuthorizedPathError::Refused(precondition)) => precondition,
                other => panic!("expected a refusal, got {other:?}"),
            }
        }

        fn ledger_authorization(
            f: &fixtures::LedgerFixture,
        ) -> (SignedTestEnvelope, MainnetTxSignAuthorization) {
            let envelope = fixtures::unsigned_envelope();
            let auth = f.mint(
                fixtures::tx_binding(envelope.envelope_xdr(), envelope.tx_hash_hex()),
                &[fixtures::hold(&f.name, f.now, 70)],
                None,
                "signing-claim",
            );
            (envelope, auth)
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn an_invalidated_classic_authorization_never_reaches_the_signer() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = fixtures::LedgerFixture::new("invalidated-classic", NOW);
            let (envelope, auth) = ledger_authorization(&f);
            crate::mainnet::resolve::invalidate_unconsumed(
                &f.window,
                &f.context(),
                auth.id(),
                crate::mainnet::resolve::InvalidationStage::SignRefused,
            )
            .unwrap();
            let signer = CountingSigner::new(SIGNER_SEED);
            assert_eq!(
                refusal(
                    envelope.envelope_xdr(),
                    &signer,
                    MAINNET,
                    MainnetConsumer::CliPay,
                    &auth
                )
                .await,
                P::NotOpen
            );
            assert_eq!(signer.sign_calls(), 0);
            assert!(
                attach_signature_authorized(
                    envelope.envelope_xdr(),
                    &signer,
                    MAINNET,
                    MainnetConsumer::CliPay,
                    &auth
                )
                .await
                .is_err()
            );
            assert_eq!(signer.sign_calls(), 0);
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn a_classic_claim_that_fails_to_persist_never_reaches_the_signer() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = fixtures::LedgerFixture::new("unpersisted-classic", NOW);
            let (envelope, auth) = ledger_authorization(&f);
            let signer = CountingSigner::new(SIGNER_SEED);
            let (warnings, _guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let armed = crate::policy_state::store::fail_store_writes();
            let error = attach_signature_authorized(
                envelope.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await
            .expect_err("unpersisted claim must refuse");
            drop(armed);
            assert_eq!(error.code(), "network.mainnet_authorization_refused");
            assert_eq!(
                crate::signing::test_doubles::refused_preconditions(&warnings),
                ["store_unavailable"]
            );
            assert_eq!(signer.public_key_calls(), 0);
            assert_eq!(signer.sign_calls(), 0);
            assert!(f.is_open(auth.id()));
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn a_changed_policy_pin_at_the_classic_claim_never_reaches_the_signer() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = fixtures::LedgerFixture::new("repinned-classic", NOW);
            let (envelope, auth) = ledger_authorization(&f);
            f.repin([0x5a; 32]);
            let signer = CountingSigner::new(SIGNER_SEED);
            assert_eq!(
                refusal(
                    envelope.envelope_xdr(),
                    &signer,
                    MAINNET,
                    MainnetConsumer::CliPay,
                    &auth
                )
                .await,
                P::PolicyPinMismatch
            );
            assert!(f.is_open(auth.id()));
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn muxed_contract_authorized_signature_refuses_without_consuming() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = fixtures::LedgerFixture::new("muxed", NOW);
            let signer = CountingSigner::new(SIGNER_SEED);
            let TransactionEnvelope::Tx(mut v1) = TransactionEnvelope::from_xdr_base64(
                stellar_agent_test_support::xdr_fixtures::muxed_contract_envelope(),
                Limits::none(),
            )
            .unwrap() else {
                panic!("transaction")
            };
            v1.tx.source_account = MuxedAccount::Ed25519(Uint256(signer.key_bytes()));
            v1.tx.seq_num = SequenceNumber(SEQUENCE);
            let payload = TransactionSignaturePayload {
                network_id: Hash(Sha256::digest(MAINNET.as_bytes()).into()),
                tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone()),
            };
            let hash = stellar_agent_core::hex::encode(&Sha256::digest(
                payload.to_xdr(Limits::none()).unwrap(),
            ));
            let encoded = TransactionEnvelope::Tx(v1)
                .to_xdr_base64(Limits::none())
                .unwrap();
            let auth = f.mint(fixtures::tx_binding(&encoded, &hash), &[], None, "nonce");
            let result = attach_signature_authorized(
                &encoded,
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await;
            assert_eq!(signer.sign_calls(), 0);
            assert!(f.is_open(auth.id()));
            assert_eq!(result.unwrap_err().code(), "protocol.xdr_codec_failed");
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn a_classic_authorization_signs_once() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = fixtures::LedgerFixture::new("classic-once", NOW);
            let (envelope, auth) = ledger_authorization(&f);
            let signer = CountingSigner::new(SIGNER_SEED);
            attach_signature_authorized(
                envelope.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await
            .unwrap();
            assert!(matches!(
                authorized_signature(
                    envelope.envelope_xdr(),
                    &signer,
                    MAINNET,
                    MainnetConsumer::CliPay,
                    &auth
                )
                .await,
                Err(AuthorizedPathError::Refused(P::NotOpen))
            ));
            assert!(
                attach_signature_authorized(
                    envelope.envelope_xdr(),
                    &signer,
                    MAINNET,
                    MainnetConsumer::CliPay,
                    &auth
                )
                .await
                .is_err()
            );
            assert_eq!(signer.sign_calls(), 1);
            f.assert_claimed_holds(auth.id(), 70);
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn a_late_classic_signature_is_discarded() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = fixtures::LedgerFixture::new("late-classic", NOW);
            let (envelope, auth) = ledger_authorization(&f);
            let signer = CountingSigner::advancing_clock_to(SIGNER_SEED, auth.expires_at_ms());
            assert!(matches!(
                authorized_signature(
                    envelope.envelope_xdr(),
                    &signer,
                    MAINNET,
                    MainnetConsumer::CliPay,
                    &auth
                )
                .await,
                Err(AuthorizedPathError::Refused(P::Expired))
            ));
            assert_eq!(signer.sign_calls(), 1);
            f.assert_claimed_holds(auth.id(), 70);
        }

        /// The authorization's end reached after the claim and before the key
        /// signs refuses at the signer: the payload carries the authorization's
        /// interval, the key checks it immediately before signing, and the
        /// claim keeps its spend counted.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn a_classic_authorization_expiring_before_the_signature_signs_nothing() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = fixtures::LedgerFixture::new("expiring-classic", NOW);
            let (envelope, auth) = ledger_authorization(&f);
            let signer = CountingSigner::advancing_clock_before_signing_to(
                SIGNER_SEED,
                auth.expires_at_ms(),
            );
            let (warnings, _guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let result = authorized_signature(
                envelope.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await;
            assert!(
                matches!(
                    &result,
                    Err(AuthorizedPathError::Wallet(error))
                        if error.code() == "network.mainnet_authorization_refused"
                ),
                "{result:?}"
            );
            assert_eq!(
                crate::signing::test_doubles::refused_preconditions(&warnings),
                ["expired"]
            );
            assert_eq!(signer.sign_calls(), 1);
            f.assert_claimed_holds(auth.id(), 70);
        }

        /// The valid case signs once, and the attached signature verifies
        /// under the transaction's mainnet payload.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn the_authorized_sibling_signs_once_under_the_mainnet_payload() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);

            let signed = attach_signature_authorized(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &case.minted_authorization(),
            )
            .await
            .expect("a valid authorization signs");

            assert_eq!(signer.sign_calls(), 1);
            let TransactionEnvelope::Tx(v1) =
                TransactionEnvelope::from_xdr_base64(&signed, Limits::none()).unwrap()
            else {
                panic!("expected Tx");
            };
            assert_eq!(v1.signatures.len(), 1);
            let payload = TransactionSignaturePayload {
                network_id: Hash(Sha256::digest(MAINNET.as_bytes()).into()),
                tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone()),
            };
            let hash: [u8; 32] = Sha256::digest(payload.to_xdr(Limits::none()).unwrap()).into();
            let key = VerifyingKey::from_bytes(&signer.key_bytes()).unwrap();
            let sig: [u8; 64] = v1.signatures[0].signature.0.as_slice().try_into().unwrap();
            key.verify(&hash, &DalekSignature::from_bytes(&sig))
                .expect("the signature verifies under the mainnet payload");
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn another_consumer_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let precondition = refusal(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::McpPay,
                &case.authorization(|_, _| {}),
            )
            .await;
            assert_eq!(precondition, P::ConsumerMismatch);
            assert_eq!(signer.key_accesses(), 0);
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn another_transaction_hash_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let authorization = case.authorization(|_, binding| {
                if let DomainBinding::Transaction { tx_hash, .. } = binding {
                    *tx_hash = [0x22; 32];
                }
            });
            let precondition = refusal(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &authorization,
            )
            .await;
            assert_eq!(precondition, P::TxHash);
            assert_eq!(signer.key_accesses(), 0);
        }

        /// A pre-signed copy of the approved envelope carries the same
        /// transaction under another text, so only its digest differs.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn a_pre_signed_envelope_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let presigned = fixtures::signed_envelope();
            assert_eq!(presigned.tx_hash_hex(), case.unsigned.tx_hash_hex());
            let precondition = refusal(
                presigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &case.authorization(|_, _| {}),
            )
            .await;
            assert_eq!(precondition, P::UnsignedEnvelope);
            assert_eq!(signer.key_accesses(), 0);
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn another_source_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let authorization = case.authorization(|_, binding| {
                if let DomainBinding::Transaction { source, .. } = binding {
                    *source = fixtures::account(OTHER_SEED);
                }
            });
            let precondition = refusal(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &authorization,
            )
            .await;
            assert_eq!(precondition, P::SourceAccount);
            assert_eq!(signer.key_accesses(), 0);
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn another_sequence_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let authorization = case.authorization(|_, binding| {
                if let DomainBinding::Transaction { sequence, .. } = binding {
                    *sequence = SEQUENCE + 1;
                }
            });
            let precondition = refusal(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &authorization,
            )
            .await;
            assert_eq!(precondition, P::Sequence);
            assert_eq!(signer.key_accesses(), 0);
        }

        /// A signer whose key is not the bound one is refused after the claim
        /// at the terminal binding check with no separate `public_key` call on
        /// `signer`, leaving the durable record Claimed with holds kept.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn another_signer_key_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = fixtures::LedgerFixture::new("wrong-classic-signer", NOW);
            let (envelope, auth) = ledger_authorization(&f);
            let signer = CountingSigner::new(OTHER_SEED);
            let (warnings, _guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let result = authorized_signature(
                envelope.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await;
            assert!(
                matches!(
                    &result,
                    Err(AuthorizedPathError::Wallet(error))
                        if error.code() == "network.mainnet_authorization_refused"
                ),
                "{result:?}"
            );
            assert_eq!(
                crate::signing::test_doubles::refused_preconditions(&warnings),
                ["signer_key_mismatch"]
            );
            assert_eq!(signer.public_key_calls(), 0);
            assert_eq!(signer.sign_calls(), 1);
            f.assert_claimed_holds(auth.id(), 70);

            // A FeePayer-role authorization refuses before claim with zero signer calls.
            let case = Case::new();
            let fee_payer_auth =
                case.authorization(|header, _| header.signer.role = SignerRole::FeePayer);
            let role_signer = CountingSigner::new(SIGNER_SEED);
            let role_precondition = refusal(
                case.unsigned.envelope_xdr(),
                &role_signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &fee_payer_auth,
            )
            .await;
            assert_eq!(role_precondition, P::SignerRoleMismatch);
            assert_eq!(role_signer.key_accesses(), 0);
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn an_expired_authorization_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW + TTL_MS);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let precondition = refusal(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &case.authorization(|_, _| {}),
            )
            .await;
            assert_eq!(precondition, P::Expired);
            assert_eq!(signer.key_accesses(), 0);
        }

        /// An authorization presented with the testnet passphrase is refused.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn an_authorization_on_testnet_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            for foreign in [
                TESTNET,
                "Test SDF Future Network ; October 2022",
                "unknown-network-passphrase",
            ] {
                let precondition = refusal(
                    case.unsigned.envelope_xdr(),
                    &signer,
                    foreign,
                    MainnetConsumer::CliPay,
                    &case.authorization(|_, _| {}),
                )
                .await;
                assert_eq!(precondition, P::ChainNotMainnet, "{foreign}");
            }
            assert_eq!(signer.key_accesses(), 0);
        }

        /// The chain check compares the bound chain too: an authorization
        /// bound to testnet is refused under the mainnet passphrase.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn an_authorization_bound_to_another_chain_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let authorization = case.authorization(|header, _| header.chain = Caip2::Testnet);
            let precondition = refusal(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &authorization,
            )
            .await;
            assert_eq!(precondition, P::ChainNotMainnet);
            assert_eq!(signer.key_accesses(), 0);
        }

        /// A fee-bump envelope whose every bound fact matches is refused: a
        /// transaction authorization covers a transaction envelope only.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn a_fee_bump_envelope_is_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let fee_bump = SignedTestEnvelope::builder(SIGNER_SEED)
                .network_passphrase(MAINNET)
                .sequence(SEQUENCE)
                .fee_bump(SIGNER_SEED)
                .build();
            let authorization = case.authorization_over(&fee_bump, |_, _| {});
            let precondition = refusal(
                fee_bump.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &authorization,
            )
            .await;
            assert_eq!(precondition, P::BindingMismatch);
            assert_eq!(signer.key_accesses(), 0);
        }

        /// A decoded fee bump refuses before chain, consumer, expiry, or key access.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn a_fee_bump_refuses_before_chain_consumer_and_expiry_checks() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW + TTL_MS);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let fee_bump = SignedTestEnvelope::builder(SIGNER_SEED)
                .network_passphrase(MAINNET)
                .sequence(SEQUENCE)
                .fee_bump(SIGNER_SEED)
                .build();
            let authorization = case.authorization_over(&fee_bump, |_, _| {});
            for (passphrase, consumer) in [
                (MAINNET, MainnetConsumer::CliPay),
                ("unknown", MainnetConsumer::CliPay),
                (MAINNET, MainnetConsumer::CliClaim),
            ] {
                assert_eq!(
                    refusal(
                        fee_bump.envelope_xdr(),
                        &signer,
                        passphrase,
                        consumer,
                        &authorization
                    )
                    .await,
                    P::BindingMismatch
                );
            }
            assert_eq!(signer.key_accesses(), 0);
        }

        /// A signer that returns a signature that does not verify is refused
        /// after it signed, and nothing is attached. Each path signs under
        /// its own freshly claimed authorization.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn a_bad_signature_is_refused_after_signing() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::corrupting(SIGNER_SEED);
            let authorization = case.minted_authorization();

            let result = authorized_signature(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &authorization,
            )
            .await;
            assert!(matches!(
                result,
                Err(AuthorizedPathError::Refused(P::SignatureInvalid))
            ));
            assert_eq!(signer.sign_calls(), 1);

            let public = Case::new();
            let public_authorization = public.minted_authorization();
            let err = attach_signature_authorized(
                public.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &public_authorization,
            )
            .await
            .expect_err("a bad signature is refused");
            assert_eq!(err.code(), "network.mainnet_authorization_refused");
            assert_eq!(signer.sign_calls(), 2);
        }

        #[cfg(feature = "test-hooks")]
        #[tokio::test(flavor = "current_thread")]
        #[serial(mainnet_clock)]
        #[serial]
        async fn authorized_signature_increments_sign_requests_on_this_thread() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            assert!(std::env::var_os("STELLAR_AGENT_TEST_COUNT_SIGNS").is_none());
            let _clock = set_now_ms_for_test(NOW);
            let case = Case::new();
            let signer = CountingSigner::new(SIGNER_SEED);
            let before = sign_requests_on_this_thread();

            let refused = refusal(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::McpPay,
                &case.authorization(|_, _| {}),
            )
            .await;
            assert_eq!(refused, P::ConsumerMismatch);
            assert_eq!(sign_requests_on_this_thread(), before);

            attach_signature_authorized(
                case.unsigned.envelope_xdr(),
                &signer,
                MAINNET,
                MainnetConsumer::CliPay,
                &case.minted_authorization(),
            )
            .await
            .expect("valid authorization must sign");
            assert_eq!(sign_requests_on_this_thread(), before + 1);
            assert!(
                !storage_sandbox.path().join("sign-requests").exists(),
                "sign-requests file must not be created when STELLAR_AGENT_TEST_COUNT_SIGNS is unset"
            );
        }
    }
}
