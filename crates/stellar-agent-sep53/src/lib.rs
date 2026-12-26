//! SEP-53: signing and verifying messages that are not transactions.
//!
//! A signature is ed25519 over `SHA-256("Stellar Signed Message:\n" || message)`.
//! It proves possession of the key. It does not prove control of the account,
//! whose signers and thresholds can differ.
//!
//! SEP-53 requires that the content is clearly displayed or otherwise confirmed before
//! it is signed. That is a duty of the caller.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::missing_errors_doc)]
#![deny(clippy::missing_panics_doc)]
#![deny(clippy::needless_pass_by_value)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]

pub mod error;

pub use error::Sep53Error;

use stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL;
use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
use stellar_agent_network::signing::{MessagePayload, Signer};

/// The prefix that SEP-53 hashes before the message: 24 bytes, the last one `\n`.
///
/// It keeps a signed message from being taken for a transaction.
pub const PREFIX: &[u8] = stellar_agent_network::signing::payload::SEP53_MESSAGE_PREFIX;

/// Longest message that is signed or verified: 64 KiB.
///
/// SEP-53 sets no limit. This one bounds the hashing work for an untrusted input.
pub const MAX_MESSAGE_BYTES: usize = 65_536;

/// Returns the SEP-53 digest of `message`, of any length.
///
/// The digest names no network. See [`sign_message`] for what follows from that.
#[must_use]
pub fn message_digest(message: &[u8]) -> [u8; 32] {
    *MessagePayload::sep53(message).as_bytes()
}

/// Refuses a `message` longer than [`MAX_MESSAGE_BYTES`]; an empty message
/// passes.
///
/// [`sign_message`] and [`verify_message`] run this check. A caller that loads
/// a key or counts the call runs it earlier, so an oversized message costs
/// neither.
///
/// # Errors
///
/// [`Sep53Error::MessageTooLarge`] with the length and the limit.
pub fn check_message_length(message: &[u8]) -> Result<(), Sep53Error> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(Sep53Error::MessageTooLarge {
            len: message.len(),
            max: MAX_MESSAGE_BYTES,
        });
    }
    Ok(())
}

/// Signs `message` by SEP-53 and returns the 64 raw signature bytes.
///
/// The caller encodes them for transport, for example as base64 or hex.
///
/// # Mainnet
///
/// The mainnet passphrase is refused before any other check and before `signer` is
/// called, because a message signature leaves the wallet for use elsewhere. The
/// digest carries no network, so the refusal rests on `network_passphrase` alone.
/// The caller passes the passphrase of the profile that owns the key.
///
/// # Errors
///
/// - [`Sep53Error::MainnetSigningForbidden`]: `network_passphrase` is that of mainnet.
/// - [`Sep53Error::MessageTooLarge`]: `message` is longer than [`MAX_MESSAGE_BYTES`].
/// - [`Sep53Error::SigningFailed`]: the signer returned an error.
pub async fn sign_message(
    message: &[u8],
    signer: &(dyn Signer + Send + Sync),
    network_passphrase: &str,
) -> Result<[u8; 64], Sep53Error> {
    if network_passphrase == MAINNET_PASSPHRASE {
        return Err(Sep53Error::MainnetSigningForbidden {
            detail: MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
        });
    }
    check_message_length(message)?;

    signer
        .sign_message(&MessagePayload::sep53(message))
        .await
        .map_err(|e| Sep53Error::SigningFailed {
            reason: format!("{e}"),
        })
}

/// Verifies `signature` as the SEP-53 signature of `message` under `public_key`.
///
/// # Errors
///
/// - [`Sep53Error::MessageTooLarge`]: `message` is longer than [`MAX_MESSAGE_BYTES`].
/// - [`Sep53Error::InvalidPublicKey`]: `public_key` is not a point on the curve.
/// - [`Sep53Error::VerificationFailed`]: the signature does not fit the message and
///   the key, is malformed, or uses a key of small order.
pub fn verify_message(
    message: &[u8],
    signature: &[u8; 64],
    public_key: &stellar_strkey::ed25519::PublicKey,
) -> Result<(), Sep53Error> {
    check_message_length(message)?;

    let digest = message_digest(message);

    let vk = ed25519_dalek::VerifyingKey::from_bytes(&public_key.0).map_err(|e| {
        Sep53Error::InvalidPublicKey {
            detail: format!("ed25519 public key point decompression failed: {e}"),
        }
    })?;

    let sig = ed25519_dalek::Signature::from_bytes(signature);

    // `verify` accepts a key of small order, for which one signature can fit many
    // messages. `verify_strict` refuses it.
    vk.verify_strict(&digest, &sig)
        .map_err(|_| Sep53Error::VerificationFailed)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use stellar_agent_network::signing::SoftwareSigningKey;

    const TESTNET: &str = "Test SDF Network ; September 2015";

    // ── prefix is exactly 24 bytes with correct hex representation ────────

    /// Asserts the SEP-53 prefix is exactly 24 bytes.
    ///
    /// Cites `sep-0053.md`.
    #[test]
    fn prefix_is_exactly_24_bytes() {
        assert_eq!(
            PREFIX.len(),
            24,
            "SEP-53 prefix must be exactly 24 bytes (sep-0053.md); \
             got {} bytes: {:?}",
            PREFIX.len(),
            PREFIX
        );
    }

    /// Asserts the SEP-53 prefix hex representation matches the spec.
    ///
    /// Hex: `53 74 65 6c 6c 61 72 20 53 69 67 6e 65 64 20 4d 65 73 73 61 67 65 3a 0a`
    ///
    /// The trailing byte is `\n` = `0x0a` (per spec: "the trailing byte is `\n`").
    #[test]
    fn prefix_hex_matches_spec() {
        let expected_hex = "537465 6c6c61 72205369676e6564204d657373616765 3a0a".replace(' ', "");
        let actual_hex: String = PREFIX.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            actual_hex, expected_hex,
            "SEP-53 prefix hex must match spec (sep-0053.md)"
        );
    }

    // ── two-oracle digest test ─────────────────────────────────────────────

    /// Oracle A (hand-computed digest): SHA-256("Stellar Signed Message:\n" ‖ "Hello, World!")
    ///
    /// This is the first oracle in the two-oracle test.
    /// The digest hex `d52eb59c...ea5f` is computed independently of this crate
    /// (verified via Python: `hashlib.sha256(b"Stellar Signed Message:\n" + b"Hello, World!").hexdigest()`).
    /// It proves the preimage construction is byte-exact.
    ///
    /// Spec citation: `sep-0053.md`.
    #[test]
    fn two_oracle_digest_hello_world() {
        let msg = b"Hello, World!";
        let digest = message_digest(msg);
        let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            digest_hex, "d52eb59c06bb510d065997ff93077068eed0a486c20215b5e02e1ab0d2ebea5f",
            "SHA-256 of SEP-53 prefixed 'Hello, World!' must match the hand-computed \
             oracle (two-oracle test)"
        );
    }

    /// Oracle B, spec vector 1: verify the spec's published signature against
    /// the spec's published PUBLIC address.
    ///
    /// The spec test vector for "Hello, World!" (sep-0053.md "Test cases"):
    /// - Address: `GBXFXNDLV4LSWA4VB7YIL5GBD7BVNR22SGBTDKMO2SBZZHDXSKZYCP7L`
    /// - Signature (base64):
    ///   `fO5dbYhXUhBMhe6kId/cuVq/AfEnHRHEvsP8vXh03M1uLpi5e46yO2Q8rEBzu3feXQewcQE5GArp88u6ePK6BA==`
    ///
    /// Only the public key (G-strkey) is used here, no seed. ed25519 is
    /// deterministic: if `verify_message(msg, spec_sig, spec_pubkey)` returns
    /// `Ok`, the sign path produced the spec-identical digest AND the signing
    /// primitive is correct. Combined with Oracle A's digest assertion, this
    /// constitutes the two-oracle spec-compatibility proof.
    #[test]
    fn spec_vector_verify_hello_world() {
        let addr_strkey = "GBXFXNDLV4LSWA4VB7YIL5GBD7BVNR22SGBTDKMO2SBZZHDXSKZYCP7L";
        let pk = stellar_strkey::ed25519::PublicKey::from_string(addr_strkey)
            .expect("spec test vector public address must parse");

        use base64::Engine as _;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode("fO5dbYhXUhBMhe6kId/cuVq/AfEnHRHEvsP8vXh03M1uLpi5e46yO2Q8rEBzu3feXQewcQE5GArp88u6ePK6BA==")
            .expect("spec signature base64 must decode");
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .expect("signature must be exactly 64 bytes");

        verify_message(b"Hello, World!", &sig_arr, &pk).expect(
            "spec test vector signature must verify against spec public address \
             (sep-0053.md test case 1; oracle B of two-oracle test)",
        );
    }

    /// Oracle B, spec vector 2: Japanese message verify.
    ///
    /// Spec test vector (sep-0053.md test case 2):
    /// - Message: `こんにちは、世界！`
    /// - Address: `GBXFXNDLV4LSWA4VB7YIL5GBD7BVNR22SGBTDKMO2SBZZHDXSKZYCP7L`
    /// - Signature (base64):
    ///   `CDU265Xs8y3OWbB/56H9jPgUss5G9A0qFuTqH2zs2YDgTm+++dIfmAEceFqB7bhfN3am59lCtDXrCtwH2k1GBA==`
    ///
    /// Only the public key (G-strkey) is used, no seed.
    #[test]
    fn spec_vector_verify_japanese_message() {
        let addr_strkey = "GBXFXNDLV4LSWA4VB7YIL5GBD7BVNR22SGBTDKMO2SBZZHDXSKZYCP7L";
        let pk = stellar_strkey::ed25519::PublicKey::from_string(addr_strkey)
            .expect("spec test vector public address must parse");

        use base64::Engine as _;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode("CDU265Xs8y3OWbB/56H9jPgUss5G9A0qFuTqH2zs2YDgTm+++dIfmAEceFqB7bhfN3am59lCtDXrCtwH2k1GBA==")
            .expect("spec signature base64 must decode");
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .expect("signature must be exactly 64 bytes");

        let msg = "こんにちは、世界！".as_bytes();
        verify_message(msg, &sig_arr, &pk)
            .expect("spec test vector signature must verify (sep-0053.md test case 2 Japanese)");
    }

    /// Oracle B, spec vector 3: binary message verify.
    ///
    /// Spec test vector (sep-0053.md test case 3):
    /// - Message (base64): `2zZDP1sa1BVBfLP7TeeMk3sUbaxAkUhBhDiNdrksaFo=`
    /// - Address: `GBXFXNDLV4LSWA4VB7YIL5GBD7BVNR22SGBTDKMO2SBZZHDXSKZYCP7L`
    /// - Signature (base64):
    ///   `VA1+7hefNwv2NKScH6n+Sljj15kLAge+M2wE7fzFOf+L0MMbssA1mwfJZRyyrhBORQRle10X1Dxpx+UOI4EbDQ==`
    ///
    /// Only the public key (G-strkey) is used, no seed.
    #[test]
    fn spec_vector_verify_binary_message() {
        let addr_strkey = "GBXFXNDLV4LSWA4VB7YIL5GBD7BVNR22SGBTDKMO2SBZZHDXSKZYCP7L";
        let pk = stellar_strkey::ed25519::PublicKey::from_string(addr_strkey)
            .expect("spec test vector public address must parse");

        use base64::Engine as _;
        let msg_bytes = base64::engine::general_purpose::STANDARD
            .decode("2zZDP1sa1BVBfLP7TeeMk3sUbaxAkUhBhDiNdrksaFo=")
            .expect("binary message base64 must decode");
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode("VA1+7hefNwv2NKScH6n+Sljj15kLAge+M2wE7fzFOf+L0MMbssA1mwfJZRyyrhBORQRle10X1Dxpx+UOI4EbDQ==")
            .expect("spec signature base64 must decode");
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .expect("signature must be exactly 64 bytes");

        verify_message(&msg_bytes, &sig_arr, &pk)
            .expect("spec test vector signature must verify (sep-0053.md test case 3 binary)");
    }

    /// `sign_message` signs the message payload in the message domain: its
    /// signature is the signer's `sign_message` over `MessagePayload::sep53`.
    #[test]
    fn sign_message_signs_the_message_payload() {
        let key = SoftwareSigningKey::new_from_bytes([9u8; 32]);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let message = b"domain check";
            assert_eq!(
                sign_message(message, &key, TESTNET).await.unwrap(),
                key.sign_message(&MessagePayload::sep53(message))
                    .await
                    .unwrap()
            );
        });
    }

    // ── sign→verify round-trips with ephemeral keypair ────────────────────

    /// Verifies that a signature produced by sign_message verifies correctly.
    ///
    /// Uses a locally-generated ephemeral keypair (fixed seed, no spec key committed).
    #[test]
    fn verify_roundtrip_produced_signature_verifies() {
        let key = SoftwareSigningKey::new_from_bytes([42u8; 32]);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let msg = b"roundtrip test message";
            let sig = sign_message(msg, &key, TESTNET)
                .await
                .expect("sign_message must succeed");
            let pk_bytes = key.public_key().await.expect("public_key must succeed");
            let public_key = stellar_strkey::ed25519::PublicKey(pk_bytes.0);
            verify_message(msg, &sig, &public_key).expect("verify_message must return Ok");
        });
    }

    /// Verifies that a tampered message returns VerificationFailed.
    #[test]
    fn verify_tampered_message_returns_verification_failed() {
        let key = SoftwareSigningKey::new_from_bytes([42u8; 32]);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let msg = b"original message";
            let sig = sign_message(msg, &key, TESTNET)
                .await
                .expect("sign_message must succeed");
            let pk_bytes = key.public_key().await.expect("public_key must succeed");
            let public_key = stellar_strkey::ed25519::PublicKey(pk_bytes.0);

            // Tamper the message.
            let tampered = b"tampered message!";
            let err = verify_message(tampered, &sig, &public_key)
                .expect_err("verify_message must fail for tampered message");
            assert!(
                matches!(err, Sep53Error::VerificationFailed),
                "tampered message must return VerificationFailed, got: {err:?}"
            );
        });
    }

    /// Verifies that a wrong public key returns VerificationFailed.
    #[test]
    fn verify_wrong_public_key_returns_verification_failed() {
        let key = SoftwareSigningKey::new_from_bytes([42u8; 32]);
        let wrong_key = SoftwareSigningKey::new_from_bytes([99u8; 32]);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let msg = b"test message";
            let sig = sign_message(msg, &key, TESTNET)
                .await
                .expect("sign_message must succeed");
            let wrong_pk_bytes = wrong_key
                .public_key()
                .await
                .expect("public_key must succeed");
            let wrong_public_key = stellar_strkey::ed25519::PublicKey(wrong_pk_bytes.0);

            let err = verify_message(msg, &sig, &wrong_public_key)
                .expect_err("verify_message must fail for wrong public key");
            assert!(
                matches!(err, Sep53Error::VerificationFailed),
                "wrong public key must return VerificationFailed, got: {err:?}"
            );
        });
    }

    // ── message-too-large returns MessageTooLarge ─────────────────────────

    /// Verifies that sign_message returns MessageTooLarge for oversized input.
    #[test]
    fn sign_message_too_large_returns_error() {
        let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
        let oversized = vec![0u8; MAX_MESSAGE_BYTES + 1];
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let err = sign_message(&oversized, &key, TESTNET)
                .await
                .expect_err("sign_message must fail for oversized message");
            assert!(
                matches!(
                    err,
                    Sep53Error::MessageTooLarge { len, max }
                    if len == MAX_MESSAGE_BYTES + 1 && max == MAX_MESSAGE_BYTES
                ),
                "oversized message must return MessageTooLarge, got: {err:?}"
            );
        });
    }

    /// Verifies that verify_message returns MessageTooLarge for oversized input.
    #[test]
    fn verify_message_too_large_returns_error() {
        let pk = stellar_strkey::ed25519::PublicKey([1u8; 32]);
        let oversized = vec![0u8; MAX_MESSAGE_BYTES + 1];
        let sig = [0u8; 64];
        let err = verify_message(&oversized, &sig, &pk)
            .expect_err("verify_message must fail for oversized message");
        assert!(
            matches!(
                err,
                Sep53Error::MessageTooLarge { len, max }
                if len == MAX_MESSAGE_BYTES + 1 && max == MAX_MESSAGE_BYTES
            ),
            "oversized message must return MessageTooLarge, got: {err:?}"
        );
    }

    #[test]
    fn verify_message_rejects_small_order_public_key() {
        // The ed25519 identity point (compressed encoding `01 00..00`, y=1) is a
        // small-order public key. Non-strict `verify` can accept signatures for
        // small-order keys (usable to forge a signature valid for almost any
        // message); `verify_strict` rejects them. This pins the strict choice.
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        let small_order = stellar_strkey::ed25519::PublicKey(bytes);
        let result = verify_message(b"any message", &[0u8; 64], &small_order);
        assert!(
            result.is_err(),
            "a small-order public key must be rejected, got: {result:?}"
        );
    }

    // ── mainnet refusal ───────────────────────────────────────────────────

    use stellar_agent_network::signing::test_doubles::CountingSigner;

    /// The mainnet passphrase is refused before the signer is called, with
    /// the canonical refusal detail.
    #[test]
    fn sign_message_refuses_mainnet_before_any_key_access() {
        let signer = CountingSigner::new([7u8; 32]);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let err = sign_message(b"hello", &signer, MAINNET_PASSPHRASE)
                .await
                .expect_err("mainnet must be refused");
            assert!(
                matches!(&err, Sep53Error::MainnetSigningForbidden { detail }
                    if detail.contains("network.mainnet_write_forbidden")),
                "got: {err:?}"
            );
        });
        assert_eq!(signer.key_accesses(), 0, "no key access before the refusal");
    }

    /// The same message on testnet signs once, so the refusal above is the
    /// network's.
    #[test]
    fn sign_message_signs_on_testnet() {
        let signer = CountingSigner::new([7u8; 32]);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            sign_message(b"hello", &signer, TESTNET)
                .await
                .expect("testnet signs");
        });
        assert_eq!(signer.key_accesses(), 1);
    }
}
