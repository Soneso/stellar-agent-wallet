//! RFC 8032 section 7.1 known answers for `ed25519-dalek`.
//!
//! TEST 1 and TEST 2 pin the public key derived from each secret key and the
//! signature of each message byte for byte. `verify_strict` accepts each
//! signature and refuses it with one flipped bit.
#![allow(clippy::expect_used, reason = "test assertions")]

use ed25519_dalek::{Signature, Signer as _, SigningKey};

/// One RFC 8032 test vector, every field in lowercase hex.
struct Vector {
    secret_key: &'static str,
    public_key: &'static str,
    message: &'static str,
    signature: &'static str,
}

/// RFC 8032 section 7.1, TEST 1 (empty message).
const TEST_1: Vector = Vector {
    secret_key: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    public_key: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    message: "",
    signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
};

/// RFC 8032 section 7.1, TEST 2 (one-byte message `0x72`).
const TEST_2: Vector = Vector {
    secret_key: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    public_key: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    message: "72",
    signature: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
};

fn decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex has an even length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn decode_array<const N: usize>(hex: &str) -> [u8; N] {
    decode(hex).try_into().expect("hex has the expected length")
}

fn check(vector: &Vector) {
    let signing_key = SigningKey::from_bytes(&decode_array::<32>(vector.secret_key));
    let verifying_key = signing_key.verifying_key();
    assert_eq!(
        verifying_key.to_bytes(),
        decode_array::<32>(vector.public_key),
        "public key"
    );

    let message = decode(vector.message);
    let signature = signing_key.sign(&message);
    assert_eq!(
        signature.to_bytes(),
        decode_array::<64>(vector.signature),
        "signature"
    );

    let accepted = signature;
    assert!(
        verifying_key.verify_strict(&message, &accepted).is_ok(),
        "verify_strict accepts the RFC signature"
    );

    let mut flipped_bytes = signature.to_bytes();
    flipped_bytes[0] ^= 0x01;
    let refused = Signature::from_bytes(&flipped_bytes);
    assert!(
        verifying_key.verify_strict(&message, &refused).is_err(),
        "verify_strict refuses the signature with one flipped bit"
    );
}

#[test]
fn rfc8032_test_1_known_answer() {
    check(&TEST_1);
}

#[test]
fn rfc8032_test_2_known_answer() {
    check(&TEST_2);
}
