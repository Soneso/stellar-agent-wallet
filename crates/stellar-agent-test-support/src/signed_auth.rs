//! Verification of the authorization entries a smart-account flow signs.
//!
//! Available when the `test-helpers` or the `testnet-helpers` cargo feature
//! is enabled.
//!
//! The payload is computed from the fields CAP-0071-02 lists, without the
//! wallet's own preimage builder, so a flow that signs another form, another
//! address or another invocation fails here.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test-helper assertions expose documented panic paths"
)]

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha256};
use stellar_xdr::{
    AccountId, Hash, HashIdPreimage, HashIdPreimageSorobanAuthorizationWithAddress, Limits,
    OperationBody, PublicKey, ScAddress, ScMap, ScVal, SorobanAddressCredentials,
    SorobanAuthorizationEntry, SorobanAuthorizedInvocation, SorobanCredentials,
    TransactionEnvelope, Uint256, WriteXdr,
};

/// The signature payload of an `AddressV2` entry: SHA-256 of the envelope
/// type 10 `HashIdPreimage` over the network, the credential fields and the
/// invocation.
///
/// # Panics
///
/// Panics if the preimage cannot be XDR-encoded.
#[must_use]
pub fn address_v2_payload(
    network_passphrase: &str,
    credentials: &SorobanAddressCredentials,
    invocation: &SorobanAuthorizedInvocation,
) -> [u8; 32] {
    let preimage = HashIdPreimage::SorobanAuthorizationWithAddress(
        HashIdPreimageSorobanAuthorizationWithAddress {
            network_id: Hash(Sha256::digest(network_passphrase.as_bytes()).into()),
            nonce: credentials.nonce,
            signature_expiration_ledger: credentials.signature_expiration_ledger,
            address: credentials.address.clone(),
            invocation: invocation.clone(),
        },
    );
    Sha256::digest(preimage.to_xdr(Limits::none()).expect("preimage XDR")).into()
}

/// The digest the signers of a smart account sign: SHA-256 of the signature
/// `payload` followed by the XDR of the `context_rule_ids` vector.
///
/// # Panics
///
/// Panics if `context_rule_ids` cannot be XDR-encoded.
#[must_use]
pub fn rule_bound_digest(payload: [u8; 32], context_rule_ids: &ScVal) -> [u8; 32] {
    Sha256::new()
        .chain_update(payload)
        .chain_update(
            context_rule_ids
                .to_xdr(Limits::none())
                .expect("rule IDs XDR"),
        )
        .finalize()
        .into()
}

/// Asserts that `entry` carries `AddressV2` credentials signed once by each of
/// the Ed25519 public keys `signer_keys` and by no other key, and returns the
/// credentials. The order of `signer_keys` does not matter.
///
/// An account's signatures cover [`address_v2_payload`]. A smart account's
/// cover the [`rule_bound_digest`] of that payload and the `context_rule_ids`
/// in its `AuthPayload`.
///
/// # Panics
///
/// Panics on another credential form, a signature value of another shape,
/// other signers than `signer_keys`, or a signature that does not verify.
pub fn verified_address_v2<'a>(
    entry: &'a SorobanAuthorizationEntry,
    network_passphrase: &str,
    signer_keys: &[[u8; 32]],
) -> &'a SorobanAddressCredentials {
    let SorobanCredentials::AddressV2(credentials) = &entry.credentials else {
        panic!("expected AddressV2 credentials: {:?}", entry.credentials)
    };
    let payload = address_v2_payload(network_passphrase, credentials, &entry.root_invocation);
    let (message, mut signatures) = match &credentials.address {
        ScAddress::Account(_) => (payload, account_signatures(&credentials.signature)),
        ScAddress::Contract(_) => {
            let fields = map(&credentials.signature);
            let signers = map(field(fields, "signers"));
            (
                rule_bound_digest(payload, field(fields, "context_rule_ids")),
                signers
                    .iter()
                    .map(|signer| (signer_key(&signer.key), bytes(&signer.val)))
                    .collect(),
            )
        }
        other => panic!("an account or a contract authorizes: {other:?}"),
    };
    signatures.sort_unstable();
    let mut signer_keys = signer_keys.to_vec();
    signer_keys.sort_unstable();
    assert_eq!(
        signatures.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
        signer_keys,
        "each expected key signs once"
    );
    for (key, (_, signature)) in signer_keys.iter().zip(signatures) {
        VerifyingKey::from_bytes(key)
            .expect("an Ed25519 public key")
            .verify_strict(
                &message,
                &Signature::from_slice(signature).expect("a 64-byte signature"),
            )
            .expect("the signature covers the type 10 payload of its entry");
    }
    credentials
}

/// Asserts that exactly one authorization entry of `envelope` names
/// `smart_account` and that `signer_keys` signed it, and returns that entry.
/// Every other entry must name the account of one of `signer_keys` and carry
/// the signature of that key. [`verified_address_v2`] checks each entry.
///
/// # Panics
///
/// Panics if `envelope` is not a v1 envelope with one contract invocation, or
/// if one of the assertions fails.
pub fn verified_smart_account_entry<'a>(
    envelope: &'a TransactionEnvelope,
    smart_account: &ScAddress,
    network_passphrase: &str,
    signer_keys: &[[u8; 32]],
) -> &'a SorobanAuthorizationEntry {
    let TransactionEnvelope::Tx(tx) = envelope else {
        panic!("a v1 envelope: {envelope:?}")
    };
    let [operation] = tx.tx.operations.as_slice() else {
        panic!("one operation")
    };
    let OperationBody::InvokeHostFunction(op) = &operation.body else {
        panic!("an invoke operation")
    };
    let mut own = None;
    for entry in op.auth.iter() {
        let SorobanCredentials::AddressV2(credentials) = &entry.credentials else {
            panic!("expected AddressV2 credentials: {:?}", entry.credentials)
        };
        let keys = match &credentials.address {
            address if address == smart_account => {
                assert!(
                    own.replace(entry).is_none(),
                    "one entry names the smart account"
                );
                signer_keys
            }
            ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key))))
                if signer_keys.contains(key) =>
            {
                std::slice::from_ref(key)
            }
            other => panic!("no expected signer authorizes for {other:?}"),
        };
        verified_address_v2(entry, network_passphrase, keys);
    }
    own.expect("the smart account's entry")
}

/// The `(public_key, signature)` pairs of an account's signature value.
fn account_signatures(value: &ScVal) -> Vec<(&[u8], &[u8])> {
    let ScVal::Vec(Some(signatures)) = value else {
        panic!("a signature vector: {value:?}")
    };
    signatures
        .iter()
        .map(|signature| {
            let fields = map(signature);
            (
                bytes(field(fields, "public_key")),
                bytes(field(fields, "signature")),
            )
        })
        .collect()
}

/// The Ed25519 key of a `Delegated` or an `External` signer map key.
fn signer_key(value: &ScVal) -> &[u8] {
    let ScVal::Vec(Some(parts)) = value else {
        panic!("a signer key vector: {value:?}")
    };
    match parts.as_slice() {
        [
            _,
            ScVal::Address(ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
                Uint256(key),
            )))),
        ] => key,
        [_, ScVal::Address(_), key_data] => bytes(key_data),
        _ => panic!("a Delegated or External signer: {value:?}"),
    }
}

fn map(value: &ScVal) -> &ScMap {
    let ScVal::Map(Some(map)) = value else {
        panic!("a map: {value:?}")
    };
    map
}

fn field<'a>(map: &'a ScMap, name: &str) -> &'a ScVal {
    map.iter()
        .find(
            |entry| matches!(&entry.key, ScVal::Symbol(key) if key.0.as_slice() == name.as_bytes()),
        )
        .map_or_else(|| panic!("the {name} field: {map:?}"), |entry| &entry.val)
}

fn bytes(value: &ScVal) -> &[u8] {
    let ScVal::Bytes(bytes) = value else {
        panic!("bytes: {value:?}")
    };
    bytes.as_slice()
}
