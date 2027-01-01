//! Verification of the authorization entries that a smart-account flow signs.
//!
//! The payloads are computed here from the fields of CAP-71, not with the
//! wallet's own code, so a wrong payload in the wallet fails the test.
//!
//! A signature is checked against the fields of its own entry. The caller still
//! has to assert that the returned entry has the intended invocation and
//! expiration.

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

/// Returns the hash that an `AddressV2` entry signs, of envelope type 10.
///
/// Unlike the payload of `Address` credentials, it covers the address. A signature
/// for one account is therefore invalid for another one with the same key.
///
/// # Panics
///
/// Panics if a value cannot be encoded.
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

/// Returns the hash that the signers of a smart account sign.
///
/// It covers the `payload` of the entry and the rules under which the signers
/// act, so nobody can swap the rules afterward.
///
/// # Panics
///
/// Panics if `context_rule_ids` cannot be encoded.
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

/// Asserts that `entry` holds one Ed25519 signature for each key listed in
/// `signer_keys` and no other, and returns its credentials.
///
/// An account signs [`address_v2_payload`], and the signers of a smart account
/// sign its [`rule_bound_digest`]. A WebAuthn signature fails here.
///
/// The kind of a smart-account signer (`Delegated` or `External`) and its verifier
/// contract are not checked. A test of either has to assert it separately.
///
/// # Panics
///
/// Panics on credentials other than `AddressV2`, on an unexpected form or set of
/// signatures, and on an invalid signature.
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

/// Asserts that `signer_keys` signed the one entry of `smart_account` in
/// `envelope`, and returns that entry.
///
/// Every other entry has to belong to the account of one of `signer_keys` and
/// carry its signature. A signer without an entry of its own is accepted.
///
/// # Panics
///
/// Panics if `envelope` is not a v1 envelope with one `InvokeHostFunction`
/// operation, if an entry belongs to someone else, or as [`verified_address_v2`]
/// does.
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
