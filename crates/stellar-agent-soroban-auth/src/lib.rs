//! Soroban authorization preimages and their signature payloads (CAP-71).
//!
//! The Soroban signature payload of an authorization entry with address credentials is
//! `SHA-256(HashIdPreimage.to_xdr())`. The key of a `G...` account signs it directly. A
//! contract account can require a signature over a digest derived from it, as an
//! OpenZeppelin smart account does. The credential arm selects the preimage:
//!
//! | Credential arm | Version | Preimage case | Envelope type |
//! |---|---|---|---|
//! | `SorobanCredentials::Address` | [`AuthCredentialsVersion::V1`] | `HashIdPreimage::SorobanAuthorization` | 9 |
//! | `SorobanCredentials::AddressV2` | [`AuthCredentialsVersion::V2`] | `HashIdPreimage::SorobanAuthorizationWithAddress` | 10 |
//!
//! The type 10 preimage adds the credential's `address`. Its signature cannot be
//! replayed for another address that shares the key; a type 9 signature can.
//!
//! Production code builds these preimages here. The test
//! `preimage_construction_sites` lists the exceptions. The crate has no network,
//! keyring or RPC dependency, so each signing crate can use it.

use sha2::{Digest, Sha256};
use stellar_xdr::{
    Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization,
    HashIdPreimageSorobanAuthorizationWithAddress, Limits, ScAddress, SorobanAddressCredentials,
    SorobanAuthorizedInvocation, SorobanCredentials, WriteXdr,
};

/// The preimage case an authorization entry with address credentials is signed over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthCredentialsVersion {
    /// `SorobanCredentials::Address`: envelope type 9, which carries no address.
    V1,
    /// `SorobanCredentials::AddressV2`: envelope type 10, which binds the
    /// credential's address.
    V2,
}

/// A preimage could not be turned into a signature payload.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthPreimageError {
    /// XDR encoding of the preimage failed.
    #[error("failed to encode the authorization preimage: {detail}")]
    Encode {
        /// The encoder's error text. It carries no key material.
        detail: String,
    },
}

/// Returns the preimage version and the address credentials of `credentials`.
///
/// Returns `None` for `SourceAccount`, which carries no signature, and for
/// `AddressWithDelegates`, a tree of delegated signatures that this crate does
/// not build a preimage for. `None` therefore does not mean that the entry needs
/// no signature. A caller that needs an address signature refuses
/// `AddressWithDelegates` or passes it to a verifier that knows delegates.
#[must_use]
pub fn credentials_version(
    credentials: &SorobanCredentials,
) -> Option<(AuthCredentialsVersion, &SorobanAddressCredentials)> {
    match credentials {
        SorobanCredentials::Address(address) => Some((AuthCredentialsVersion::V1, address)),
        SorobanCredentials::AddressV2(address) => Some((AuthCredentialsVersion::V2, address)),
        SorobanCredentials::SourceAccount | SorobanCredentials::AddressWithDelegates(_) => None,
    }
}

/// [`credentials_version`] with the address credentials mutable.
///
/// A signer writes the expiration ledger and the signature through it, so the
/// entry keeps its credential arm.
#[must_use]
pub fn credentials_version_mut(
    credentials: &mut SorobanCredentials,
) -> Option<(AuthCredentialsVersion, &mut SorobanAddressCredentials)> {
    match credentials {
        SorobanCredentials::Address(address) => Some((AuthCredentialsVersion::V1, address)),
        SorobanCredentials::AddressV2(address) => Some((AuthCredentialsVersion::V2, address)),
        SorobanCredentials::SourceAccount | SorobanCredentials::AddressWithDelegates(_) => None,
    }
}

/// Builds the preimage that an entry of `version` is signed over.
///
/// `network_id` is `SHA-256` of the network passphrase. `nonce`,
/// `signature_expiration_ledger` and `address` come from the entry's address
/// credentials, and `invocation` is its `root_invocation`. With
/// [`AuthCredentialsVersion::V1`], `address` is ignored and the signature does not
/// bind it.
#[must_use]
pub fn build_auth_preimage(
    version: AuthCredentialsVersion,
    network_id: [u8; 32],
    nonce: i64,
    signature_expiration_ledger: u32,
    address: &ScAddress,
    invocation: SorobanAuthorizedInvocation,
) -> HashIdPreimage {
    match version {
        AuthCredentialsVersion::V1 => {
            HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
                network_id: Hash(network_id),
                nonce,
                signature_expiration_ledger,
                invocation,
            })
        }
        AuthCredentialsVersion::V2 => HashIdPreimage::SorobanAuthorizationWithAddress(
            HashIdPreimageSorobanAuthorizationWithAddress {
                network_id: Hash(network_id),
                nonce,
                signature_expiration_ledger,
                address: address.clone(),
                invocation,
            },
        ),
    }
}

/// Returns the 32 bytes to sign: `SHA-256` of the XDR of `preimage`.
///
/// Encoding has no depth limit. A caller that received the preimage decodes it
/// under a depth bound first.
///
/// # Errors
///
/// [`AuthPreimageError::Encode`] when XDR encoding fails.
pub fn auth_signature_payload(preimage: &HashIdPreimage) -> Result<[u8; 32], AuthPreimageError> {
    let bytes = preimage
        .to_xdr(Limits::none())
        .map_err(|e| AuthPreimageError::Encode {
            detail: e.to_string(),
        })?;
    Ok(Sha256::digest(&bytes).into())
}

/// Returns the version, the `network_id` and the bound address of an
/// authorization preimage.
///
/// The address is `None` for [`AuthCredentialsVersion::V1`]. A verifier compares
/// the `network_id` with `SHA-256` of its network passphrase, and a bound address
/// with the credential address that it expects. Returns `None` for a `HashIdPreimage`
/// that is no authorization preimage; a verifier refuses it.
#[must_use]
pub fn preimage_parts(
    preimage: &HashIdPreimage,
) -> Option<(AuthCredentialsVersion, [u8; 32], Option<&ScAddress>)> {
    match preimage {
        HashIdPreimage::SorobanAuthorization(v1) => {
            Some((AuthCredentialsVersion::V1, v1.network_id.0, None))
        }
        HashIdPreimage::SorobanAuthorizationWithAddress(v2) => Some((
            AuthCredentialsVersion::V2,
            v2.network_id.0,
            Some(&v2.address),
        )),
        HashIdPreimage::OpId(_)
        | HashIdPreimage::PoolRevokeOpId(_)
        | HashIdPreimage::ContractId(_) => None,
    }
}

/// Returns the invocation an authorization preimage commits to.
///
/// It is the `root_invocation` of the entry. A verifier compares it with what was
/// approved. Returns `None` for a preimage of another kind.
#[must_use]
pub fn preimage_invocation(preimage: &HashIdPreimage) -> Option<&SorobanAuthorizedInvocation> {
    match preimage {
        HashIdPreimage::SorobanAuthorization(v1) => Some(&v1.invocation),
        HashIdPreimage::SorobanAuthorizationWithAddress(v2) => Some(&v2.invocation),
        HashIdPreimage::OpId(_)
        | HashIdPreimage::PoolRevokeOpId(_)
        | HashIdPreimage::ContractId(_) => None,
    }
}

/// Returns the `nonce` and the `signature_expiration_ledger` an authorization
/// preimage commits to.
///
/// A verifier compares them to bind an approval to one entry. Returns `None` for a
/// preimage of another kind.
#[must_use]
pub fn preimage_entry(preimage: &HashIdPreimage) -> Option<(i64, u32)> {
    match preimage {
        HashIdPreimage::SorobanAuthorization(v1) => {
            Some((v1.nonce, v1.signature_expiration_ledger))
        }
        HashIdPreimage::SorobanAuthorizationWithAddress(v2) => {
            Some((v2.nonce, v2.signature_expiration_ledger))
        }
        HashIdPreimage::OpId(_)
        | HashIdPreimage::PoolRevokeOpId(_)
        | HashIdPreimage::ContractId(_) => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use stellar_xdr::{
        AccountId, ContractId, ContractIdPreimage, ContractIdPreimageFromAddress, EnvelopeType,
        HashIdPreimageContractId, HashIdPreimageOperationId, HashIdPreimageRevokeId,
        InvokeContractArgs, PoolId, PublicKey, ScVal, SequenceNumber,
        SorobanAddressCredentialsWithDelegates, SorobanAuthorizedFunction, Uint256,
    };

    use super::*;

    const NONCE: i64 = 0x1234_5678;
    const EXPIRATION: u32 = 9999;

    fn network_id() -> [u8; 32] {
        Sha256::digest(b"Test SDF Network ; September 2015").into()
    }

    fn account(byte: u8) -> ScAddress {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [byte; 32],
        ))))
    }

    fn invocation() -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0xA0; 32]))),
                function_name: "test_invoke".try_into().unwrap(),
                args: vec![].try_into().unwrap(),
            }),
            sub_invocations: vec![].try_into().unwrap(),
        }
    }

    fn address_credentials(byte: u8) -> SorobanAddressCredentials {
        SorobanAddressCredentials {
            address: account(byte),
            nonce: NONCE,
            signature_expiration_ledger: EXPIRATION,
            signature: ScVal::Void,
        }
    }

    fn with_delegates() -> SorobanCredentials {
        SorobanCredentials::AddressWithDelegates(SorobanAddressCredentialsWithDelegates {
            address_credentials: address_credentials(0x33),
            delegates: vec![].try_into().unwrap(),
        })
    }

    /// The three `HashIdPreimage` cases that are not Soroban authorization
    /// preimages.
    fn other_preimage_cases() -> [HashIdPreimage; 3] {
        let source_account = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([0; 32])));
        [
            HashIdPreimage::OpId(HashIdPreimageOperationId {
                source_account: source_account.clone(),
                seq_num: SequenceNumber(1),
                op_num: 0,
            }),
            HashIdPreimage::PoolRevokeOpId(HashIdPreimageRevokeId {
                source_account,
                seq_num: SequenceNumber(1),
                op_num: 0,
                liquidity_pool_id: PoolId(Hash([0; 32])),
                asset: stellar_xdr::Asset::Native,
            }),
            HashIdPreimage::ContractId(HashIdPreimageContractId {
                network_id: Hash(network_id()),
                contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
                    address: account(0x44),
                    salt: Uint256([0; 32]),
                }),
            }),
        ]
    }

    #[test]
    fn credentials_version_maps_all_four_arms() {
        let v1 = SorobanCredentials::Address(address_credentials(0x11));
        let (version, creds) = credentials_version(&v1).unwrap();
        assert_eq!(version, AuthCredentialsVersion::V1);
        assert_eq!(creds, &address_credentials(0x11));

        let v2 = SorobanCredentials::AddressV2(address_credentials(0x22));
        let (version, creds) = credentials_version(&v2).unwrap();
        assert_eq!(version, AuthCredentialsVersion::V2);
        assert_eq!(creds, &address_credentials(0x22));

        assert!(credentials_version(&SorobanCredentials::SourceAccount).is_none());
        assert!(credentials_version(&with_delegates()).is_none());
    }

    #[test]
    fn credentials_version_mut_writes_through_and_keeps_the_arm() {
        let changed = SorobanAddressCredentials {
            signature_expiration_ledger: EXPIRATION + 1,
            ..address_credentials(0x11)
        };
        for (mut credentials, version, expected) in [
            (
                SorobanCredentials::Address(address_credentials(0x11)),
                AuthCredentialsVersion::V1,
                SorobanCredentials::Address(changed.clone()),
            ),
            (
                SorobanCredentials::AddressV2(address_credentials(0x11)),
                AuthCredentialsVersion::V2,
                SorobanCredentials::AddressV2(changed.clone()),
            ),
        ] {
            let (found, creds) = credentials_version_mut(&mut credentials).unwrap();
            assert_eq!(found, version);
            creds.signature_expiration_ledger += 1;
            assert_eq!(credentials, expected);
        }

        assert!(credentials_version_mut(&mut SorobanCredentials::SourceAccount).is_none());
        assert!(credentials_version_mut(&mut with_delegates()).is_none());
    }

    #[test]
    fn build_auth_preimage_v1_equals_hand_built_case_9() {
        let built = build_auth_preimage(
            AuthCredentialsVersion::V1,
            network_id(),
            NONCE,
            EXPIRATION,
            &account(0x44),
            invocation(),
        );
        let expected = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: Hash(network_id()),
            nonce: NONCE,
            signature_expiration_ledger: EXPIRATION,
            invocation: invocation(),
        });
        assert_eq!(built, expected);
        assert_eq!(built.discriminant(), EnvelopeType::SorobanAuthorization);
    }

    #[test]
    fn build_auth_preimage_v2_equals_hand_built_case_10() {
        let built = build_auth_preimage(
            AuthCredentialsVersion::V2,
            network_id(),
            NONCE,
            EXPIRATION,
            &account(0x44),
            invocation(),
        );
        let expected = HashIdPreimage::SorobanAuthorizationWithAddress(
            HashIdPreimageSorobanAuthorizationWithAddress {
                network_id: Hash(network_id()),
                nonce: NONCE,
                signature_expiration_ledger: EXPIRATION,
                address: account(0x44),
                invocation: invocation(),
            },
        );
        assert_eq!(built, expected);
        assert_eq!(
            built.discriminant(),
            EnvelopeType::SorobanAuthorizationWithAddress
        );
    }

    #[test]
    fn auth_signature_payload_is_sha256_of_the_xdr() {
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            let preimage = build_auth_preimage(
                version,
                network_id(),
                NONCE,
                EXPIRATION,
                &account(0x44),
                invocation(),
            );
            let expected: [u8; 32] =
                Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
            assert_eq!(auth_signature_payload(&preimage).unwrap(), expected);
        }
    }

    #[test]
    fn case_9_and_case_10_payloads_of_the_same_inputs_differ() {
        let payload = |version| {
            auth_signature_payload(&build_auth_preimage(
                version,
                network_id(),
                NONCE,
                EXPIRATION,
                &account(0x44),
                invocation(),
            ))
            .unwrap()
        };
        assert_ne!(
            payload(AuthCredentialsVersion::V1),
            payload(AuthCredentialsVersion::V2)
        );
    }

    #[test]
    fn case_10_payload_depends_on_the_address() {
        let payload = |byte| {
            auth_signature_payload(&build_auth_preimage(
                AuthCredentialsVersion::V2,
                network_id(),
                NONCE,
                EXPIRATION,
                &account(byte),
                invocation(),
            ))
            .unwrap()
        };
        assert_ne!(payload(0x44), payload(0x45));
    }

    #[test]
    fn preimage_parts_maps_all_five_cases() {
        let other_network: [u8; 32] = Sha256::digest(b"another network").into();
        for id in [network_id(), other_network] {
            let v1 = build_auth_preimage(
                AuthCredentialsVersion::V1,
                id,
                NONCE,
                EXPIRATION,
                &account(0x44),
                invocation(),
            );
            assert_eq!(
                preimage_parts(&v1),
                Some((AuthCredentialsVersion::V1, id, None))
            );

            let v2 = build_auth_preimage(
                AuthCredentialsVersion::V2,
                id,
                NONCE,
                EXPIRATION,
                &account(0x44),
                invocation(),
            );
            assert_eq!(
                preimage_parts(&v2),
                Some((AuthCredentialsVersion::V2, id, Some(&account(0x44))))
            );
        }

        // The ContractId case carries a network_id too; it is not an
        // authorization preimage and returns None.
        for other in other_preimage_cases() {
            assert_eq!(preimage_parts(&other), None, "{other:?}");
        }
    }

    #[test]
    fn preimage_invocation_maps_all_five_cases() {
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            let preimage = build_auth_preimage(
                version,
                network_id(),
                NONCE,
                EXPIRATION,
                &account(0x44),
                invocation(),
            );
            assert_eq!(
                preimage_invocation(&preimage),
                Some(&invocation()),
                "{version:?}"
            );
        }

        for other in other_preimage_cases() {
            assert_eq!(preimage_invocation(&other), None, "{other:?}");
        }
    }

    #[test]
    fn preimage_entry_maps_all_five_cases() {
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            for (nonce, expiration) in [(NONCE, EXPIRATION), (-91, 77_777)] {
                let preimage = build_auth_preimage(
                    version,
                    network_id(),
                    nonce,
                    expiration,
                    &account(0x44),
                    invocation(),
                );
                assert_eq!(
                    preimage_entry(&preimage),
                    Some((nonce, expiration)),
                    "{version:?}"
                );
            }
        }

        for other in other_preimage_cases() {
            assert_eq!(preimage_entry(&other), None, "{other:?}");
        }
    }
}
