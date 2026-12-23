//! The check a Soroban authorization-entry signing runs against an intent
//! authorization of a checked chain before any key access.
//!
//! The authorized SEP-43 signing path compares the preimage with the bound
//! intent here. The preimage's network id must be the checked chain's, and a
//! type 10 preimage must be bound to the account of the authorization's
//! signer. A type 9 preimage encodes no address: its payer is bound by the
//! approved invocation, and the submission check binds the final entry's
//! credential address. The intent digest is recomputed from the preimage's
//! invocation under its network id, so the invocation tree, root included, is
//! bound. The preimage must also carry the entry's nonce and signature
//! expiration ledger the authorization was resolved for. The host consumes
//! each nonce once and accepts a signature through its expiration ledger, so
//! the binding holds the authorization to one settlement within the approved
//! window.
//!
//! The checker accepts an intent authorization of either checked chain:
//! ```
//! use stellar_agent_network::{Mainnet, Testnet};
//! use stellar_agent_network::checked::{
//!     CheckedAuthorizationError, CheckedConsumer,
//!     authorization::{Authorization, SorobanIntent},
//!     soroban::check_preimage_against_authorization,
//! };
//! fn both(
//!     testnet: &Authorization<Testnet, SorobanIntent>,
//!     mainnet: &Authorization<Mainnet, SorobanIntent>,
//!     preimage: &stellar_xdr::HashIdPreimage,
//! ) -> [Result<(), CheckedAuthorizationError>; 2] {
//!     [
//!         check_preimage_against_authorization(testnet, CheckedConsumer::X402Create, preimage, &[0; 32], 0),
//!         check_preimage_against_authorization(mainnet, CheckedConsumer::X402Create, preimage, &[0; 32], 0),
//!     ]
//! }
//! ```
//!
//! A relinquished signing authority cannot be checked for another signature:
//! ```compile_fail,E0308
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::{
//!     CheckedConsumer,
//!     authorization::{Authorization, SignedSorobanIntent},
//!     soroban::check_preimage_against_authorization,
//! };
//! fn recheck(signed: &Authorization<Testnet, SignedSorobanIntent>, preimage: &stellar_xdr::HashIdPreimage) {
//!     let _ = check_preimage_against_authorization(signed, CheckedConsumer::X402Create, preimage, &[0; 32], 0);
//! }
//! ```
//!
//! A relinquished signing authority cannot become one again:
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::authorization::{Authorization, SignedSorobanIntent, SorobanIntent};
//! fn revive(signed: Authorization<Testnet, SignedSorobanIntent>) -> Authorization<Testnet, SorobanIntent> {
//!     signed.into()
//! }
//! ```
//!
//! An intent authorization cannot change its checked chain:
//! ```compile_fail,E0308
//! use stellar_agent_network::{Mainnet, Testnet};
//! use stellar_agent_network::checked::authorization::{Authorization, SorobanIntent};
//! fn substitute(testnet: Authorization<Testnet, SorobanIntent>) -> Authorization<Mainnet, SorobanIntent> {
//!     testnet
//! }
//! ```

use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_soroban_auth::{preimage_entry, preimage_invocation, preimage_parts};
use stellar_xdr::{AccountId, HashIdPreimage, PublicKey, ScAddress, Uint256};

use super::authorization::{Authorization, SorobanIntent};
use super::digest::soroban_intent_digest;
use super::refusal::require;
use super::{CheckedAuthorizationError, CheckedConsumer, CheckedPrecondition as P};
use crate::CheckedChain;

/// Requires `preimage` to be the Soroban authorization preimage
/// `authorization` covers, for `consumer`, at `now_ms`.
///
/// `network_id` is the network id the caller expects, `SHA-256` of its
/// network passphrase. The checks run in this order:
///
/// 1. The preimage is envelope type 9 or 10 (`BindingMismatch`).
/// 2. The preimage carries `network_id` (`ChainMismatch`).
/// 3. `network_id` is `SHA-256` of the checked chain's canonical passphrase,
///    and the authorization's stored chain is the checked chain. On mainnet
///    a foreign or unknown network or chain refuses `ChainNotMainnet`; on
///    testnet it refuses `ChainMismatch`, also when the caller and the
///    preimage agree on an unknown network id.
/// 4. A type 10 preimage is bound to the account of the authorization's
///    signer (`PreimageAddress`).
/// 5. `consumer` is the bound consuming verb (`ConsumerMismatch`).
/// 6. The authorization is unexpired at `now_ms`, as
///    `Authorization::check_not_expired` states.
/// 7. The preimage's invocation encodes (`IntentDigest`) and its intent
///    digest under `network_id` is the bound one (`IntentDigest`).
/// 8. The preimage's nonce (`EntryNonce`) and signature expiration ledger
///    (`EntryExpiration`) are the bound entry's, each compared exactly.
///
/// # Errors
///
/// [`CheckedAuthorizationError::Refused`] naming the first broken
/// precondition.
pub fn check_preimage_against_authorization<C: CheckedChain>(
    authorization: &Authorization<C, SorobanIntent>,
    consumer: CheckedConsumer,
    preimage: &HashIdPreimage,
    network_id: &[u8; 32],
    now_ms: u64,
) -> Result<(), CheckedAuthorizationError> {
    let (Some((_, preimage_network, address)), Some(invocation), Some((nonce, expiration_ledger))) = (
        preimage_parts(preimage),
        preimage_invocation(preimage),
        preimage_entry(preimage),
    ) else {
        return Err(CheckedAuthorizationError::Refused(P::BindingMismatch));
    };
    require(&preimage_network == network_id, P::ChainMismatch)?;
    require(
        *network_id == chain_network_id(C::CHAIN),
        if C::CHAIN.is_mainnet() {
            P::ChainNotMainnet
        } else {
            P::ChainMismatch
        },
    )?;
    authorization.check_chain(C::CHAIN)?;
    if let Some(address) = address {
        check_signer_address(address, &authorization.signer_public_key())?;
    }
    authorization.check_consumer(consumer)?;
    authorization.check_not_expired(now_ms)?;
    let digest = soroban_intent_digest(network_id, invocation)
        .map_err(|_| CheckedAuthorizationError::Refused(P::IntentDigest))?;
    authorization.check_intent_digest(&digest)?;
    authorization.check_entry(nonce, expiration_ledger)
}

/// `SHA-256` of the canonical network passphrase of `chain`.
pub(crate) fn chain_network_id(chain: Caip2) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(chain.network_passphrase().as_bytes()).into()
}

/// Requires `address` to be the account of the signer key `signer`; any other
/// account, a contract or a muxed account refuses with `PreimageAddress`.
///
/// The one address comparison of a type 10 preimage, the checked-chain
/// signing payload and the final entry's credentials.
pub(crate) fn check_signer_address(
    address: &ScAddress,
    signer: &[u8; 32],
) -> Result<(), CheckedAuthorizationError> {
    require(
        *address
            == ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(*signer)))),
        P::PreimageAddress,
    )
}

/// The checker on protected Testnet, in both builds, with an intent
/// authorization assembled from a checked Testnet snapshot.
#[cfg(test)]
mod checked_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "unit tests; a failed setup is a failed test"
    )]

    use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
    use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
    use stellar_agent_core::profile::name::ResolvedProfileName;
    use stellar_agent_soroban_auth::{AuthCredentialsVersion, build_auth_preimage};
    use stellar_xdr::{
        ContractId, ContractIdPreimage, ContractIdPreimageFromAddress, Hash,
        HashIdPreimageContractId, InvokeContractArgs, MuxedEd25519Account, ScVal,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    };

    use super::*;
    use crate::Testnet;
    use crate::checked::authorization::{Header, SignerBinding, SorobanIntentInner};
    use crate::checked::digest::BindingFacts;
    use crate::checked::{AuthorizationId, SignerRole};
    use crate::policy_state::{
        DomainBinding, MintAuthority, MintRequest, MintedRecord, PersistedWindowStore,
        PolicyAuthorityBinding,
    };

    const NOW: u64 = 1_800_000_000_000;
    const TTL_MS: u64 = 60_000;
    /// The bound entry's nonce; negative nonces are valid entry nonces.
    const NONCE: i64 = -7;
    /// The bound entry's signature expiration ledger.
    const EXPIRATION_LEDGER: u32 = 2_000;
    /// The enrolled agent key the authorization binds.
    const SIGNER: [u8; 32] = [0x2a; 32];

    fn protect(name: &str, p: &mut stellar_agent_core::profile::schema::Profile) {
        let audit_path = p.audit_log_path.clone();
        *p = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
            name,
            &format!("stellar-agent-signer-{name}"),
            &stellar_strkey::ed25519::PublicKey(SIGNER).to_string(),
            "nonce",
            "default",
        )
        .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
        .rpc_url("https://rpc.example.invalid")
        .build();
        p.audit_log_path = audit_path;
        stellar_agent_core::approval::protected_fixtures::set_fixture_oracle(p);
    }

    fn invocation(
        function: &str,
        sub_invocations: Vec<SorobanAuthorizedInvocation>,
    ) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0xc4; 32]))),
                function_name: function.try_into().unwrap(),
                args: vec![ScVal::U32(1)].try_into().unwrap(),
            }),
            sub_invocations: sub_invocations.try_into().unwrap(),
        }
    }

    fn approved() -> SorobanAuthorizedInvocation {
        invocation("transfer", vec![invocation("approve", vec![])])
    }

    fn enrolled() -> ScAddress {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(SIGNER))))
    }

    /// `SHA-256` of `passphrase`, computed here so the checker's own network
    /// id derivation is under test.
    fn passphrase_id(passphrase: &str) -> [u8; 32] {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(passphrase.as_bytes()).into()
    }

    /// A protected Testnet intent authorization for `X402Create` over
    /// [`approved`] under [`NONCE`] and [`EXPIRATION_LEDGER`], issued at
    /// [`NOW`] under a policy authority, with the fixture that keeps its
    /// snapshot, keyring and audit log alive.
    fn authorization() -> (
        ProtectedConsentFixture,
        Authorization<Testnet, SorobanIntent>,
    ) {
        let f = ProtectedConsentFixture::with_profile("soroban-checked", |p| {
            protect("soroban-checked", p);
        });
        let context = crate::NetworkContext::testnet_write(
            f.profile(),
            &ResolvedProfileName::from_flag(f.name()),
            &f.home().join("profiles"),
            crate::CheckedEndpointFlags::default(),
        )
        .unwrap();
        let store = PersistedWindowStore::at_path(f.home().join("window"));
        crate::keyring::load_or_mint_secret_32(&f.profile().audit_log_hash_chain_key_id).unwrap();
        let audit =
            crate::checked::audit_readiness::audit_readiness(f.profile(), f.name()).unwrap();
        let binding = DomainBinding::Soroban {
            intent_digest: soroban_intent_digest(&passphrase_id(TESTNET_PASSPHRASE), &approved())
                .unwrap(),
        };
        let request = MintRequest {
            pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
            intent_digest: None,
            predecessor: None,
            approval_operation: None,
            chain: Caip2::Testnet,
            binding: binding.clone(),
            consumer: CheckedConsumer::X402Create,
            policy_sequence: 1,
            policy_digest: [2; 32],
            authority: MintAuthority::Policy(PolicyAuthorityBinding {
                policy_digest: [2; 32],
                policy_sequence: 1,
                rule_index: 0,
                evaluated_at_ms: NOW,
                governing_until_ms: NOW + TTL_MS,
                scope: stellar_agent_core::protected::decision::AuthorityScope::Classic,
            }),
            chain_deadline_ms: None,
            restriction_end_ms: None,
            authorization_ttl_ms: TTL_MS,
            bindings: BindingFacts {
                endpoint: None,
                signer: [1; 32],
                policy: [2; 32],
                enablement: [3; 32],
                witness: None,
                reservation: None,
                authority: [4; 32],
                audit: [5; 32],
                restriction: None,
            },
            holds: vec![],
            parent: None,
            operation: None,
            floor: None,
            native_reservation: None,
        };
        let header = Header::assemble(
            &context,
            &store,
            &request,
            MintedRecord {
                id: AuthorizationId::from_bytes([9; 32]),
                issued_at_ms: NOW,
                expires_at_ms: NOW + TTL_MS,
                bindings_digest: [6; 32],
                reservation: None,
            },
            None,
            SignerBinding {
                public_key: SIGNER,
                role: SignerRole::AgentSigner,
            },
            [3; 32],
            None,
            audit,
        )
        .unwrap();
        let authorization = Authorization {
            header,
            payload: SorobanIntentInner {
                entries: vec![],
                facts: request.bindings,
                authorization_ttl_ms: TTL_MS,
                binding,
                nonce: NONCE,
                signature_expiration_ledger: EXPIRATION_LEDGER,
            },
        };
        (f, authorization)
    }

    fn preimage(
        version: AuthCredentialsVersion,
        network: [u8; 32],
        address: &ScAddress,
        nonce: i64,
        expiration_ledger: u32,
        invocation: SorobanAuthorizedInvocation,
    ) -> HashIdPreimage {
        build_auth_preimage(
            version,
            network,
            nonce,
            expiration_ledger,
            address,
            invocation,
        )
    }

    /// A refusal case: its name, the preimage, the expected network id, the
    /// consumer, the check time and the expected precondition.
    type PreimageCase = (
        &'static str,
        HashIdPreimage,
        [u8; 32],
        CheckedConsumer,
        u64,
        P,
    );

    fn refusal(result: Result<(), CheckedAuthorizationError>) -> P {
        match result {
            Err(CheckedAuthorizationError::Refused(precondition)) => precondition,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// Type 9 and type 10 preimages of the approved entry pass; the
    /// type, network, stored chain, type 10 address, consumer, lifetime,
    /// invocation, nonce and expiration ledger each refuse in the decided
    /// order.
    #[test]
    #[serial_test::serial]
    fn soroban_preimage_binds_address_network_invocation_and_entry() {
        use AuthCredentialsVersion::{V1, V2};
        let (_f, mut auth) = authorization();
        let testnet = passphrase_id(TESTNET_PASSPHRASE);
        let mainnet = passphrase_id(MAINNET_PASSPHRASE);
        let unknown = passphrase_id("Standalone Network ; February 2017");
        let check = |auth: &Authorization<Testnet, SorobanIntent>,
                     consumer: CheckedConsumer,
                     preimage: &HashIdPreimage,
                     network: [u8; 32],
                     now: u64| {
            check_preimage_against_authorization(auth, consumer, preimage, &network, now)
        };
        let create = CheckedConsumer::X402Create;
        for version in [V1, V2] {
            let approved_preimage = preimage(
                version,
                testnet,
                &enrolled(),
                NONCE,
                EXPIRATION_LEDGER,
                approved(),
            );
            check(&auth, create, &approved_preimage, testnet, NOW).unwrap();
            check(&auth, create, &approved_preimage, testnet, NOW + TTL_MS - 1).unwrap();
            let cases: Vec<PreimageCase> = vec![
                (
                    "network mismatch",
                    preimage(
                        version,
                        mainnet,
                        &enrolled(),
                        NONCE,
                        EXPIRATION_LEDGER,
                        approved(),
                    ),
                    testnet,
                    create,
                    NOW,
                    P::ChainMismatch,
                ),
                (
                    "known foreign network",
                    preimage(
                        version,
                        mainnet,
                        &enrolled(),
                        NONCE,
                        EXPIRATION_LEDGER,
                        approved(),
                    ),
                    mainnet,
                    create,
                    NOW,
                    P::ChainMismatch,
                ),
                (
                    "agreed unknown network",
                    preimage(
                        version,
                        unknown,
                        &enrolled(),
                        NONCE,
                        EXPIRATION_LEDGER,
                        approved(),
                    ),
                    unknown,
                    create,
                    NOW,
                    P::ChainMismatch,
                ),
                (
                    "consumer",
                    approved_preimage.clone(),
                    testnet,
                    CheckedConsumer::X402Authenticated,
                    NOW,
                    P::ConsumerMismatch,
                ),
                (
                    "before issue",
                    approved_preimage.clone(),
                    testnet,
                    create,
                    NOW - 1,
                    P::NotYetValid,
                ),
                (
                    "at expiry",
                    approved_preimage.clone(),
                    testnet,
                    create,
                    NOW + TTL_MS,
                    P::Expired,
                ),
                (
                    "function",
                    preimage(
                        version,
                        testnet,
                        &enrolled(),
                        NONCE,
                        EXPIRATION_LEDGER,
                        invocation("transfer_from", vec![invocation("approve", vec![])]),
                    ),
                    testnet,
                    create,
                    NOW,
                    P::IntentDigest,
                ),
                (
                    "subtree",
                    preimage(
                        version,
                        testnet,
                        &enrolled(),
                        NONCE,
                        EXPIRATION_LEDGER,
                        invocation("transfer", vec![invocation("burn", vec![])]),
                    ),
                    testnet,
                    create,
                    NOW,
                    P::IntentDigest,
                ),
                (
                    "arguments",
                    preimage(version, testnet, &enrolled(), NONCE, EXPIRATION_LEDGER, {
                        let mut changed = approved();
                        let SorobanAuthorizedFunction::ContractFn(function) = &mut changed.function
                        else {
                            unreachable!()
                        };
                        function.args = vec![ScVal::U32(2)].try_into().unwrap();
                        changed
                    }),
                    testnet,
                    create,
                    NOW,
                    P::IntentDigest,
                ),
                (
                    "contract",
                    preimage(version, testnet, &enrolled(), NONCE, EXPIRATION_LEDGER, {
                        let mut changed = approved();
                        let SorobanAuthorizedFunction::ContractFn(function) = &mut changed.function
                        else {
                            unreachable!()
                        };
                        function.contract_address =
                            ScAddress::Contract(ContractId(Hash([0xc5; 32])));
                        changed
                    }),
                    testnet,
                    create,
                    NOW,
                    P::IntentDigest,
                ),
                (
                    "nonce",
                    preimage(
                        version,
                        testnet,
                        &enrolled(),
                        NONCE + 1,
                        EXPIRATION_LEDGER,
                        approved(),
                    ),
                    testnet,
                    create,
                    NOW,
                    P::EntryNonce,
                ),
                (
                    "positive nonce",
                    preimage(
                        version,
                        testnet,
                        &enrolled(),
                        -NONCE,
                        EXPIRATION_LEDGER,
                        approved(),
                    ),
                    testnet,
                    create,
                    NOW,
                    P::EntryNonce,
                ),
                (
                    "shorter expiration",
                    preimage(
                        version,
                        testnet,
                        &enrolled(),
                        NONCE,
                        EXPIRATION_LEDGER - 1,
                        approved(),
                    ),
                    testnet,
                    create,
                    NOW,
                    P::EntryExpiration,
                ),
                (
                    "longer expiration",
                    preimage(
                        version,
                        testnet,
                        &enrolled(),
                        NONCE,
                        EXPIRATION_LEDGER + 1,
                        approved(),
                    ),
                    testnet,
                    create,
                    NOW,
                    P::EntryExpiration,
                ),
            ];
            for (case, preimage, network, consumer, now, expected) in cases {
                assert_eq!(
                    refusal(check(&auth, consumer, &preimage, network, now)),
                    expected,
                    "{version:?} {case}"
                );
            }
        }
        // Only the enrolled account passes a type 10 preimage; a type 9
        // preimage encodes no address.
        for (case, address) in [
            (
                "foreign account",
                ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([7; 32])))),
            ),
            (
                "contract",
                ScAddress::Contract(ContractId(Hash([0x5a; 32]))),
            ),
            (
                "muxed enrolled account",
                ScAddress::MuxedAccount(MuxedEd25519Account {
                    id: 7,
                    ed25519: Uint256(SIGNER),
                }),
            ),
        ] {
            let bound = preimage(V2, testnet, &address, NONCE, EXPIRATION_LEDGER, approved());
            assert_eq!(
                refusal(check(&auth, create, &bound, testnet, NOW)),
                P::PreimageAddress,
                "{case}"
            );
            // The network precedes the address.
            let foreign = preimage(V2, mainnet, &address, NONCE, EXPIRATION_LEDGER, approved());
            assert_eq!(
                refusal(check(&auth, create, &foreign, mainnet, NOW)),
                P::ChainMismatch,
                "{case} on another network"
            );
            // The address precedes the consumer and the entry.
            let late = preimage(
                V2,
                testnet,
                &address,
                NONCE + 1,
                EXPIRATION_LEDGER,
                approved(),
            );
            assert_eq!(
                refusal(check(
                    &auth,
                    CheckedConsumer::X402Authenticated,
                    &late,
                    testnet,
                    NOW
                )),
                P::PreimageAddress,
                "{case} before consumer and nonce"
            );
            let unbound = preimage(V1, testnet, &address, NONCE, EXPIRATION_LEDGER, approved());
            check(&auth, create, &unbound, testnet, NOW).unwrap();
        }
        let other = HashIdPreimage::ContractId(HashIdPreimageContractId {
            network_id: Hash(testnet),
            contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
                address: enrolled(),
                salt: Uint256([0; 32]),
            }),
        });
        assert_eq!(
            refusal(check(&auth, create, &other, testnet, NOW)),
            P::BindingMismatch
        );
        // The stored chain is checked against the checked chain.
        let approved_preimage = preimage(
            V2,
            testnet,
            &enrolled(),
            NONCE,
            EXPIRATION_LEDGER,
            approved(),
        );
        auth.header.chain = Caip2::Mainnet;
        assert_eq!(
            refusal(check(&auth, create, &approved_preimage, testnet, NOW)),
            P::ChainMismatch
        );
        auth.header.chain = Caip2::Testnet;
        auth.payload.binding = DomainBinding::X402Submit {
            final_envelope_sha256: [0; 32],
            root_invocation_digest: [0; 32],
        };
        assert_eq!(
            refusal(check(&auth, create, &approved_preimage, testnet, NOW)),
            P::BindingMismatch
        );
    }
}

#[cfg(all(test, feature = "mainnet-write"))]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "unit tests; a failed setup is a failed test"
    )]

    use std::sync::{Arc, Mutex};

    use sha2::{Digest as _, Sha256};
    use stellar_agent_core::audit_log::AuditWriter;
    use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
    use stellar_agent_soroban_auth::{AuthCredentialsVersion, build_auth_preimage};
    use stellar_xdr::{
        ContractId, ContractIdPreimage, ContractIdPreimageFromAddress, Hash,
        HashIdPreimageContractId, InvokeContractArgs, ScAddress, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, Uint256, VecM,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::checked::authorization::MainnetSorobanIntentAuthorization;
    use crate::checked::fixtures::{self, TTL_MS};

    const NOW: u64 = 1_800_000_000_000;
    /// The nonce every authorization in this module binds.
    const NONCE: i64 = 7;
    /// The signature expiration ledger every authorization in this module
    /// binds.
    const EXPIRATION_LEDGER: u32 = 1_000;

    fn network_id(passphrase: &str) -> [u8; 32] {
        Sha256::digest(passphrase.as_bytes()).into()
    }

    fn invocation(
        function: &str,
        sub_invocations: Vec<SorobanAuthorizedInvocation>,
    ) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0xc4; 32]))),
                function_name: function.try_into().unwrap(),
                args: VecM::default(),
            }),
            sub_invocations: sub_invocations.try_into().unwrap(),
        }
    }

    /// The invocation every authorization in this module is minted over.
    fn approved_invocation() -> SorobanAuthorizedInvocation {
        invocation("transfer", vec![invocation("approve", vec![])])
    }

    /// The address a type 10 preimage in this module is bound to: the
    /// account of the fixture's enrolled agent signer, the only address the
    /// checker accepts.
    fn signer_address() -> ScAddress {
        ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256(fixtures::public_key(
                fixtures::SIGNER_SEED,
            ))),
        ))
    }

    fn versioned_preimage(
        version: AuthCredentialsVersion,
        network: [u8; 32],
        nonce: i64,
        expiration_ledger: u32,
        invocation: SorobanAuthorizedInvocation,
    ) -> HashIdPreimage {
        build_auth_preimage(
            version,
            network,
            nonce,
            expiration_ledger,
            &signer_address(),
            invocation,
        )
    }

    /// A type 9 preimage.
    fn preimage(
        network: [u8; 32],
        nonce: i64,
        expiration_ledger: u32,
        invocation: SorobanAuthorizedInvocation,
    ) -> HashIdPreimage {
        versioned_preimage(
            AuthCredentialsVersion::V1,
            network,
            nonce,
            expiration_ledger,
            invocation,
        )
    }

    /// An intent authorization for `X402Create` over the approved invocation
    /// under [`NONCE`] and [`EXPIRATION_LEDGER`] on mainnet, valid at [`NOW`],
    /// with the store access its expiry check reads.
    struct Case {
        _dir: TempDir,
        authorization: MainnetSorobanIntentAuthorization,
        _store: stellar_agent_test_support::keyring_mock::DefaultStoreGuard,
    }

    impl Case {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let writer = Arc::new(Mutex::new(
                AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
            ));
            let (authorization, store) = fixtures::soroban_approval(
                fixtures::claim_target(dir.path(), "fixture"),
                &writer,
                &approved_invocation(),
                NONCE,
                EXPIRATION_LEDGER,
                NOW,
            );
            Self {
                _dir: dir,
                authorization,
                _store: store,
            }
        }

        fn check(
            &self,
            consumer: CheckedConsumer,
            preimage: &HashIdPreimage,
            network: [u8; 32],
            now: u64,
        ) -> Result<(), CheckedAuthorizationError> {
            check_preimage_against_authorization(
                &self.authorization,
                consumer,
                preimage,
                &network,
                now,
            )
        }
    }

    fn refused(result: Result<(), CheckedAuthorizationError>) -> P {
        match result {
            Err(CheckedAuthorizationError::Refused(precondition)) => precondition,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// A type 9 preimage over the approved invocation, under the bound nonce
    /// and signature expiration ledger, is accepted.
    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn the_approved_preimage_is_accepted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        case.check(
            CheckedConsumer::X402Create,
            &preimage(mainnet, NONCE, EXPIRATION_LEDGER, approved_invocation()),
            mainnet,
            NOW,
        )
        .expect("the approved invocation on mainnet is accepted");
    }

    /// A type 10 preimage, bound to its signer's address, over the approved
    /// invocation under the bound nonce and signature expiration ledger is
    /// accepted as well.
    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn the_approved_address_bound_preimage_is_accepted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        case.check(
            CheckedConsumer::X402Create,
            &versioned_preimage(
                AuthCredentialsVersion::V2,
                mainnet,
                NONCE,
                EXPIRATION_LEDGER,
                approved_invocation(),
            ),
            mainnet,
            NOW,
        )
        .expect("the approved invocation in a type 10 preimage is accepted");
    }

    /// The approved invocation under another nonce is another authorization
    /// entry, which the host would settle on its own.
    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn another_nonce_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            for nonce in [NONCE + 1, -91] {
                assert_eq!(
                    refused(case.check(
                        CheckedConsumer::X402Create,
                        &versioned_preimage(
                            version,
                            mainnet,
                            nonce,
                            EXPIRATION_LEDGER,
                            approved_invocation(),
                        ),
                        mainnet,
                        NOW,
                    )),
                    P::EntryNonce,
                    "{version:?} nonce {nonce}"
                );
            }
        }
    }

    /// The approved invocation under another signature expiration ledger,
    /// earlier or later, is refused.
    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn another_expiration_ledger_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            for expiration_ledger in [EXPIRATION_LEDGER - 1, EXPIRATION_LEDGER + 1, 77_777] {
                assert_eq!(
                    refused(case.check(
                        CheckedConsumer::X402Create,
                        &versioned_preimage(
                            version,
                            mainnet,
                            NONCE,
                            expiration_ledger,
                            approved_invocation(),
                        ),
                        mainnet,
                        NOW,
                    )),
                    P::EntryExpiration,
                    "{version:?} expiration {expiration_ledger}"
                );
            }
        }
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn another_root_invocation_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        let changed = invocation("transfer_from", vec![invocation("approve", vec![])]);
        assert_eq!(
            refused(case.check(
                CheckedConsumer::X402Create,
                &preimage(mainnet, NONCE, EXPIRATION_LEDGER, changed),
                mainnet,
                NOW,
            )),
            P::IntentDigest
        );
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn another_sub_invocation_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        let changed = invocation("transfer", vec![invocation("burn", vec![])]);
        assert_eq!(
            refused(case.check(
                CheckedConsumer::X402Create,
                &preimage(mainnet, NONCE, EXPIRATION_LEDGER, changed),
                mainnet,
                NOW,
            )),
            P::IntentDigest
        );
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn another_consumer_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        assert_eq!(
            refused(case.check(
                CheckedConsumer::X402Authenticated,
                &preimage(mainnet, NONCE, EXPIRATION_LEDGER, approved_invocation()),
                mainnet,
                NOW,
            )),
            P::ConsumerMismatch
        );
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn an_expired_authorization_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        assert_eq!(
            refused(case.check(
                CheckedConsumer::X402Create,
                &preimage(mainnet, NONCE, EXPIRATION_LEDGER, approved_invocation()),
                mainnet,
                NOW + TTL_MS,
            )),
            P::Expired
        );
    }

    /// A preimage carrying another network id than the expected one is
    /// refused even when both are known networks.
    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn a_preimage_of_another_network_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        assert_eq!(
            refused(case.check(
                CheckedConsumer::X402Create,
                &preimage(
                    network_id(TESTNET_PASSPHRASE),
                    NONCE,
                    EXPIRATION_LEDGER,
                    approved_invocation()
                ),
                network_id(MAINNET_PASSPHRASE),
                NOW,
            )),
            P::ChainMismatch
        );
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn a_testnet_preimage_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let testnet = network_id(TESTNET_PASSPHRASE);
        assert_eq!(
            refused(case.check(
                CheckedConsumer::X402Create,
                &preimage(testnet, NONCE, EXPIRATION_LEDGER, approved_invocation()),
                testnet,
                NOW,
            )),
            P::ChainNotMainnet
        );
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn an_unknown_network_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let unknown = network_id("Standalone Network ; February 2017");
        assert_eq!(
            refused(case.check(
                CheckedConsumer::X402Create,
                &preimage(unknown, NONCE, EXPIRATION_LEDGER, approved_invocation()),
                unknown,
                NOW,
            )),
            P::ChainNotMainnet
        );
    }

    /// On mainnet a type 10 preimage of another account, a contract or the
    /// muxed enrolled account refuses after the network, and a foreign stored
    /// chain refuses as not mainnet.
    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn mainnet_preimage_address_and_stored_chain_refuse() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        let testnet = network_id(TESTNET_PASSPHRASE);
        for address in [
            ScAddress::Account(stellar_xdr::AccountId(
                stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256([7; 32])),
            )),
            ScAddress::Contract(ContractId(Hash([0x5a; 32]))),
            ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                id: 7,
                ed25519: Uint256(fixtures::public_key(fixtures::SIGNER_SEED)),
            }),
        ] {
            let bound = |network| {
                build_auth_preimage(
                    AuthCredentialsVersion::V2,
                    network,
                    NONCE,
                    EXPIRATION_LEDGER,
                    &address,
                    approved_invocation(),
                )
            };
            assert_eq!(
                refused(case.check(CheckedConsumer::X402Create, &bound(mainnet), mainnet, NOW)),
                P::PreimageAddress,
                "{address:?}"
            );
            assert_eq!(
                refused(case.check(CheckedConsumer::X402Create, &bound(testnet), testnet, NOW)),
                P::ChainNotMainnet,
                "{address:?} on testnet"
            );
        }
        case.authorization.header.chain = stellar_agent_core::profile::caip2::Caip2::Testnet;
        assert_eq!(
            refused(case.check(
                CheckedConsumer::X402Create,
                &preimage(mainnet, NONCE, EXPIRATION_LEDGER, approved_invocation()),
                mainnet,
                NOW,
            )),
            P::ChainNotMainnet
        );
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn a_preimage_of_another_type_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let mainnet = network_id(MAINNET_PASSPHRASE);
        let other = HashIdPreimage::ContractId(HashIdPreimageContractId {
            network_id: Hash(mainnet),
            contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
                address: ScAddress::Contract(ContractId(Hash([0xc4; 32]))),
                salt: Uint256([0; 32]),
            }),
        });
        assert_eq!(
            refused(case.check(CheckedConsumer::X402Create, &other, mainnet, NOW)),
            P::BindingMismatch
        );
    }
}
