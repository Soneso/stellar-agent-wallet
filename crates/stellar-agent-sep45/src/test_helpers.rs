//! Challenge fixtures that the unit tests and `tests/sep45_adversarial.rs`
//! share.
//!
//! The signature payload is computed from the raw preimage fields and does not
//! call `stellar-agent-soroban-auth`, so a test compares the signing code with
//! an independent computation.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "test fixtures; the names state what they hold, and a failed assertion panics"
)]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
use stellar_agent_soroban_auth::{
    AuthCredentialsVersion, credentials_version, credentials_version_mut,
};
use stellar_xdr::{
    AccountId, ContractId, Hash, InvokeContractArgs, Limits, PublicKey as XdrPublicKey, ReadXdr,
    ScAddress, ScBytes, ScMap, ScMapEntry, ScString, ScSymbol, ScVal, ScVec,
    SorobanAddressCredentials, SorobanAuthorizationEntries, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, Uint256, VecM,
    WriteXdr,
};

use crate::client::Sep45Client;
use crate::entries::AuthorizationEntries;
use crate::ephemeral::{sign_authorization_entries, sign_challenge_for_test};
use crate::error::Sep45Error;

pub const WEB_AUTH_CONTRACT: &str = "CALI6JC3MSNDGFRP7Z2OKUEPREHOJRRXKMJEWQDEFZPFGXALA45RAUTH";
pub const CLIENT_ACCOUNT: &str = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";
pub const HOME_DOMAIN: &str = "example.com";
pub const WEB_AUTH_DOMAIN: &str = "auth.example.com";
pub const SERVER_SEED: [u8; 32] = [1u8; 32];
pub const CANONICAL_NONCE: &str = "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6";

/// The position of the client entry in a challenge of [`build_test_entries_xdr`].
pub const CLIENT_ENTRY_INDEX: usize = 1;

#[must_use]
pub fn server_signing_key_str(seed: &[u8; 32]) -> String {
    let key = SigningKey::from_bytes(seed).verifying_key().to_bytes();
    format!("{}", stellar_strkey::ed25519::PublicKey(key))
}

#[must_use]
pub fn wrap(form: AuthCredentialsVersion, creds: SorobanAddressCredentials) -> SorobanCredentials {
    match form {
        AuthCredentialsVersion::V1 => SorobanCredentials::Address(creds),
        AuthCredentialsVersion::V2 => SorobanCredentials::AddressV2(creds),
    }
}

#[must_use]
pub fn decode_entries(xdr_b64: &str) -> Vec<SorobanAuthorizationEntry> {
    SorobanAuthorizationEntries::from_xdr_base64(xdr_b64, Limits::none())
        .unwrap()
        .0
        .into_vec()
}

#[must_use]
pub fn encode_entries(entries: Vec<SorobanAuthorizationEntry>) -> String {
    SorobanAuthorizationEntries(entries.try_into().unwrap())
        .to_xdr_base64(Limits::none())
        .unwrap()
}

/// Validates a challenge against the constants of this module.
///
/// # Errors
///
/// The refusal of [`AuthorizationEntries::parse_and_validate`].
pub fn parse_challenge(
    xdr_b64: &str,
    expected_client_domain: Option<&str>,
) -> Result<AuthorizationEntries, Sep45Error> {
    AuthorizationEntries::parse_and_validate(
        xdr_b64,
        TESTNET_PASSPHRASE,
        WEB_AUTH_CONTRACT,
        HOME_DOMAIN,
        WEB_AUTH_DOMAIN,
        &server_signing_key_str(&SERVER_SEED),
        expected_client_domain,
        CLIENT_ACCOUNT,
    )
}

/// The SHA-256 of the preimage fields in their XDR order. The type 9 preimage
/// omits the address (CAP-71).
fn signature_payload(
    network_passphrase: &str,
    credentials: &SorobanCredentials,
    invocation: &SorobanAuthorizedInvocation,
) -> [u8; 32] {
    let (envelope_type, creds, address) = match credentials {
        SorobanCredentials::Address(creds) => (9i32, creds, Vec::new()),
        SorobanCredentials::AddressV2(creds) => {
            (10i32, creds, creds.address.to_xdr(Limits::none()).unwrap())
        }
        other => panic!("expected address credentials, got {other:?}"),
    };
    let mut hasher = Sha256::new();
    hasher.update(envelope_type.to_be_bytes());
    hasher.update(Sha256::digest(network_passphrase.as_bytes()));
    hasher.update(creds.nonce.to_be_bytes());
    hasher.update(creds.signature_expiration_ledger.to_be_bytes());
    hasher.update(address);
    hasher.update(invocation.to_xdr(Limits::none()).unwrap());
    hasher.finalize().into()
}

/// The credential value `Vec[Map{public_key, signature}]`.
fn signature_value(key: &VerifyingKey, signature: &Signature) -> ScVal {
    let field = |name: &str, bytes: &[u8]| ScMapEntry {
        key: ScVal::Symbol(name.try_into().unwrap()),
        val: ScVal::Bytes(ScBytes(bytes.to_vec().try_into().unwrap())),
    };
    let map = vec![
        field("public_key", key.as_bytes()),
        field("signature", &signature.to_bytes()),
    ];
    let map = ScVal::Map(Some(ScMap(map.try_into().unwrap())));
    ScVal::Vec(Some(ScVec(vec![map].try_into().unwrap())))
}

/// The signature value of `key` for an entry of these credentials.
#[must_use]
pub fn sign_entry(
    key: &SigningKey,
    network_passphrase: &str,
    credentials: &SorobanCredentials,
    invocation: &SorobanAuthorizedInvocation,
) -> ScVal {
    let payload = signature_payload(network_passphrase, credentials, invocation);
    signature_value(&key.verifying_key(), &key.sign(&payload))
}

/// Builds a minimal challenge as base64 `SorobanAuthorizationEntries` XDR.
///
/// The server entry receives a real ed25519 signature; the client entry
/// has a Void signature (not yet signed). `forms` holds the credential forms
/// of the server, client and client-domain entries.
#[allow(
    clippy::too_many_arguments,
    reason = "test helper; all args required to construct a full challenge fixture"
)]
#[must_use]
pub fn build_test_entries_xdr(
    web_auth_contract: &str,
    home_domain: &str,
    web_auth_domain: &str,
    server_signing_key_seed: &[u8; 32],
    client_account: &str,
    nonce_str: &str,
    network_passphrase: &str,
    with_client_domain: bool,
    client_domain_str: Option<&str>,
    client_domain_signing_key_seed: Option<&[u8; 32]>,
    client_domain_account_str: Option<&str>,
    forms: [AuthCredentialsVersion; 3],
) -> String {
    let [server_form, client_form, client_domain_form] = forms;

    let contract_bytes = stellar_strkey::Contract::from_string(web_auth_contract)
        .unwrap()
        .0;
    // ScAddress::Contract wraps a ContractId(Hash([u8; 32])).
    let contract_address = ScAddress::Contract(ContractId(Hash(contract_bytes)));

    let server_signing_key = SigningKey::from_bytes(server_signing_key_seed);
    let server_pubkey_bytes = server_signing_key.verifying_key().to_bytes();
    // to_string() on stellar_strkey types returns heapless::String<N>; use format! for std::String.
    let server_g_str = format!(
        "{}",
        stellar_strkey::ed25519::PublicKey(server_pubkey_bytes)
    );

    // Always use server key for web_auth_domain_account in this fixture.
    // The client_domain_account_str is only used when building the args map
    // if client_domain is present; see the map_entries push below.
    let web_auth_domain_account_str = server_g_str.clone();

    // Build args map ScVal.
    let mut map_entries = vec![
        ScMapEntry {
            key: ScVal::Symbol(ScSymbol("account".try_into().unwrap())),
            val: ScVal::String(ScString(client_account.try_into().unwrap())),
        },
        ScMapEntry {
            key: ScVal::Symbol(ScSymbol("home_domain".try_into().unwrap())),
            val: ScVal::String(ScString(home_domain.try_into().unwrap())),
        },
        ScMapEntry {
            key: ScVal::Symbol(ScSymbol("nonce".try_into().unwrap())),
            val: ScVal::String(ScString(nonce_str.try_into().unwrap())),
        },
        ScMapEntry {
            key: ScVal::Symbol(ScSymbol("web_auth_domain".try_into().unwrap())),
            val: ScVal::String(ScString(web_auth_domain.try_into().unwrap())),
        },
        ScMapEntry {
            key: ScVal::Symbol(ScSymbol("web_auth_domain_account".try_into().unwrap())),
            val: ScVal::String(ScString(
                web_auth_domain_account_str.as_str().try_into().unwrap(),
            )),
        },
    ];

    if let (Some(cd), Some(cda)) = (client_domain_str, client_domain_account_str) {
        map_entries.push(ScMapEntry {
            key: ScVal::Symbol(ScSymbol("client_domain".try_into().unwrap())),
            val: ScVal::String(ScString(cd.try_into().unwrap())),
        });
        map_entries.push(ScMapEntry {
            key: ScVal::Symbol(ScSymbol("client_domain_account".try_into().unwrap())),
            val: ScVal::String(ScString(cda.try_into().unwrap())),
        });
    }

    let args_scmap: VecM<ScMapEntry> = map_entries.try_into().unwrap();
    let args_val = ScVal::Map(Some(ScMap(args_scmap)));

    let fn_args = InvokeContractArgs {
        contract_address: contract_address.clone(),
        function_name: ScSymbol("web_auth_verify".try_into().unwrap()),
        args: vec![args_val].try_into().unwrap(),
    };

    let invocation = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(fn_args),
        sub_invocations: VecM::default(),
    };

    // Build server entry credentials with a real signature.
    let server_creds = SorobanAddressCredentials {
        address: ScAddress::Account(AccountId(XdrPublicKey::PublicKeyTypeEd25519(Uint256(
            server_pubkey_bytes,
        )))),
        nonce: 12345678,
        signature_expiration_ledger: 9_999_999,
        signature: ScVal::Void,
    };
    let signature = sign_entry(
        &server_signing_key,
        network_passphrase,
        &wrap(server_form, server_creds.clone()),
        &invocation,
    );
    let server_entry = SorobanAuthorizationEntry {
        credentials: wrap(
            server_form,
            SorobanAddressCredentials {
                signature,
                ..server_creds
            },
        ),
        root_invocation: invocation.clone(),
    };

    // Build client entry, unsigned (Void signature).
    let client_contract_bytes = stellar_strkey::Contract::from_string(client_account)
        .unwrap()
        .0;
    let client_address = ScAddress::Contract(ContractId(Hash(client_contract_bytes)));
    let client_creds = SorobanAddressCredentials {
        address: client_address,
        nonce: 87654321i64,
        signature_expiration_ledger: 0,
        signature: ScVal::Void,
    };
    let client_entry = SorobanAuthorizationEntry {
        credentials: wrap(client_form, client_creds),
        root_invocation: invocation.clone(),
    };

    let mut all_entries = vec![server_entry, client_entry];

    // Optionally add client domain entry.
    if with_client_domain
        && let (Some(_cda_str), Some(cda_seed)) =
            (client_domain_account_str, client_domain_signing_key_seed)
    {
        let cda_key = SigningKey::from_bytes(cda_seed);
        let cda_pubkey_bytes = cda_key.verifying_key().to_bytes();
        let cda_address = ScAddress::Account(AccountId(XdrPublicKey::PublicKeyTypeEd25519(
            Uint256(cda_pubkey_bytes),
        )));
        let cd_creds = SorobanAddressCredentials {
            address: cda_address,
            nonce: 11111111i64,
            signature_expiration_ledger: 0,
            signature: ScVal::Void,
        };
        let cd_entry = SorobanAuthorizationEntry {
            credentials: wrap(client_domain_form, cd_creds),
            root_invocation: invocation.clone(),
        };
        all_entries.push(cd_entry);
    }

    encode_entries(all_entries)
}

#[must_use]
pub fn canonical_challenge(forms: [AuthCredentialsVersion; 2]) -> String {
    let [server_form, client_form] = forms;
    build_test_entries_xdr(
        WEB_AUTH_CONTRACT,
        HOME_DOMAIN,
        WEB_AUTH_DOMAIN,
        &SERVER_SEED,
        CLIENT_ACCOUNT,
        CANONICAL_NONCE,
        TESTNET_PASSPHRASE,
        false,
        None,
        None,
        None,
        [server_form, client_form, AuthCredentialsVersion::V1],
    )
}

/// Signs `challenge`, parsed from `xdr_b64`, through both signing functions and
/// asserts for each answer:
///
/// - The client entry has `form`, the form the test asked the builder for.
/// - The signature verifies over the payload of the entry the server sent at
///   `client_index`, with `expiration` as its only change.
/// - The answer is the challenge with that expiration and signature, and with
///   no other byte changed.
pub fn assert_both_functions_sign_only_the_client_entry(
    xdr_b64: &str,
    challenge: &AuthorizationEntries,
    client_index: usize,
    form: AuthCredentialsVersion,
    expiration: u32,
) {
    let key = SigningKey::from_bytes(&[0xBB; 32]);
    let client = Sep45Client::new_for_unit_test(TESTNET_PASSPHRASE).unwrap();
    for answer in [
        sign_challenge_for_test(challenge, &key, &client, expiration).unwrap(),
        sign_authorization_entries(challenge, std::slice::from_ref(&key), &client, expiration)
            .unwrap(),
    ] {
        let mut expected = decode_entries(xdr_b64);
        let entry = &mut expected[client_index];
        let (_, creds) = credentials_version_mut(&mut entry.credentials).unwrap();
        creds.signature_expiration_ledger = expiration;
        let payload = signature_payload(
            TESTNET_PASSPHRASE,
            &entry.credentials,
            &entry.root_invocation,
        );

        let answered = decode_entries(&answer);
        let (version, creds) = credentials_version(&answered[client_index].credentials).unwrap();
        assert_eq!(version, form, "the client entry has the form of the test");
        let signature = signature_bytes(&creds.signature);
        key.verifying_key()
            .verify_strict(&payload, &signature)
            .expect("the signature verifies over the payload of the entry the server sent");

        let (_, creds) = credentials_version_mut(&mut entry.credentials).unwrap();
        creds.signature = signature_value(&key.verifying_key(), &signature);
        assert_eq!(
            answer,
            encode_entries(expected),
            "only the expiration and the signature of the client entry change"
        );
    }
}

/// The signature in a value of the [`signature_value`] shape.
fn signature_bytes(value: &ScVal) -> Signature {
    if let ScVal::Vec(Some(signatures)) = value
        && let [ScVal::Map(Some(map))] = signatures.as_slice()
        && let [_, signature] = map.as_slice()
        && let ScVal::Bytes(bytes) = &signature.val
    {
        return Signature::from_slice(bytes.0.as_slice()).unwrap();
    }
    panic!("expected one public_key and signature map, got {value:?}");
}
