//! The expected arguments of an `add_context_rule` call, for the parity tests of
//! the CLI and the MCP server.
//!
//! The values are built from bytes and `stellar_xdr` types alone. Do not call the
//! wallet's own builders or encoders here: the expected value would then repeat
//! their errors.

#![allow(
    clippy::expect_used,
    reason = "fixed test-helper fixture constants cannot fail XDR construction"
)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use stellar_xdr::{
    AccountId, BytesM, ContractId, Hash, Limits, PublicKey, ScAddress, ScBytes, ScMap, ScString,
    ScSymbol, ScVal, ScVec, StringM, Uint256, VecM, WriteXdr as _,
};

/// The key of the delegated account signer.
pub const DELEGATED_ACCOUNT_BYTES: [u8; 32] = [0x11; 32];

/// The ID of the delegated contract signer, which is also the contract of
/// [`call_contract_context_spec`].
pub const DELEGATED_CONTRACT_BYTES: [u8; 32] = [0x22; 32];

/// The contract ID of the WebAuthn verifier.
pub const WEBAUTHN_VERIFIER_BYTES: [u8; 32] = [0x33; 32];

/// The name of the passkey in the credential store of the profile.
pub const WEBAUTHN_CREDENTIAL_NAME: &str = "fixture-passkey";

/// The credential ID of the passkey.
pub const WEBAUTHN_CREDENTIAL_ID: [u8; 16] = [0x66; 16];

/// The contract ID of the Ed25519 verifier.
pub const ED25519_VERIFIER_BYTES: [u8; 32] = [0x44; 32];

/// The key of the external Ed25519 signer.
pub const ED25519_PUBLIC_KEY_BYTES: [u8; 32] = [0x77; 32];

/// The name of the rule.
pub const RULE_NAME: &str = "mixed-signers";

/// The ledger at which the rule of [`expected_mixed_signer_install_args`]
/// expires.
pub const EXPIRY_LEDGER: u32 = 12345;

/// The WASM hash of [`create_contract_context_spec`].
pub const CREATE_CONTRACT_WASM_HASH: [u8; 32] = [0x88; 32];

/// What the rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureContext {
    /// Every call.
    Default,
    /// Calls of the contract with this ID.
    CallContract([u8; 32]),
    /// The creation of a contract from this WASM hash.
    CreateContract([u8; 32]),
}

/// Returns the passkey's key in the uncompressed SEC1 form.
///
/// Only the form is valid. The bytes are not a checked point on the curve, so no
/// signature verifies with this key.
#[must_use]
pub const fn webauthn_public_key_sec1() -> [u8; 65] {
    let mut key = [0x55_u8; 65];
    key[0] = 0x04;
    key
}

/// Returns the data of the WebAuthn signer: its public key, then its credential
/// ID.
#[must_use]
pub fn webauthn_pubkey_data() -> Vec<u8> {
    let mut out = Vec::with_capacity(65 + WEBAUTHN_CREDENTIAL_ID.len());
    out.extend_from_slice(&webauthn_public_key_sec1());
    out.extend_from_slice(&WEBAUTHN_CREDENTIAL_ID);
    out
}

/// Returns [`webauthn_public_key_sec1`] in unpadded base64url.
#[must_use]
pub fn webauthn_public_key_sec1_b64url() -> String {
    URL_SAFE_NO_PAD.encode(webauthn_public_key_sec1())
}

/// Returns [`WEBAUTHN_CREDENTIAL_ID`] in unpadded base64url.
#[must_use]
pub fn webauthn_credential_id_b64url() -> String {
    URL_SAFE_NO_PAD.encode(WEBAUTHN_CREDENTIAL_ID)
}

/// Returns [`DELEGATED_ACCOUNT_BYTES`] as a `G...` address.
#[must_use]
pub fn delegated_account_strkey() -> String {
    stellar_strkey::ed25519::PublicKey(DELEGATED_ACCOUNT_BYTES)
        .to_string()
        .as_str()
        .to_owned()
}

/// Returns [`DELEGATED_CONTRACT_BYTES`] as a `C...` address.
#[must_use]
pub fn delegated_contract_strkey() -> String {
    stellar_strkey::Contract(DELEGATED_CONTRACT_BYTES)
        .to_string()
        .as_str()
        .to_owned()
}

/// Returns [`WEBAUTHN_VERIFIER_BYTES`] as a `C...` address.
#[must_use]
pub fn webauthn_verifier_strkey() -> String {
    stellar_strkey::Contract(WEBAUTHN_VERIFIER_BYTES)
        .to_string()
        .as_str()
        .to_owned()
}

/// Returns [`ED25519_VERIFIER_BYTES`] as a `C...` address.
#[must_use]
pub fn ed25519_verifier_strkey() -> String {
    stellar_strkey::Contract(ED25519_VERIFIER_BYTES)
        .to_string()
        .as_str()
        .to_owned()
}

/// Returns [`ED25519_PUBLIC_KEY_BYTES`] in lowercase hex.
#[must_use]
pub fn ed25519_public_key_hex() -> String {
    crate::signed_envelope::hex(&ED25519_PUBLIC_KEY_BYTES)
}

/// Returns the context `call-contract:<C...>` as an operator writes it.
#[must_use]
pub fn call_contract_context_spec() -> String {
    format!("call-contract:{}", delegated_contract_strkey())
}

/// Returns the context `create-contract:<hash>` as an operator writes it.
#[must_use]
pub fn create_contract_context_spec() -> String {
    format!(
        "create-contract:{}",
        crate::signed_envelope::hex(&CREATE_CONTRACT_WASM_HASH)
    )
}

/// Returns the arguments of the rule for calls of [`DELEGATED_CONTRACT_BYTES`]
/// until [`EXPIRY_LEDGER`].
#[must_use]
pub fn expected_mixed_signer_install_args() -> Vec<ScVal> {
    expected_install_args_for(
        FixtureContext::CallContract(DELEGATED_CONTRACT_BYTES),
        Some(EXPIRY_LEDGER),
    )
}

/// Returns the arguments of the rule for `context`; without `valid_until`, it
/// does not expire.
///
/// The signers are the delegated account, the delegated contract, the passkey,
/// and the Ed25519 key, in this order. The rule has no policies.
///
/// # Panics
///
/// Panics if a value cannot be encoded.
#[must_use]
pub fn expected_install_args_for(context: FixtureContext, valid_until: Option<u32>) -> Vec<ScVal> {
    let context_arg = match context {
        FixtureContext::Default => ScVal::Vec(Some(ScVec(
            vec![ScVal::Symbol(
                ScSymbol::try_from("Default").expect("Default symbol"),
            )]
            .try_into()
            .expect("Default ScVec"),
        ))),
        FixtureContext::CallContract(contract_bytes) => ScVal::Vec(Some(ScVec(
            vec![
                ScVal::Symbol(ScSymbol::try_from("CallContract").expect("CallContract symbol")),
                ScVal::Address(ScAddress::Contract(ContractId(Hash(contract_bytes)))),
            ]
            .try_into()
            .expect("CallContract ScVec"),
        ))),
        FixtureContext::CreateContract(wasm_hash) => ScVal::Vec(Some(ScVec(
            vec![
                ScVal::Symbol(ScSymbol::try_from("CreateContract").expect("CreateContract symbol")),
                ScVal::Bytes(ScBytes(
                    BytesM::try_from(wasm_hash.to_vec()).expect("CreateContract hash BytesM"),
                )),
            ]
            .try_into()
            .expect("CreateContract ScVec"),
        ))),
    };

    let name_arg = ScVal::String(ScString(
        StringM::try_from(RULE_NAME.to_owned()).expect("rule name StringM"),
    ));

    let expiry_arg = match valid_until {
        Some(ledger) => ScVal::U32(ledger),
        None => ScVal::Void,
    };

    let delegated_symbol = || ScVal::Symbol(ScSymbol::try_from("Delegated").expect("Delegated"));
    let external_symbol = || ScVal::Symbol(ScSymbol::try_from("External").expect("External"));

    let signer_g = ScVal::Vec(Some(ScVec(
        vec![
            delegated_symbol(),
            ScVal::Address(ScAddress::Account(AccountId(
                PublicKey::PublicKeyTypeEd25519(Uint256(DELEGATED_ACCOUNT_BYTES)),
            ))),
        ]
        .try_into()
        .expect("delegated G signer ScVec"),
    )));

    let signer_c = ScVal::Vec(Some(ScVec(
        vec![
            delegated_symbol(),
            ScVal::Address(ScAddress::Contract(ContractId(Hash(
                DELEGATED_CONTRACT_BYTES,
            )))),
        ]
        .try_into()
        .expect("delegated C signer ScVec"),
    )));

    let signer_webauthn = ScVal::Vec(Some(ScVec(
        vec![
            external_symbol(),
            ScVal::Address(ScAddress::Contract(ContractId(Hash(
                WEBAUTHN_VERIFIER_BYTES,
            )))),
            ScVal::Bytes(ScBytes(
                BytesM::try_from(webauthn_pubkey_data()).expect("WebAuthn BytesM"),
            )),
        ]
        .try_into()
        .expect("WebAuthn signer ScVec"),
    )));

    let signer_ed25519 = ScVal::Vec(Some(ScVec(
        vec![
            external_symbol(),
            ScVal::Address(ScAddress::Contract(ContractId(Hash(
                ED25519_VERIFIER_BYTES,
            )))),
            ScVal::Bytes(ScBytes(
                BytesM::try_from(ED25519_PUBLIC_KEY_BYTES.to_vec()).expect("Ed25519 BytesM"),
            )),
        ]
        .try_into()
        .expect("Ed25519 signer ScVec"),
    )));

    let signers_arg = ScVal::Vec(Some(ScVec(
        vec![signer_g, signer_c, signer_webauthn, signer_ed25519]
            .try_into()
            .expect("signers list ScVec"),
    )));

    let policies_arg = ScVal::Map(Some(ScMap(VecM::default())));

    vec![context_arg, name_arg, expiry_arg, signers_arg, policies_arg]
}

/// Returns the XDR bytes of each argument.
///
/// # Panics
///
/// Panics if a value cannot be encoded.
#[must_use]
pub fn encode_scvals_xdr(args: &[ScVal]) -> Vec<Vec<u8>> {
    args.iter()
        .map(|arg| arg.to_xdr(Limits::none()).expect("ScVal XDR serialization"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_signer_fixture_shape_and_xdr_are_deterministic() {
        let args = expected_mixed_signer_install_args();
        assert_eq!(args.len(), 5);
        assert_eq!(args[2], ScVal::U32(EXPIRY_LEDGER));
        assert_eq!(webauthn_public_key_sec1().len(), 65);
        assert_eq!(webauthn_public_key_sec1()[0], 0x04);
        assert_eq!(webauthn_pubkey_data().len(), 81);
        assert_eq!(ed25519_public_key_hex(), "77".repeat(32));

        let xdr_a = encode_scvals_xdr(&args);
        let xdr_b = encode_scvals_xdr(&expected_mixed_signer_install_args());
        assert_eq!(xdr_a, xdr_b);
        assert!(xdr_a.iter().all(|buf| !buf.is_empty()));

        let no_expiry = expected_install_args_for(FixtureContext::Default, None);
        assert_eq!(no_expiry[2], ScVal::Void);
        let create_ctx = expected_install_args_for(
            FixtureContext::CreateContract(CREATE_CONTRACT_WASM_HASH),
            None,
        );
        assert_ne!(no_expiry[0], create_ctx[0]);
    }
}
