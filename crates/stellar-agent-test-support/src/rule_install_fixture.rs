//! Independent `add_context_rule` install-argument fixture shared by CLI and
//! MCP production-builder parity tests.
//!
//! Available only when the `test-helpers` Cargo feature is enabled.
//!
//! All expected `ScVal` values are constructed directly from raw byte constants
//! and generated `stellar_xdr` types, without calling any production rule
//! builder, context parser, WebAuthn metadata validator, or signer encoder.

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

/// Raw Ed25519 public-key bytes for the fixture's delegated account signer `G`.
pub const DELEGATED_ACCOUNT_BYTES: [u8; 32] = [0x11; 32];

/// Raw contract bytes for the fixture's delegated contract signer `C` and
/// `call-contract:` target.
pub const DELEGATED_CONTRACT_BYTES: [u8; 32] = [0x22; 32];

/// Raw contract bytes for the fixture's WebAuthn verifier `W`.
pub const WEBAUTHN_VERIFIER_BYTES: [u8; 32] = [0x33; 32];

/// Credential name stored under the selected profile for the fixture's passkey.
pub const WEBAUTHN_CREDENTIAL_NAME: &str = "fixture-passkey";

/// Raw 16-byte WebAuthn credential identifier `I`.
pub const WEBAUTHN_CREDENTIAL_ID: [u8; 16] = [0x66; 16];

/// Raw contract bytes for the fixture's Ed25519 verifier `E`.
pub const ED25519_VERIFIER_BYTES: [u8; 32] = [0x44; 32];

/// Raw 32-byte Ed25519 public key `P`.
pub const ED25519_PUBLIC_KEY_BYTES: [u8; 32] = [0x77; 32];

/// Context rule name used across both surfaces.
pub const RULE_NAME: &str = "mixed-signers";

/// Ledger expiry used by the primary mixed-signer fixture.
pub const EXPIRY_LEDGER: u32 = 12345;

/// Raw 32-byte WASM hash used for `create-contract:` preservation checks.
pub const CREATE_CONTRACT_WASM_HASH: [u8; 32] = [0x88; 32];

/// Context selector for the independent install-argument oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureContext {
    /// `ContextRuleType::Default`
    Default,
    /// `ContextRuleType::CallContract(Address)`
    CallContract([u8; 32]),
    /// `ContextRuleType::CreateContract(BytesN<32>)`
    CreateContract([u8; 32]),
}

/// Returns the 65-byte uncompressed SEC1 key fixture `K = [0x04] || [0x55; 64]`.
///
/// The key intentionally validates SEC1 shape only, without curve membership.
#[must_use]
pub const fn webauthn_public_key_sec1() -> [u8; 65] {
    let mut key = [0x55_u8; 65];
    key[0] = 0x04;
    key
}

/// Returns the expected 81-byte WebAuthn `pubkey_data` payload `K || I`.
#[must_use]
pub fn webauthn_pubkey_data() -> Vec<u8> {
    let mut out = Vec::with_capacity(65 + WEBAUTHN_CREDENTIAL_ID.len());
    out.extend_from_slice(&webauthn_public_key_sec1());
    out.extend_from_slice(&WEBAUTHN_CREDENTIAL_ID);
    out
}

/// Returns the unpadded base64url encoding of `K`.
#[must_use]
pub fn webauthn_public_key_sec1_b64url() -> String {
    URL_SAFE_NO_PAD.encode(webauthn_public_key_sec1())
}

/// Returns the unpadded base64url encoding of `I`.
#[must_use]
pub fn webauthn_credential_id_b64url() -> String {
    URL_SAFE_NO_PAD.encode(WEBAUTHN_CREDENTIAL_ID)
}

/// Returns the G-strkey for [`DELEGATED_ACCOUNT_BYTES`].
#[must_use]
pub fn delegated_account_strkey() -> String {
    stellar_strkey::ed25519::PublicKey(DELEGATED_ACCOUNT_BYTES)
        .to_string()
        .as_str()
        .to_owned()
}

/// Returns the C-strkey for [`DELEGATED_CONTRACT_BYTES`].
#[must_use]
pub fn delegated_contract_strkey() -> String {
    stellar_strkey::Contract(DELEGATED_CONTRACT_BYTES)
        .to_string()
        .as_str()
        .to_owned()
}

/// Returns the C-strkey for [`WEBAUTHN_VERIFIER_BYTES`].
#[must_use]
pub fn webauthn_verifier_strkey() -> String {
    stellar_strkey::Contract(WEBAUTHN_VERIFIER_BYTES)
        .to_string()
        .as_str()
        .to_owned()
}

/// Returns the C-strkey for [`ED25519_VERIFIER_BYTES`].
#[must_use]
pub fn ed25519_verifier_strkey() -> String {
    stellar_strkey::Contract(ED25519_VERIFIER_BYTES)
        .to_string()
        .as_str()
        .to_owned()
}

/// Returns the lowercase 64-character hex encoding of [`ED25519_PUBLIC_KEY_BYTES`].
#[must_use]
pub fn ed25519_public_key_hex() -> String {
    crate::signed_envelope::hex(&ED25519_PUBLIC_KEY_BYTES)
}

/// Returns the textual `call-contract:<C>` context specification for [`DELEGATED_CONTRACT_BYTES`].
#[must_use]
pub fn call_contract_context_spec() -> String {
    format!("call-contract:{}", delegated_contract_strkey())
}

/// Returns the textual `create-contract:<64-hex>` context specification for
/// [`CREATE_CONTRACT_WASM_HASH`].
#[must_use]
pub fn create_contract_context_spec() -> String {
    format!(
        "create-contract:{}",
        crate::signed_envelope::hex(&CREATE_CONTRACT_WASM_HASH)
    )
}

/// Builds the independent five-argument `add_context_rule` ScVal vector for the
/// primary mixed-signer fixture (`call-contract:C`, name `"mixed-signers"`,
/// expiry `Some(12345)`, four signers `[G, C, W(K||I), E(P)]`, empty policies).
///
/// # Panics
///
/// Panics only if fixed XDR constants fail generated `TryFrom` conversions.
#[must_use]
pub fn expected_mixed_signer_install_args() -> Vec<ScVal> {
    expected_install_args_for(
        FixtureContext::CallContract(DELEGATED_CONTRACT_BYTES),
        Some(EXPIRY_LEDGER),
    )
}

/// Builds the independent five-argument `add_context_rule` ScVal vector for the
/// mixed-signer fixture with a caller-selected context variant and expiry.
///
/// # Panics
///
/// Panics only if fixed XDR constants fail generated `TryFrom` conversions.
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

/// Encodes each `ScVal` to raw XDR bytes using the generated `stellar_xdr`
/// serializer.
///
/// # Panics
///
/// Panics if XDR serialization fails.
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
