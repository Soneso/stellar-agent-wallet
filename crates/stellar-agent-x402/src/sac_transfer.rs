//! Builds the token transfer that a payment authorizes.

use stellar_strkey::Strkey;
#[cfg(test)]
use stellar_xdr::ScVal;
use stellar_xdr::{ContractId, InvokeContractArgs, ScAddress};

use crate::X402Error;

const ASSET_ADDRESS_FORM: &str = "sac_contract must be a C-strkey";
const RECIPIENT_ADDRESS_FORM: &str = "pay_to must be a G-, C-, M-, or W-strkey";
const PAYER_ADDRESS_FORM: &str = "payer must be a G-strkey";

/// Parses a C-strkey. `detail` is the text of the refusal.
///
/// # Errors
///
/// Returns [`X402Error::InvalidAssetAddress`] for every other input.
pub(crate) fn parse_c_strkey(strkey: &str, detail: &str) -> Result<ContractId, X402Error> {
    match Strkey::from_string(strkey) {
        Ok(Strkey::Contract(c)) => Ok(ContractId(stellar_xdr::Hash(c.0))),
        _ => Err(X402Error::InvalidAssetAddress {
            detail: detail.to_owned(),
        }),
    }
}

/// Converts a G-, C-, M- or W-strkey to the address that receives the payment.
///
/// An M or W address keeps its mux id. The network accepts W only from protocol
/// 30 on; [`crate::exact::check_payee_protocol`] checks that.
///
/// # Errors
///
/// Returns [`X402Error::InvalidRecipientAddress`] for every other input.
pub(crate) fn strkey_to_recipient_sc_address(strkey: &str) -> Result<ScAddress, X402Error> {
    use stellar_xdr::{AccountId, ContractId, Hash, MuxedEd25519Account, PublicKey, Uint256};

    let parsed = Strkey::from_string(strkey).map_err(|_| X402Error::InvalidRecipientAddress {
        detail: RECIPIENT_ADDRESS_FORM.to_owned(),
    })?;
    match parsed {
        Strkey::PublicKeyEd25519(pk) => Ok(ScAddress::Account(AccountId(
            PublicKey::PublicKeyTypeEd25519(Uint256(pk.0)),
        ))),
        Strkey::Contract(c) => Ok(ScAddress::Contract(ContractId(Hash(c.0)))),
        Strkey::MuxedAccountEd25519(m) => Ok(ScAddress::MuxedAccount(MuxedEd25519Account {
            id: m.id,
            ed25519: Uint256(m.ed25519),
        })),
        Strkey::MuxedContract(m) => Ok(ScAddress::MuxedContract(stellar_xdr::MuxedContract {
            id: m.id,
            contract_id: ContractId(Hash(m.contract_id)),
        })),
        _ => Err(X402Error::InvalidRecipientAddress {
            detail: RECIPIENT_ADDRESS_FORM.to_owned(),
        }),
    }
}

/// Converts the payer's G-strkey to an address.
///
/// # Errors
///
/// Returns [`X402Error::InvalidPayerAddress`] for every other input.
pub(crate) fn g_strkey_to_account_address(g_strkey: &str) -> Result<ScAddress, X402Error> {
    use stellar_xdr::{AccountId, PublicKey, Uint256};
    match Strkey::from_string(g_strkey) {
        Ok(Strkey::PublicKeyEd25519(pk)) => Ok(ScAddress::Account(AccountId(
            PublicKey::PublicKeyTypeEd25519(Uint256(pk.0)),
        ))),
        _ => Err(X402Error::InvalidPayerAddress {
            detail: PAYER_ADDRESS_FORM.to_owned(),
        }),
    }
}

/// Builds the SEP-41 call `transfer(from, to, amount)` of a token contract.
///
/// `sac_contract` is a C-strkey, `from` the payer's G-strkey and `to` a G-, C-,
/// M- or W-strkey. `amount` counts the smallest units of the token and is not
/// checked here; [`crate::exact::validate_requirements`] refuses zero and
/// negative amounts.
///
/// # Errors
///
/// - [`X402Error::InvalidAssetAddress`], [`X402Error::InvalidPayerAddress`] or
///   [`X402Error::InvalidRecipientAddress`] for an address of another form
/// - [`X402Error::TransactionBuildFailed`] when the call does not encode
pub fn build_sac_transfer_invoke(
    sac_contract: &str,
    from: &str,
    to: &str,
    amount: i128,
) -> Result<InvokeContractArgs, X402Error> {
    let contract = match Strkey::from_string(sac_contract) {
        Ok(Strkey::PublicKeyEd25519(_)) => None,
        _ => Some(parse_c_strkey(sac_contract, ASSET_ADDRESS_FORM)?),
    };
    let from_sc = g_strkey_to_account_address(from)?;
    let to_sc = strkey_to_recipient_sc_address(to)?;
    // A G-strkey as the asset is reported only after the payer and the recipient.
    let contract = contract.ok_or_else(|| X402Error::InvalidAssetAddress {
        detail: ASSET_ADDRESS_FORM.to_owned(),
    })?;

    stellar_agent_network::sep41::build_sep41_transfer_invoke(contract, from_sc, to_sc, amount)
        .map_err(|error| X402Error::TransactionBuildFailed {
            detail: error.to_string(),
        })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn muxed_contract_vectors_preserve_id_and_contract() {
        let contract_id = [
            0x3f, 0x0c, 0x34, 0xbf, 0x93, 0xad, 0x0d, 0x99, 0x71, 0xd0, 0x4c, 0xcc, 0x90, 0xf7,
            0x05, 0x51, 0x1c, 0x83, 0x8a, 0xad, 0x97, 0x34, 0xa4, 0xa2, 0xfb, 0x0d, 0x7a, 0x03,
            0xfc, 0x7f, 0xe8, 0x9a,
        ];
        for (encoded, id) in [
            (
                "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAAAWWC",
                0,
            ),
            (
                "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAACWJY",
                1_u64 << 63,
            ),
        ] {
            let ScAddress::MuxedContract(actual) = strkey_to_recipient_sc_address(encoded).unwrap()
            else {
                panic!("muxed contract recipient");
            };
            assert_eq!(actual.id, id);
            assert_eq!(actual.contract_id.0.0, contract_id);
        }
    }

    #[test]
    fn muxed_contract_asset_and_payer_refuse() {
        let encoded = stellar_strkey::MuxedContract {
            contract_id: [3; 32],
            id: 7,
        }
        .to_string();
        assert!(matches!(
            parse_c_strkey(&encoded, ASSET_ADDRESS_FORM),
            Err(X402Error::InvalidAssetAddress { .. })
        ));
        assert!(matches!(
            g_strkey_to_account_address(&encoded),
            Err(X402Error::InvalidPayerAddress { .. })
        ));
    }

    // ── g_strkey_to_account_address ────────────────────────────────────────────

    #[test]
    fn g_strkey_to_account_address_g_strkey_ok() {
        let g = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let result = g_strkey_to_account_address(g);
        assert!(
            matches!(result, Ok(ScAddress::Account(_))),
            "G-strkey must convert to ScAddress::Account, got {result:?}"
        );
    }

    #[test]
    fn g_strkey_to_account_address_c_strkey_rejected() {
        let c = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        assert!(
            matches!(
                g_strkey_to_account_address(c),
                Err(X402Error::InvalidPayerAddress { .. })
            ),
            "C-strkey must be rejected as payer with InvalidPayerAddress"
        );
    }

    #[test]
    fn g_strkey_to_account_address_invalid_rejected() {
        assert!(
            matches!(
                g_strkey_to_account_address("not-a-strkey"),
                Err(X402Error::InvalidPayerAddress { .. })
            ),
            "malformed strkey must be rejected as payer with InvalidPayerAddress"
        );
    }

    // ── build_sac_transfer_invoke ──────────────────────────────────────────────

    #[test]
    fn build_sac_transfer_invoke_succeeds_with_valid_strkeys() {
        // G-strkey from all-zero 32-byte ed25519 public key (structurally valid).
        let sac = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        let from = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let to = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let result = build_sac_transfer_invoke(sac, from, to, 10_000_000);
        assert!(result.is_ok());
        let invoke = result.unwrap();
        // Verify function name is "transfer"
        assert_eq!(invoke.function_name.0.to_utf8_string_lossy(), "transfer");
        // Verify arg count: from, to, amount
        assert_eq!(invoke.args.len(), 3);
        // Third arg must be I128
        assert!(matches!(&invoke.args[2], ScVal::I128(_)));
    }

    #[test]
    fn build_sac_transfer_invoke_rejects_bad_asset_strkey() {
        let from = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let result = build_sac_transfer_invoke("not-a-strkey", from, from, 1);
        assert!(matches!(result, Err(X402Error::InvalidAssetAddress { .. })));
    }

    #[test]
    fn build_sac_transfer_invoke_rejects_c_strkey_as_payer() {
        // The `from` argument must be a G-strkey; C-strkeys are rejected.
        let sac = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        let to = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let result = build_sac_transfer_invoke(sac, sac, to, 1);
        assert!(
            matches!(result, Err(X402Error::InvalidPayerAddress { .. })),
            "C-strkey as payer must return InvalidPayerAddress, got {result:?}"
        );
    }

    #[test]
    fn build_sac_transfer_zero_amount() {
        let sac = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        let from = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let to = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let invoke = build_sac_transfer_invoke(sac, from, to, 0).unwrap();
        // The amount arg must encode as ScVal::I128 with value zero.
        assert!(
            matches!(
                &invoke.args[2],
                ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: 0 })
            ),
            "zero amount must encode as I128(0,0), got {:?}",
            invoke.args[2]
        );
    }

    #[test]
    fn build_sac_transfer_function_name_is_transfer() {
        let sac = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        let from = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let to = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let invoke = build_sac_transfer_invoke(sac, from, to, 1_i128).unwrap();
        assert_eq!(invoke.function_name.0.to_utf8_string_lossy(), "transfer");
    }

    #[test]
    fn build_sac_transfer_invoke_accepts_muxed_recipient() {
        // A muxed (M) recipient must be accepted and encoded as
        // ScAddress::MuxedAccount with the multiplexing id preserved.
        let sac = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        let from = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let muxed_to = stellar_strkey::ed25519::MuxedAccount {
            ed25519: [0u8; 32],
            id: 7,
        }
        .to_string();
        let invoke = build_sac_transfer_invoke(sac, from, &muxed_to, 1_i128).unwrap();
        assert!(
            matches!(&invoke.args[1], ScVal::Address(ScAddress::MuxedAccount(m)) if m.id == 7),
            "muxed recipient must encode as ScAddress::MuxedAccount with the id preserved"
        );
    }

    #[test]
    fn build_sac_transfer_invoke_rejects_malformed_recipient() {
        let sac = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        let from = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let result = build_sac_transfer_invoke(sac, from, "not-a-strkey", 1);
        assert!(
            matches!(result, Err(X402Error::InvalidRecipientAddress { .. })),
            "malformed recipient must surface as InvalidRecipientAddress, got {result:?}"
        );
    }
}
