//! Names of contract values for messages.

use stellar_xdr::ScVal;

/// Returns the XDR variant name of a value, such as `Map`.
///
/// A message about an unexpected value shows this name in place of the value.
/// The value is untrusted, can be large and can hold addresses.
#[must_use]
pub fn scval_variant_name(val: &ScVal) -> &'static str {
    val.name()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use stellar_xdr::{Int128Parts, ScSymbol, ScVal, UInt128Parts};

    use super::*;

    /// Asserts the exact discriminant name string for all 23 stable `ScVal`
    /// variants.
    #[test]
    fn scval_variant_name_exact_name_for_all_23_variants() {
        use stellar_xdr::{
            ContractExecutable, Duration, Int256Parts, ScAddress, ScBytes, ScContractInstance,
            ScError, ScErrorCode, ScMap, ScNonceKey, ScString, ScVec, TimePoint, UInt256Parts,
            Uint256,
        };

        assert_eq!(scval_variant_name(&ScVal::Bool(true)), "Bool");
        assert_eq!(scval_variant_name(&ScVal::Bool(false)), "Bool");
        assert_eq!(scval_variant_name(&ScVal::Void), "Void");
        assert_eq!(
            scval_variant_name(&ScVal::Error(ScError::Value(ScErrorCode::InvalidInput))),
            "Error"
        );
        assert_eq!(scval_variant_name(&ScVal::U32(0)), "U32");
        assert_eq!(scval_variant_name(&ScVal::I32(0)), "I32");
        assert_eq!(scval_variant_name(&ScVal::U64(0)), "U64");
        assert_eq!(scval_variant_name(&ScVal::I64(0)), "I64");
        assert_eq!(
            scval_variant_name(&ScVal::Timepoint(TimePoint(0))),
            "Timepoint"
        );
        assert_eq!(
            scval_variant_name(&ScVal::Duration(Duration(0))),
            "Duration"
        );
        assert_eq!(
            scval_variant_name(&ScVal::U128(UInt128Parts { hi: 0, lo: 0 })),
            "U128"
        );
        assert_eq!(
            scval_variant_name(&ScVal::I128(Int128Parts { hi: 0, lo: 0 })),
            "I128"
        );
        assert_eq!(
            scval_variant_name(&ScVal::U256(UInt256Parts {
                hi_hi: 0,
                hi_lo: 0,
                lo_hi: 0,
                lo_lo: 0,
            })),
            "U256"
        );
        assert_eq!(
            scval_variant_name(&ScVal::I256(Int256Parts {
                hi_hi: 0,
                hi_lo: 0,
                lo_hi: 0,
                lo_lo: 0,
            })),
            "I256"
        );
        assert_eq!(
            scval_variant_name(&ScVal::Bytes(ScBytes(vec![].try_into().unwrap()))),
            "Bytes"
        );
        assert_eq!(
            scval_variant_name(&ScVal::String(ScString("x".try_into().unwrap()))),
            "String"
        );
        assert_eq!(
            scval_variant_name(&ScVal::Symbol(ScSymbol("x".try_into().unwrap()))),
            "Symbol"
        );
        assert_eq!(scval_variant_name(&ScVal::Vec(None)), "Vec");
        assert_eq!(
            scval_variant_name(&ScVal::Vec(Some(ScVec(vec![].try_into().unwrap())))),
            "Vec"
        );
        assert_eq!(scval_variant_name(&ScVal::Map(None)), "Map");
        assert_eq!(
            scval_variant_name(&ScVal::Map(Some(ScMap(vec![].try_into().unwrap())))),
            "Map"
        );
        assert_eq!(
            scval_variant_name(&ScVal::Address(ScAddress::Account(stellar_xdr::AccountId(
                stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256([0u8; 32],))
            )))),
            "Address"
        );
        assert_eq!(
            scval_variant_name(&ScVal::LedgerKeyContractInstance),
            "LedgerKeyContractInstance"
        );
        assert_eq!(
            scval_variant_name(&ScVal::LedgerKeyNonce(ScNonceKey { nonce: 0 })),
            "LedgerKeyNonce"
        );
        assert_eq!(
            scval_variant_name(&ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::StellarAsset,
                storage: None,
            })),
            "ContractInstance"
        );
        // ExecutableTag (CAP-85 external-reference tag key).
        assert_eq!(
            scval_variant_name(&ScVal::ExecutableTag(ScString("tag".try_into().unwrap()))),
            "ExecutableTag"
        );
    }
}
