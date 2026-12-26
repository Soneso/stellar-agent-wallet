//! Builds the SEP-41 `transfer(from, to, amount)` call for the payment protocols.

use stellar_xdr::{ContractId, InvokeContractArgs, ScAddress, ScSymbol, ScVal, StringM, VecM};
use thiserror::Error;

/// The fixed parts of a SEP-41 transfer call do not fit their XDR types.
#[derive(Debug, Error)]
pub enum Sep41BuildError {
    /// The `transfer` symbol does not fit.
    #[error("SEP-41 transfer function symbol construction failed")]
    FunctionSymbol,

    /// The three arguments do not fit.
    #[error("SEP-41 transfer argument construction failed")]
    Arguments,
}

/// Builds the contract call `transfer(from, to, amount)`.
///
/// It checks nothing: a negative amount or an unsuitable address kind passes. The
/// caller validates contract, addresses, and amount by its protocol's rules.
///
/// # Errors
///
/// [`Sep41BuildError`] when the symbol or the arguments do not fit their XDR
/// types. The fixed symbol and the three arguments fit, so no input causes it.
pub fn build_sep41_transfer_invoke(
    contract: ContractId,
    from: ScAddress,
    to: ScAddress,
    amount: i128,
) -> Result<InvokeContractArgs, Sep41BuildError> {
    let args: VecM<ScVal> = vec![
        ScVal::Address(from),
        ScVal::Address(to),
        ScVal::from(amount),
    ]
    .try_into()
    .map_err(|_error| Sep41BuildError::Arguments)?;

    let function_name: StringM<32> = "transfer"
        .try_into()
        .map_err(|_error| Sep41BuildError::FunctionSymbol)?;

    Ok(InvokeContractArgs {
        contract_address: ScAddress::Contract(contract),
        function_name: ScSymbol(function_name),
        args,
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test-only assertions use unwrap for concise fixture setup"
    )]

    use super::*;
    use stellar_xdr::{AccountId, Hash, PublicKey, Uint256};

    #[test]
    fn builds_exact_transfer_shape() {
        let contract = ContractId(Hash([1; 32]));
        let from = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([2; 32]))));
        let to = ScAddress::Contract(ContractId(Hash([3; 32])));

        let invoke =
            build_sep41_transfer_invoke(contract.clone(), from.clone(), to.clone(), 42).unwrap();

        assert_eq!(invoke.contract_address, ScAddress::Contract(contract));
        assert_eq!(invoke.function_name.0.as_vec(), b"transfer");
        assert_eq!(invoke.args.len(), 3);
        assert_eq!(invoke.args.first(), Some(&ScVal::Address(from)));
        assert_eq!(invoke.args.get(1), Some(&ScVal::Address(to)));
        assert_eq!(invoke.args.get(2), Some(&ScVal::from(42_i128)));
    }
}
