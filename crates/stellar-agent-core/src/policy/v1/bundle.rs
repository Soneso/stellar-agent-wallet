//! Typed inner calls of a multicall bundle and the running totals of its
//! evaluation.

use crate::sc_address::scaddress_to_strkey;
use std::collections::{HashMap, HashSet};
use stellar_xdr::{InvokeContractArgs, ScAddress, ScVal};

use crate::policy::v1::criteria::state_store::StateKey;

/// One call of a multicall bundle, as [`decompose_bundle_calls`] classifies it.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum InnerOpDescriptor {
    /// A token transfer out of the wallet, with a nonnegative amount.
    TokenTransfer {
        /// Called token contract address (C-strkey).
        asset: String,
        /// Wallet address (account or contract strkey).
        from: String,
        /// Recipient address (account or contract strkey).
        to: String,
        /// Transfer amount in the token's smallest unit.
        amount: i128,
    },
    /// Any other call. The wallet cannot size what it moves.
    ///
    /// [`crate::policy::v1::PolicyEngineV1::evaluate_bundle`] refuses such a
    /// call under a rule whose limits could miss its value.
    Generic {
        /// Target strkey, or the name of an address variant without one.
        target: String,
        /// Function name. Bytes that are not UTF-8 are replaced.
        fn_name: String,
    },
}

/// Running totals of the inners that a bundle evaluation has already passed.
///
/// A stateful per-inner criterion adds them to the recorded usage, so the
/// inners of one bundle cannot each use the same headroom. The evaluation never
/// writes them to
/// [`crate::policy::v1::criteria::state_store::PolicyStateStore`], so a refused
/// bundle leaves the recorded usage unchanged.
#[derive(Debug, Default)]
pub struct BundleStateOverlay {
    per_key_accumulated_stroops: HashMap<StateKey, i128>,
    overflowed: HashSet<StateKey>,
}

impl BundleStateOverlay {
    /// Returns the total for `state_key`, or `0` when nothing was added.
    ///
    /// After an overflow the total is saturated. An amount check must use
    /// [`Self::checked_get`].
    #[must_use]
    pub(super) fn get(&self, state_key: &StateKey) -> i128 {
        self.per_key_accumulated_stroops
            .get(state_key)
            .copied()
            .unwrap_or(0)
    }

    /// Returns the exact total, or `None` when an addition overflowed. The
    /// caller must refuse on `None`.
    pub(super) fn checked_get(&self, state_key: &StateKey) -> Option<i128> {
        (!self.overflowed.contains(state_key)).then(|| self.get(state_key))
    }

    /// Adds an amount or a call count to the total for `state_key`.
    ///
    /// An overflow is remembered, because a later negative amount could bring
    /// the saturated total back into range.
    pub(super) fn accumulate(&mut self, state_key: StateKey, attempted_stroops: i128) {
        let entry = self
            .per_key_accumulated_stroops
            .entry(state_key.clone())
            .or_insert(0);
        if entry.checked_add(attempted_stroops).is_none() {
            self.overflowed.insert(state_key);
        }
        *entry = entry.saturating_add(attempted_stroops);
    }
}

/// The bundle that [`crate::policy::v1::EvalContext`] shows to a criterion.
///
/// `inners` holds the whole bundle, also while the engine evaluates one inner.
/// A per-inner criterion reads the current inner from
/// [`crate::policy::v1::EvalContext::value`].
#[derive(Debug)]
pub struct BundleView<'a> {
    /// All inner calls of the bundle.
    pub inners: &'a [InnerOpDescriptor],
    /// The totals of the inners evaluated so far.
    pub overlay: &'a BundleStateOverlay,
}

/// Classifies the calls of a bundle as transfers out of the wallet or as
/// generic calls.
///
/// A transfer is exactly `transfer(Address from, Address to, I128 amount)` on a
/// contract, with `from` equal to `wallet`, a recipient that has a strkey, and
/// a nonnegative amount. Every other shape is [`InnerOpDescriptor::Generic`],
/// also a transfer from another address: it needs that address's authorization,
/// so it is no outflow the wallet can size.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::bundle::{InnerOpDescriptor, decompose_bundle_calls};
/// use stellar_xdr::{ContractId, Hash, Int128Parts, InvokeContractArgs, ScAddress, ScVal};
/// let wallet = ScAddress::Contract(ContractId(Hash([0x44; 32])));
/// let call = InvokeContractArgs {
///     contract_address: ScAddress::Contract(ContractId(Hash([0x47; 32]))),
///     function_name: "transfer".try_into().unwrap(),
///     args: vec![ScVal::Address(wallet.clone()), ScVal::Address(wallet.clone()),
///         ScVal::I128(Int128Parts { hi: 0, lo: 30 })].try_into().unwrap(),
/// };
/// let descriptors = decompose_bundle_calls(&[call], &wallet);
/// assert!(matches!(descriptors[0], InnerOpDescriptor::TokenTransfer { amount: 30, .. }));
/// ```
#[must_use]
pub fn decompose_bundle_calls(
    calls: &[InvokeContractArgs],
    wallet: &ScAddress,
) -> Vec<InnerOpDescriptor> {
    calls
        .iter()
        .map(|call| {
            let target = scaddress_to_strkey(&call.contract_address)
                .unwrap_or_else(|error| error.variant.to_owned());
            if matches!(call.contract_address, ScAddress::Contract(_))
                && call.function_name.0.as_slice() == b"transfer"
                && let [ScVal::Address(from), ScVal::Address(to), ScVal::I128(parts)] =
                    call.args.as_slice()
                && from == wallet
                && let (Ok(from), Ok(to)) = (
                    scaddress_to_strkey(from),
                    crate::sc_address::scaddress_destination_strkey(to),
                )
            {
                let amount = (i128::from(parts.hi) << u64::BITS) | i128::from(parts.lo);
                if amount >= 0 {
                    return InnerOpDescriptor::TokenTransfer {
                        asset: target,
                        from,
                        to,
                        amount,
                    };
                }
            }
            InnerOpDescriptor::Generic {
                target,
                fn_name: String::from_utf8_lossy(call.function_name.0.as_slice()).into_owned(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use stellar_xdr::{AccountId, ContractId, Hash, Int128Parts, PublicKey, Uint256};

    use super::*;
    use crate::policy::v1::criteria::state_store::StateKey;

    fn contract(byte: u8) -> ScAddress {
        ScAddress::Contract(ContractId(Hash([byte; 32])))
    }

    fn account() -> ScAddress {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [0x48; 32],
        ))))
    }

    fn transfer(from: ScAddress, to: ScAddress) -> InvokeContractArgs {
        InvokeContractArgs {
            contract_address: contract(0x47),
            function_name: "transfer".try_into().unwrap(),
            args: vec![
                ScVal::Address(from),
                ScVal::Address(to),
                ScVal::I128(Int128Parts { hi: 0, lo: 30 }),
            ]
            .try_into()
            .unwrap(),
        }
    }

    #[test]
    fn a_transfer_from_the_wallet_is_a_token_transfer() {
        let wallet = contract(0x44);
        for to in [contract(0x48), account()] {
            let result = decompose_bundle_calls(&[transfer(wallet.clone(), to.clone())], &wallet);
            let InnerOpDescriptor::TokenTransfer {
                asset,
                from,
                to: recipient,
                amount,
            } = &result[0]
            else {
                panic!("wallet transfer must be valued");
            };
            assert_eq!(asset, &scaddress_to_strkey(&contract(0x47)).unwrap());
            assert_eq!(from, &scaddress_to_strkey(&wallet).unwrap());
            assert_eq!(recipient, &scaddress_to_strkey(&to).unwrap());
            assert_eq!(*amount, 30);
        }
        let mut wide = transfer(wallet.clone(), account());
        wide.args = vec![
            ScVal::Address(wallet.clone()),
            ScVal::Address(account()),
            ScVal::I128(Int128Parts { hi: 1, lo: 30 }),
        ]
        .try_into()
        .unwrap();
        assert!(matches!(
            decompose_bundle_calls(&[wide], &wallet)[0],
            InnerOpDescriptor::TokenTransfer { amount, .. } if amount == (1i128 << 64) | 30
        ));
    }

    #[test]
    fn muxed_destination_transfer_is_valued_in_full() {
        let wallet = account();
        let m = ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
            id: 7,
            ed25519: stellar_xdr::Uint256([1; 32]),
        });
        let calls = [
            transfer(wallet.clone(), m.clone()),
            transfer(
                wallet.clone(),
                ScAddress::LiquidityPool(stellar_xdr::PoolId(stellar_xdr::Hash([2; 32]))),
            ),
        ];
        let descriptors = decompose_bundle_calls(&calls, &wallet);
        assert!(
            matches!(&descriptors[0], InnerOpDescriptor::TokenTransfer { to, .. } if to == &m.to_string())
        );
        assert!(matches!(&descriptors[1], InnerOpDescriptor::Generic { .. }));
    }

    #[test]
    fn a_transfer_from_another_address_is_not_valued() {
        for from in [account(), contract(0x45)] {
            let result = decompose_bundle_calls(&[transfer(from, contract(0x48))], &contract(0x44));
            assert!(matches!(result[0], InnerOpDescriptor::Generic { .. }));
        }
    }

    #[test]
    fn a_transfer_on_an_account_address_is_not_a_token_transfer() {
        let wallet = contract(0x44);
        let mut call = transfer(wallet.clone(), contract(0x48));
        call.contract_address = account();
        let result = decompose_bundle_calls(&[call], &wallet);
        let InnerOpDescriptor::Generic { target, fn_name } = &result[0] else {
            panic!("a transfer on an account address must not be valued");
        };
        assert_eq!(target, &scaddress_to_strkey(&account()).unwrap());
        assert_eq!(fn_name, "transfer");
    }

    #[test]
    fn string_arguments_are_not_a_transfer() {
        let mut call = transfer(contract(0x44), account());
        let address = ScVal::String(stellar_xdr::ScString(
            scaddress_to_strkey(&account()).unwrap().try_into().unwrap(),
        ));
        call.args = vec![
            address.clone(),
            address,
            ScVal::I128(Int128Parts { hi: 0, lo: 30 }),
        ]
        .try_into()
        .unwrap();
        assert!(matches!(
            decompose_bundle_calls(&[call], &contract(0x44))[0],
            InnerOpDescriptor::Generic { .. }
        ));
    }

    #[test]
    fn a_negative_or_misshaped_transfer_is_not_valued() {
        let wallet = contract(0x44);
        let call = transfer(wallet.clone(), account());
        let args = call.args.to_vec();
        let cases = [
            vec![
                args[0].clone(),
                args[1].clone(),
                ScVal::I128(Int128Parts {
                    hi: -1,
                    lo: u64::MAX,
                }),
            ],
            args[..2].to_vec(),
            vec![
                args[0].clone(),
                args[1].clone(),
                args[2].clone(),
                ScVal::Void,
            ],
            vec![args[0].clone(), args[1].clone(), ScVal::I64(30)],
        ];
        for args in cases {
            let mut malformed = call.clone();
            malformed.args = args.try_into().unwrap();
            assert!(matches!(
                decompose_bundle_calls(&[malformed], &wallet)[0],
                InnerOpDescriptor::Generic { .. }
            ));
        }
        let mut call = call;
        call.function_name = "transfer_from".try_into().unwrap();
        assert!(matches!(
            decompose_bundle_calls(&[call], &wallet)[0],
            InnerOpDescriptor::Generic { .. }
        ));
        assert!(decompose_bundle_calls(&[], &wallet).is_empty());
    }

    #[test]
    fn overlay_get_returns_zero_for_unknown_key() {
        let overlay = BundleStateOverlay::default();
        let key = StateKey::new("alice", 1, "native", 3_600);
        assert_eq!(overlay.get(&key), 0);
    }

    #[test]
    fn overlay_accumulate_and_get_round_trips() {
        let mut overlay = BundleStateOverlay::default();
        let key = StateKey::new("alice", 1, "native", 86_400);
        overlay.accumulate(key.clone(), 500_000_000);
        overlay.accumulate(key.clone(), 300_000_000);
        assert_eq!(overlay.get(&key), 800_000_000);
    }

    #[test]
    fn overlay_accumulate_saturates_at_i128_max() {
        let mut overlay = BundleStateOverlay::default();
        let key = StateKey::new("alice", 1, "native", 3_600);
        overlay.accumulate(key.clone(), i128::MAX);
        overlay.accumulate(key.clone(), 1);
        assert_eq!(overlay.get(&key), i128::MAX, "must saturate, not overflow");
    }

    /// A value strictly greater than `i64::MAX` must accumulate exactly, with
    /// no narrowing clamp to `i64::MAX`: the overlay stores an on-chain
    /// `i128` token quantity directly.
    #[test]
    fn overlay_accumulate_and_get_round_trips_value_beyond_i64_max() {
        let mut overlay = BundleStateOverlay::default();
        let key = StateKey::new("alice", 1, "native", 3_600);
        let beyond_i64_max = i128::from(i64::MAX) + 1_000;
        overlay.accumulate(key.clone(), beyond_i64_max);
        assert_eq!(
            overlay.get(&key),
            beyond_i64_max,
            "amounts beyond i64::MAX must accumulate exactly, not clamp"
        );
    }

    #[test]
    fn overlay_separate_keys_do_not_share_state() {
        let mut overlay = BundleStateOverlay::default();
        let k1 = StateKey::new("alice", 1, "native", 3_600);
        let k2 = StateKey::new("alice", 1, "USDC:GISSUER", 3_600);
        overlay.accumulate(k1.clone(), 100);
        assert_eq!(overlay.get(&k2), 0);
    }
}
