//! Checks the fee and the transaction data of a simulation answer, and decodes
//! its results.
//!
//! A contract transaction pays a base fee plus the resource fee that the
//! endpoint's simulation reports, and signs the sum as the most its source
//! account may pay. [`check_simulated_resources`] bounds each part with a
//! constant, so a dishonest endpoint can raise the sum to twice that constant at
//! most.
//!
//! Everything here decodes under the limits for untrusted input, so an answer
//! that declares more bytes than it sent, or nests too deeply, refuses.

use stellar_agent_core::protocol_consts::{
    MAX_DEPLOY_RESOURCE_FEE_STROOPS, MAX_RESOURCE_FEE_STROOPS,
};
use stellar_agent_xdr_limits::untrusted_decode_limits;
use stellar_rpc_client::{SimulateHostFunctionResult, SimulateTransactionResponse};
use stellar_xdr::{ReadXdr, SorobanTransactionData};

// The base fee and the resource fee each stay within one ceiling, so their sum
// fits the `u32` fee field.
const _: () = assert!(
    MAX_DEPLOY_RESOURCE_FEE_STROOPS >= MAX_RESOURCE_FEE_STROOPS
        && MAX_DEPLOY_RESOURCE_FEE_STROOPS.checked_mul(2).is_some()
);

/// The ceiling that applies to the base fee and to the resource fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeCeiling {
    /// A contract call: [`MAX_RESOURCE_FEE_STROOPS`].
    Call,
    /// An upload or a creation of a contract:
    /// [`MAX_DEPLOY_RESOURCE_FEE_STROOPS`].
    Deployment,
}

impl FeeCeiling {
    /// The ceiling in stroops.
    #[must_use]
    pub const fn stroops(self) -> u32 {
        match self {
            Self::Call => MAX_RESOURCE_FEE_STROOPS,
            Self::Deployment => MAX_DEPLOY_RESOURCE_FEE_STROOPS,
        }
    }
}

/// Why a simulation answer is refused.
///
/// The messages carry no text of the endpoint, except that `UndecodableData`
/// displays the decoder's own error.
#[derive(Debug, thiserror::Error)]
pub enum SimulatedResourcesError {
    /// The answer carries no minimum resource fee or no transaction data.
    #[error("the answer carries no minimum resource fee or no transaction data")]
    MissingFeeOrData,
    /// The minimum resource fee exceeds the ceiling.
    #[error("the minimum resource fee exceeds the wallet's ceiling of {} stroops", .0.stroops())]
    ResourceFeeAboveCeiling(FeeCeiling),
    /// The base fee exceeds the ceiling.
    #[error("the base fee exceeds the wallet's ceiling of {} stroops", .0.stroops())]
    BaseFeeAboveCeiling(FeeCeiling),
    /// The transaction data does not decode.
    #[error("transaction_data decode failed: {0}")]
    UndecodableData(Box<stellar_rpc_client::Error>),
    /// The transaction data embeds a resource fee outside zero to the minimum
    /// resource fee.
    #[error("the transaction data embeds a resource fee outside zero to the minimum resource fee")]
    EmbeddedFeeOutOfRange,
}

/// A simulation answer that passed [`check_simulated_resources`].
#[derive(Debug)]
#[non_exhaustive]
pub struct SimulatedResources {
    /// The minimum resource fee in stroops.
    pub resource_fee: u32,
    /// The base fee plus the resource fee in stroops.
    pub total_fee: u32,
    /// The transaction data the transaction carries. It embeds
    /// `resource_fee`, so the rest of `total_fee` is the base fee.
    pub transaction_data: SorobanTransactionData,
}

fn decode_untrusted<T: ReadXdr>(encoded: &str) -> Result<T, stellar_xdr::Error> {
    T::from_xdr_base64(encoded, untrusted_decode_limits(encoded.len()))
}

/// Decodes the results of `response` under the limits for untrusted input.
///
/// # Errors
///
/// `Xdr` when a return value or an authorization entry does not decode.
#[allow(
    clippy::result_large_err,
    reason = "the callers render the RPC client's own error type"
)]
pub fn decode_simulation_results(
    response: &SimulateTransactionResponse,
) -> Result<Vec<SimulateHostFunctionResult>, stellar_rpc_client::Error> {
    response
        .results
        .iter()
        .map(|result| {
            Ok(SimulateHostFunctionResult {
                auth: result
                    .auth
                    .iter()
                    .map(|entry| decode_untrusted(entry))
                    .collect::<Result<_, _>>()?,
                xdr: decode_untrusted(&result.xdr)?,
            })
        })
        .collect()
}

/// Decodes the transaction data of `response` under the limits for untrusted
/// input.
///
/// # Errors
///
/// [`SimulatedResourcesError::UndecodableData`] when the data does not decode.
pub fn decode_transaction_data(
    response: &SimulateTransactionResponse,
) -> Result<SorobanTransactionData, SimulatedResourcesError> {
    decode_untrusted(&response.transaction_data)
        .map_err(|error| SimulatedResourcesError::UndecodableData(Box::new(error.into())))
}

/// Checks the fee and the transaction data of `response`.
///
/// The caller must read the error field of `response` first; this function does
/// not.
///
/// The endpoint chooses the resource fee its data embeds, and the network
/// counts the rest of the envelope fee as the inclusion fee. The returned data
/// therefore embeds the minimum resource fee.
///
/// # Errors
///
/// - [`SimulatedResourcesError::MissingFeeOrData`] when the answer carries no
///   minimum resource fee or no transaction data.
/// - The error of [`decode_transaction_data`].
/// - [`SimulatedResourcesError::ResourceFeeAboveCeiling`] and
///   [`SimulatedResourcesError::BaseFeeAboveCeiling`] when a fee exceeds
///   `ceiling`.
/// - [`SimulatedResourcesError::EmbeddedFeeOutOfRange`] when the data embeds a
///   resource fee outside zero to the minimum resource fee.
pub fn check_simulated_resources(
    response: &SimulateTransactionResponse,
    base_fee: u32,
    ceiling: FeeCeiling,
) -> Result<SimulatedResources, SimulatedResourcesError> {
    if response.min_resource_fee == 0 || response.transaction_data.is_empty() {
        return Err(SimulatedResourcesError::MissingFeeOrData);
    }
    let mut transaction_data = decode_transaction_data(response)?;
    let resource_fee = u32::try_from(response.min_resource_fee)
        .ok()
        .filter(|fee| *fee <= ceiling.stroops())
        .ok_or(SimulatedResourcesError::ResourceFeeAboveCeiling(ceiling))?;
    if base_fee > ceiling.stroops() {
        return Err(SimulatedResourcesError::BaseFeeAboveCeiling(ceiling));
    }
    if !(0..=i64::from(resource_fee)).contains(&transaction_data.resource_fee) {
        return Err(SimulatedResourcesError::EmbeddedFeeOutOfRange);
    }
    transaction_data.resource_fee = i64::from(resource_fee);
    Ok(SimulatedResources {
        resource_fee,
        total_fee: base_fee + resource_fee,
        transaction_data,
    })
}

/// Fixtures above the limits for untrusted input.
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_helpers {
    #![allow(clippy::expect_used, reason = "fixture invariants")]

    use base64::Engine as _;
    use stellar_xdr::ScVal;

    /// A chain of 600 nested `ScVal::Vec` values.
    ///
    /// # Panics
    ///
    /// Panics if a vector refuses its one child.
    #[must_use]
    pub fn deep_value() -> ScVal {
        let mut value = ScVal::Void;
        for _ in 0..600 {
            value = ScVal::Vec(Some(vec![value].try_into().expect("one child")));
        }
        value
    }

    /// Runs `body` on a thread whose stack holds the recursion over a
    /// [`deep_value`].
    ///
    /// # Panics
    ///
    /// Panics if the thread does not start or `body` panics.
    pub fn on_decode_fixture_stack<T: Send + 'static>(
        body: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(body)
            .expect("fixture thread")
            .join()
            .expect("fixture body")
    }

    /// `prefix` and an `ScVal::Bytes` that declares 1 KiB and holds nothing.
    pub(super) fn truncated_bytes(mut prefix: Vec<u8>) -> String {
        prefix.extend([13_u32, 1 << 10].map(u32::to_be_bytes).concat());
        base64::engine::general_purpose::STANDARD.encode(prefix)
    }

    /// An authorization entry whose signature declares more bytes than the
    /// text holds.
    #[must_use]
    pub fn truncated_authorization() -> String {
        // Address credentials of a contract, up to their signature: the nonce
        // and the expiration ledger are zero.
        let mut credentials = [1_u32, 1].map(u32::to_be_bytes).concat();
        credentials.extend([3; 32]);
        credentials.extend([0; 12]);
        truncated_bytes(credentials)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        reason = "test-only; panics are acceptable in unit tests"
    )]

    use stellar_rpc_client::SimulateHostFunctionResultRaw;
    use stellar_xdr::{Limits, ScVal, WriteXdr};

    use super::test_helpers::{
        deep_value, on_decode_fixture_stack, truncated_authorization, truncated_bytes,
    };
    use super::*;
    use crate::cross_check::entry_with;

    /// An answer whose transaction data embeds `embedded`.
    fn answer(min_resource_fee: u64, embedded: i64) -> SimulateTransactionResponse {
        SimulateTransactionResponse {
            min_resource_fee,
            transaction_data: SorobanTransactionData {
                resource_fee: embedded,
                ..Default::default()
            }
            .to_xdr_base64(Limits::none())
            .unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn each_fee_passes_at_the_ceiling_and_refuses_one_stroop_above() {
        for (ceiling, limit) in [
            (FeeCeiling::Call, 10_000_000),
            (FeeCeiling::Deployment, 100_000_000),
        ] {
            for embedded in [0, i64::from(limit)] {
                let resources =
                    check_simulated_resources(&answer(u64::from(limit), embedded), limit, ceiling)
                        .unwrap();
                assert_eq!(resources.resource_fee, limit);
                assert_eq!(resources.total_fee, 2 * limit);
            }
            for fee in [
                u64::from(limit) + 1,
                u64::from(u32::MAX),
                u64::from(u32::MAX) + 1,
                u64::MAX,
            ] {
                assert!(
                    matches!(
                        check_simulated_resources(&answer(fee, 0), 100, ceiling),
                        Err(SimulatedResourcesError::ResourceFeeAboveCeiling(refused))
                            if refused == ceiling
                    ),
                    "{ceiling:?} {fee}"
                );
            }
            for base_fee in [limit + 1, u32::MAX] {
                assert!(
                    matches!(
                        check_simulated_resources(&answer(1000, 0), base_fee, ceiling),
                        Err(SimulatedResourcesError::BaseFeeAboveCeiling(refused))
                            if refused == ceiling
                    ),
                    "{ceiling:?} {base_fee}"
                );
            }
        }
    }

    /// An accepted embedded fee is raised to the minimum resource fee.
    #[test]
    fn the_embedded_fee_lies_in_zero_to_the_minimum() {
        for (embedded, accepted) in [
            (i64::MIN, false),
            (-1, false),
            (0, true),
            (900, true),
            (1000, true),
            (1001, false),
            (i64::MAX, false),
        ] {
            match check_simulated_resources(&answer(1000, embedded), 100, FeeCeiling::Call) {
                Ok(resources) => {
                    assert!(accepted, "{embedded}");
                    assert_eq!(resources.transaction_data.resource_fee, 1000, "{embedded}");
                    assert_eq!(resources.total_fee, 1100, "{embedded}");
                }
                Err(error) => assert!(
                    !accepted && matches!(error, SimulatedResourcesError::EmbeddedFeeOutOfRange),
                    "{embedded}: {error}"
                ),
            }
        }
    }

    #[test]
    fn an_answer_needs_a_fee_and_data() {
        let no_data = SimulateTransactionResponse {
            transaction_data: String::new(),
            ..answer(1000, 0)
        };
        for missing in [answer(0, 0), no_data] {
            assert!(matches!(
                check_simulated_resources(&missing, 100, FeeCeiling::Call),
                Err(SimulatedResourcesError::MissingFeeOrData)
            ));
        }
    }

    fn results_error(auth: Vec<String>, xdr: String) -> stellar_xdr::Error {
        let response = SimulateTransactionResponse {
            results: vec![SimulateHostFunctionResultRaw { auth, xdr }],
            ..Default::default()
        };
        match decode_simulation_results(&response).unwrap_err() {
            stellar_rpc_client::Error::Xdr(error) => error,
            other => panic!("{other}"),
        }
    }

    #[test]
    fn a_result_of_excess_depth_refuses_by_the_depth_limit() {
        on_decode_fixture_stack(|| {
            let error = results_error(vec![], deep_value().to_xdr_base64(Limits::none()).unwrap());
            assert_eq!(error, stellar_xdr::Error::DepthLimitExceeded);
        });
    }

    #[test]
    fn an_authorization_of_excess_depth_refuses_by_the_depth_limit() {
        on_decode_fixture_stack(|| {
            let entry = entry_with(7, 1000, deep_value(), 1);
            let error = results_error(
                vec![entry.to_xdr_base64(Limits::none()).unwrap()],
                ScVal::Void.to_xdr_base64(Limits::none()).unwrap(),
            );
            assert_eq!(error, stellar_xdr::Error::DepthLimitExceeded);
        });
    }

    #[test]
    fn a_length_beyond_the_text_of_a_result_refuses_by_the_length_limit() {
        let void = ScVal::Void.to_xdr_base64(Limits::none()).unwrap();
        for (auth, xdr) in [
            (vec![], truncated_bytes(vec![])),
            (vec![truncated_authorization()], void),
        ] {
            assert_eq!(
                results_error(auth, xdr),
                stellar_xdr::Error::LengthLimitExceeded
            );
        }
    }

    /// The length prefix of a truncated field refuses before its allocation.
    #[test]
    fn a_length_prefix_beyond_the_input_refuses_by_the_length_limit() {
        // Extension V0, one read-only footprint key, contract data, and the
        // address type of a contract.
        let mut truncated = [0_u32, 1, 6, 1].map(u32::to_be_bytes).concat();
        truncated.extend([3; 32]);
        let response = SimulateTransactionResponse {
            transaction_data: truncated_bytes(truncated),
            ..answer(1000, 0)
        };
        let error = check_simulated_resources(&response, 100, FeeCeiling::Call).unwrap_err();
        assert!(
            matches!(
                &error,
                SimulatedResourcesError::UndecodableData(error) if matches!(
                    **error,
                    stellar_rpc_client::Error::Xdr(stellar_xdr::Error::LengthLimitExceeded)
                )
            ),
            "{error}"
        );
    }
}
