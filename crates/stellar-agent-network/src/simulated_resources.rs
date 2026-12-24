//! Checks the fee and the transaction data of a simulation answer.
//!
//! A contract transaction pays a base fee plus the resource fee that the
//! endpoint's simulation reports, and signs the sum as the most its source
//! account may pay. [`check_simulated_resources`] bounds both parts with a
//! constant, so the bound needs no honest endpoint.

use stellar_agent_core::protocol_consts::{
    MAX_DEPLOY_RESOURCE_FEE_STROOPS, MAX_RESOURCE_FEE_STROOPS,
};
use stellar_agent_xdr_limits::untrusted_decode_limits;
use stellar_rpc_client::SimulateTransactionResponse;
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

/// Why a simulation answer is refused. No variant carries text of the
/// endpoint.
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

/// Decodes the transaction data of `response` under the limits for untrusted
/// input.
///
/// # Errors
///
/// [`SimulatedResourcesError::UndecodableData`] when the data does not decode.
pub fn decode_transaction_data(
    response: &SimulateTransactionResponse,
) -> Result<SorobanTransactionData, SimulatedResourcesError> {
    let encoded = &response.transaction_data;
    SorobanTransactionData::from_xdr_base64(encoded, untrusted_decode_limits(encoded.len()))
        .map_err(|error| SimulatedResourcesError::UndecodableData(Box::new(error.into())))
}

/// Checks the fee and the transaction data of `response`, whose error field
/// the caller has read.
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

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test-only; panics are acceptable in unit tests"
    )]

    use base64::Engine as _;
    use stellar_xdr::{Limits, WriteXdr};

    use super::*;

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

    /// The length prefix of a truncated field refuses before its allocation.
    #[test]
    fn a_length_prefix_beyond_the_input_refuses_by_the_length_limit() {
        // Extension V0, one read-only footprint key, contract data, and the
        // address type of a contract.
        let mut truncated = [0_u32, 1, 6, 1].map(u32::to_be_bytes).concat();
        truncated.extend([3; 32]);
        // The key is `ScVal::Bytes` with a length of 256 MiB and no content.
        truncated.extend([13_u32, 256 << 20].map(u32::to_be_bytes).concat());
        let response = SimulateTransactionResponse {
            transaction_data: base64::engine::general_purpose::STANDARD.encode(truncated),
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
