//! The error type of this crate.

use thiserror::Error;

use stellar_agent_core::error::WalletError;
use stellar_agent_sep43::Sep43Error;

/// Why a payment was refused or failed.
///
/// The messages carry no seed, no private key and no signature. Text of the
/// endpoint appears only after `stellar-agent-network` has scrubbed it.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum X402Error {
    /// The authorization of the payment was refused. The message names no
    /// details; they are in the `Debug` output, which is for the operator only.
    #[error("payment authorization refused")]
    CheckedAuthorization(#[from] stellar_agent_network::checked::CheckedAuthorizationError),
    /// The signing step refused the authorization of the payment. This error does
    /// not carry the reason.
    #[error("payment authorization refused")]
    ProtectedAuthorizationRefused,
    /// The payment requirements do not decode, or `maxTimeoutSeconds` is zero.
    #[error("invalid payment-required: {detail}")]
    InvalidPaymentRequired {
        /// The reason, without the refused value.
        detail: String,
    },

    /// The scheme is not `exact`.
    #[error("unsupported x402 scheme; only \"exact\" is supported")]
    UnsupportedScheme,

    /// The network is not one of the two x402 names of Stellar networks.
    #[error(
        "unsupported x402 network; accepted values are \"stellar:pubnet\" and \"stellar:testnet\""
    )]
    UnsupportedNetwork,

    /// The network of the requirements is not the network of the profile.
    ///
    /// Signing would produce an authorization for a network that the profile does
    /// not allow.
    #[error("the x402 network must match the profile passphrase")]
    NetworkPassphraseMismatch,

    /// Signing for mainnet was refused.
    ///
    /// Another party submits the signed payment, so no check at submission could
    /// stop it later. The testnet functions refuse a mainnet passphrase or a URL
    /// that looks like mainnet before any key access and any request. A mainnet
    /// refusal of the SEP-43 signer comes later and has this variant too.
    #[error("mainnet signing forbidden: {detail}")]
    MainnetSigningForbidden {
        /// The refusal text with the code `network.mainnet_write_forbidden`.
        detail: String,
    },

    /// The host could not load the payer's key from the keyring.
    ///
    /// The host raises this error; this crate does not. It is separate from
    /// [`X402Error::InvalidPaymentRequired`], because the request is not at fault.
    #[error("keyring load failed: {detail}")]
    KeyringLoadFailed {
        /// The reason, without a secret.
        detail: String,
    },

    /// The asset is not a C-strkey.
    #[error("invalid SAC asset address: {detail}")]
    InvalidAssetAddress {
        /// The accepted form.
        detail: String,
    },

    /// The recipient is not a G-, C-, M- or W-strkey.
    #[error("invalid recipient address: {detail}")]
    InvalidRecipientAddress {
        /// The accepted forms.
        detail: String,
    },

    /// The recipient is a W address, and the network does not support it yet.
    #[error(
        "a W (muxed contract) payee requires Stellar protocol 30 or later; the network reports protocol {protocol_version}"
    )]
    MuxedContractProtocolUnsupported {
        /// The protocol version that the endpoint reported.
        protocol_version: u32,
    },

    /// The payer is not a G-strkey.
    #[error("invalid payer address: {detail}")]
    InvalidPayerAddress {
        /// The accepted form.
        detail: String,
    },

    /// `extra.areFeesSponsored` is not the JSON boolean `true`.
    ///
    /// The payer signs only the transfer, so the facilitator must pay the fees.
    #[error(
        "x402 exact scheme requires extra.areFeesSponsored == true; \
         payment-required either omits the field or sets it to false"
    )]
    FeesNotSponsored,

    /// The amount is not an integer above zero that fits `i128`.
    #[error("amount conversion failed: {detail}")]
    AmountConversion {
        /// The accepted form.
        detail: String,
    },

    /// The signer gave no public key, or signing the authorization entry failed.
    ///
    /// Mainnet refusals and authorization refusals of the signer keep their own
    /// variants.
    #[error("auth-entry signing failed: {source}")]
    AuthEntrySignFailed {
        /// The error of the SEP-43 crate.
        source: Sep43Error,
    },

    /// The transaction to simulate did not encode, the simulation failed, or its
    /// answer broke a check.
    #[error("RPC simulate failed: {detail}")]
    RpcSimulateFailed {
        /// The failed step or check. It can hold scrubbed text of the endpoint.
        detail: String,
    },

    /// The settlement result of the server does not decode.
    #[error("receipt parse failed: {detail}")]
    ReceiptParseFailed {
        /// The reason, without the refused value.
        detail: String,
    },

    /// A transaction or its XDR could not be built.
    #[error("transaction build failed: {detail}")]
    TransactionBuildFailed {
        /// The failed step.
        detail: String,
    },

    /// A simulation returned authorization entries other than expected.
    ///
    /// Before signing, this stops an endpoint that asks the payer to authorize
    /// anything but the transfer that the wallet built. After signing, the answer
    /// must return the signed entry or none.
    #[error("unexpected auth entries in simulate response: {detail}")]
    UnexpectedAuthEntries {
        /// The failed check, without a value from the answer.
        detail: String,
    },

    /// The endpoint failed the identity check before the first simulation.
    ///
    /// The client could not be built, the endpoint could not be reached or
    /// identified, it serves another network, or it runs a protocol that an
    /// authorized payment does not support. Nothing was simulated or signed.
    #[error("RPC endpoint identity check failed: {0}")]
    EndpointIdentity(WalletError),

    /// The comparison with the second endpoint refused before anything was
    /// signed. A local check of the authorization entry or the network failed, the
    /// answers differ, or a required second endpoint is missing or gave no usable
    /// answer.
    #[error(transparent)]
    CrossCheck(WalletError),

    /// The caller's `before_transmit` refused, so the signed authorization was
    /// not sent.
    ///
    /// A host that refuses for its own reason should keep that reason and report
    /// its own code instead of this one.
    #[error("transmit gate refused: {detail}")]
    TransmitGateRefused {
        /// The reason, without a secret.
        detail: String,
    },

    /// The endpoint is not healthy and current, or the host clock cannot be read.
    ///
    /// This can happen before or after signing.
    #[error(transparent)]
    Readiness(WalletError),

    /// A deadline passed, or the host clock moved backwards.
    ///
    /// This can happen before or after signing. The wire code is the general
    /// refusal of an authorization.
    #[error("payment deadline elapsed")]
    Deadline,

    /// Too few ledgers remain before the signed authorization would expire.
    ///
    /// An authorized payment needs at least six and any other payment at least
    /// one, counted from the highest ledger observed. The wire code is the
    /// general refusal of an authorization.
    #[error("payment signature expiration does not leave the required send margin")]
    Margin,
}

impl X402Error {
    /// Returns the stable wire code.
    ///
    /// Refusals that every signing path shares keep their shared code instead of
    /// an `x402.*` code: mainnet refusals, authorization refusals, deadlines, and
    /// the wallet errors of the identity check, the second endpoint and the
    /// readiness check.
    #[must_use]
    pub fn wire_code(&self) -> &'static str {
        match self {
            X402Error::CheckedAuthorization(error) => match error {
                stellar_agent_network::checked::CheckedAuthorizationError::PolicyDenied(reason) => {
                    reason.wire_code()
                }
                stellar_agent_network::checked::CheckedAuthorizationError::FeatureDisabled => {
                    "network.mainnet_write_forbidden"
                }
                stellar_agent_network::checked::CheckedAuthorizationError::TotalEpoch(refusal) => {
                    refusal.code()
                }
                stellar_agent_network::checked::CheckedAuthorizationError::Accounting(refusal) => {
                    refusal.validation_error().code()
                }
                _ => "network.protected_authorization_refused",
            },
            X402Error::ProtectedAuthorizationRefused => "network.protected_authorization_refused",
            X402Error::InvalidPaymentRequired { .. } => "x402.invalid_payment_required",
            X402Error::UnsupportedScheme => "x402.unsupported_scheme",
            X402Error::UnsupportedNetwork => "x402.unsupported_network",
            X402Error::NetworkPassphraseMismatch => "x402.network_passphrase_mismatch",
            X402Error::MainnetSigningForbidden { .. } => "network.mainnet_write_forbidden",
            X402Error::InvalidAssetAddress { .. } => "x402.invalid_asset_address",
            X402Error::InvalidRecipientAddress { .. } => "x402.invalid_recipient_address",
            X402Error::MuxedContractProtocolUnsupported { .. } => {
                "x402.muxed_contract_protocol_unsupported"
            }
            X402Error::InvalidPayerAddress { .. } => "x402.invalid_payer_address",
            X402Error::FeesNotSponsored => "x402.fees_not_sponsored",
            X402Error::AmountConversion { .. } => "x402.amount_conversion",
            X402Error::AuthEntrySignFailed { .. } => "x402.auth_entry_sign_failed",
            X402Error::RpcSimulateFailed { .. } => "x402.rpc_simulate_failed",
            X402Error::ReceiptParseFailed { .. } => "x402.receipt_parse_failed",
            X402Error::TransactionBuildFailed { .. } => "x402.transaction_build_failed",
            X402Error::UnexpectedAuthEntries { .. } => "x402.unexpected_auth_entries",
            X402Error::KeyringLoadFailed { .. } => "x402.keyring_load_failed",
            X402Error::TransmitGateRefused { .. } => "x402.transmit_gate_refused",
            X402Error::EndpointIdentity(inner)
            | X402Error::CrossCheck(inner)
            | X402Error::Readiness(inner) => inner.code(),
            X402Error::Deadline | X402Error::Margin => "network.protected_authorization_refused",
        }
    }
}

impl From<Sep43Error> for X402Error {
    fn from(source: Sep43Error) -> Self {
        match source {
            Sep43Error::ProtectedAuthorizationRefused => Self::ProtectedAuthorizationRefused,
            Sep43Error::MainnetSigningForbidden { detail } => {
                Self::MainnetSigningForbidden { detail }
            }
            source => Self::AuthEntrySignFailed { source },
        }
    }
}

/// Test-only constructors for [`X402Error`] variants that tests need to
/// construct adversarially.
///
/// Gated behind `#[cfg(any(test, feature = "test-helpers"))]` so these
/// constructors are never compiled into production builds.
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_helpers {
    use super::X402Error;

    /// Constructs [`X402Error::InvalidPaymentRequired`] with the given detail.
    #[must_use]
    pub fn invalid_payment_required(detail: impl Into<String>) -> X402Error {
        X402Error::InvalidPaymentRequired {
            detail: detail.into(),
        }
    }

    /// Constructs [`X402Error::UnsupportedScheme`].
    #[must_use]
    pub fn unsupported_scheme() -> X402Error {
        X402Error::UnsupportedScheme
    }

    /// Constructs [`X402Error::UnsupportedNetwork`].
    #[must_use]
    pub fn unsupported_network() -> X402Error {
        X402Error::UnsupportedNetwork
    }

    /// Constructs [`X402Error::FeesNotSponsored`].
    #[must_use]
    pub fn fees_not_sponsored() -> X402Error {
        X402Error::FeesNotSponsored
    }

    /// Constructs [`X402Error::AmountConversion`] with the given detail.
    #[must_use]
    pub fn amount_conversion(detail: impl Into<String>) -> X402Error {
        X402Error::AmountConversion {
            detail: detail.into(),
        }
    }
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

    /// An accounting refusal of the payment resolver keeps its typed code.
    #[test]
    fn wire_code_keeps_accounting_refusals() {
        use stellar_agent_network::checked::{AccountingRefusal, CheckedAuthorizationError};
        for (refusal, code) in [
            (AccountingRefusal::Overflow, "policy.accounting_overflow"),
            (AccountingRefusal::Invalid, "policy.accounting_invalid"),
            (
                AccountingRefusal::ApprovalRequired,
                "policy.approval_required",
            ),
        ] {
            let error =
                X402Error::CheckedAuthorization(CheckedAuthorizationError::Accounting(refusal));
            assert_eq!(error.wire_code(), code);
        }
    }

    // Display of all variants must not expose secret material.
    // We verify the display format does not contain known-sensitive patterns.

    #[test]
    fn display_unsupported_scheme_does_not_contain_key_material() {
        let err = X402Error::UnsupportedScheme;
        let display = err.to_string();
        // The detail names the accepted scheme.
        assert!(!display.contains("bad"));
        assert!(display.contains("exact"));
        // Must not contain any S-strkey prefix pattern
        assert!(!display.starts_with('S'));
    }

    #[test]
    fn display_fees_not_sponsored() {
        let err = X402Error::FeesNotSponsored;
        let display = err.to_string();
        assert!(display.contains("areFeesSponsored"));
    }

    #[test]
    fn display_unsupported_network_names_accepted_networks() {
        let err = X402Error::UnsupportedNetwork;
        assert!(!err.to_string().contains("evm:1"));
    }

    #[test]
    fn display_network_passphrase_mismatch() {
        let err = X402Error::NetworkPassphraseMismatch;
        let display = err.to_string();
        assert_eq!(
            display,
            "the x402 network must match the profile passphrase"
        );
    }

    #[test]
    fn display_amount_conversion() {
        let err = X402Error::AmountConversion {
            detail: "overflow".to_owned(),
        };
        assert!(err.to_string().contains("overflow"));
    }

    #[test]
    fn a_mainnet_refusal_of_the_signer_carries_the_canonical_wire_code() {
        let err = X402Error::from(Sep43Error::MainnetSigningForbidden {
            detail: "signing is structurally refused on mainnet (network.mainnet_write_forbidden)"
                .to_owned(),
        });
        assert_eq!(err.wire_code(), "network.mainnet_write_forbidden");
        let d = err.to_string();
        assert!(d.contains("mainnet signing forbidden"));
        assert!(
            d.contains("network.mainnet_write_forbidden"),
            "message must carry the canonical wire code: {d}"
        );
    }

    #[test]
    fn display_invalid_payment_required() {
        let err = X402Error::InvalidPaymentRequired {
            detail: "bad base64".to_owned(),
        };
        let d = err.to_string();
        assert!(d.contains("invalid payment-required"));
        assert!(d.contains("bad base64"));
    }

    #[test]
    fn display_invalid_asset_address() {
        let err = X402Error::InvalidAssetAddress {
            detail: "not a C-strkey".to_owned(),
        };
        let d = err.to_string();
        assert!(d.contains("invalid SAC asset address"));
        assert!(d.contains("not a C-strkey"));
    }

    #[test]
    fn display_invalid_recipient_address() {
        let err = X402Error::InvalidRecipientAddress {
            detail: "not a G/C/M/W strkey".to_owned(),
        };
        let d = err.to_string();
        assert!(d.contains("invalid recipient address"));
        assert!(d.contains("not a G/C/M/W strkey"));
    }

    #[test]
    fn display_invalid_payer_address() {
        let err = X402Error::InvalidPayerAddress {
            detail: "not a G strkey".to_owned(),
        };
        let d = err.to_string();
        assert!(d.contains("invalid payer address"));
        assert!(d.contains("not a G strkey"));
    }

    #[test]
    fn display_rpc_simulate_failed() {
        let err = X402Error::RpcSimulateFailed {
            detail: "timeout".to_owned(),
        };
        let d = err.to_string();
        assert!(d.contains("RPC simulate failed"));
        assert!(d.contains("timeout"));
    }

    #[test]
    fn display_receipt_parse_failed() {
        let err = X402Error::ReceiptParseFailed {
            detail: "malformed json".to_owned(),
        };
        let d = err.to_string();
        assert!(d.contains("receipt parse failed"));
        assert!(d.contains("malformed json"));
    }

    #[test]
    fn display_transaction_build_failed() {
        let err = X402Error::TransactionBuildFailed {
            detail: "xdr overflow".to_owned(),
        };
        let d = err.to_string();
        assert!(d.contains("transaction build failed"));
        assert!(d.contains("xdr overflow"));
    }

    #[test]
    fn a_total_epoch_refusal_carries_its_own_wire_code() {
        use stellar_agent_network::checked::{CheckedAuthorizationError, TotalEpochRefusal};
        for (refusal, code) in [
            (
                TotalEpochRefusal::Unavailable {
                    detail: "pin unreadable".to_owned(),
                },
                "policy.total_epoch_unavailable",
            ),
            (TotalEpochRefusal::Stale, "policy.total_epoch_stale"),
            (TotalEpochRefusal::Retired, "policy.total_epoch_retired"),
        ] {
            let err =
                X402Error::CheckedAuthorization(CheckedAuthorizationError::TotalEpoch(refusal));
            assert_eq!(err.wire_code(), code);
        }
    }

    #[test]
    fn transmit_gate_refused_carries_its_own_wire_code() {
        let err = X402Error::TransmitGateRefused {
            detail: "audit row not written".to_owned(),
        };
        assert_eq!(err.wire_code(), "x402.transmit_gate_refused");
        let d = err.to_string();
        assert!(d.contains("transmit gate refused"));
        assert!(d.contains("audit row not written"));
    }

    #[test]
    fn cross_check_carries_the_wire_code_and_text_of_its_wallet_error() {
        use stellar_agent_core::cross_check::{WitnessEntry, WitnessField};
        use stellar_agent_core::error::{NetworkError, WitnessUnavailableReason};
        let cases = [
            WalletError::Network(NetworkError::WitnessDivergence {
                entry: WitnessEntry::SorobanSimulation,
                field: WitnessField::Expiration,
                sequence_delta: None,
            }),
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::InvalidAnswer {
                    authority: "https://oracle.example".to_owned(),
                },
            }),
            WalletError::Network(NetworkError::RpcCredentialRejected {
                url: "https://oracle.example".to_owned(),
                status: 401,
            }),
        ];
        for inner in cases {
            let code = inner.code();
            let text = inner.to_string();
            let err = X402Error::CrossCheck(inner);
            assert_eq!(err.wire_code(), code);
            assert_eq!(err.to_string(), text);
        }
    }

    #[test]
    fn endpoint_identity_carries_the_wire_code_of_its_wallet_error() {
        use stellar_agent_core::error::NetworkError;
        let cases = [
            (
                WalletError::Network(NetworkError::EndpointNetworkMismatch {
                    expected: "Test SDF Network ; September 2015".to_owned(),
                    server: stellar_agent_core::error::ReportedPassphrase::from_reported(
                        "Test SDF Future Network ; October 2022",
                    ),
                }),
                "network.endpoint_network_mismatch",
            ),
            (
                WalletError::Network(NetworkError::MainnetWriteForbidden),
                "network.mainnet_write_forbidden",
            ),
            (
                WalletError::Network(NetworkError::EndpointIdentityUnavailable {
                    url: "https://rpc.example.com".to_owned(),
                }),
                "network.endpoint_identity_unavailable",
            ),
        ];
        for (inner, code) in cases {
            let message = inner.to_string();
            let err = X402Error::EndpointIdentity(inner);
            assert_eq!(err.wire_code(), code);
            let display = err.to_string();
            assert!(
                display.starts_with("RPC endpoint identity check failed: "),
                "{display}"
            );
            assert!(display.ends_with(&message), "{display}");
        }
    }

    #[test]
    fn display_unexpected_auth_entries() {
        let err = X402Error::UnexpectedAuthEntries {
            detail: "two payer entries".to_owned(),
        };
        let d = err.to_string();
        assert!(d.contains("unexpected auth entries"));
        assert!(d.contains("two payer entries"));
    }

    #[cfg(feature = "test-helpers")]
    #[test]
    fn test_helpers_constructors_produce_expected_variants() {
        let e = test_helpers::fees_not_sponsored();
        assert!(matches!(e, X402Error::FeesNotSponsored));

        let e = test_helpers::unsupported_scheme();
        assert!(matches!(e, X402Error::UnsupportedScheme));

        let e = test_helpers::unsupported_network();
        assert!(matches!(e, X402Error::UnsupportedNetwork));
    }
    #[test]
    fn checked_authorization_errors_preserve_codes_without_preconditions() {
        use stellar_agent_network::checked::{
            CheckedAuthorizationError as A, CheckedPrecondition as P,
        };
        for precondition in [P::ApprovalTtlExceedsRule, P::NotOpen, P::WitnessRequired] {
            let error = X402Error::from(A::Refused(precondition));
            assert_eq!(error.wire_code(), "network.protected_authorization_refused");
            assert_eq!(error.to_string(), "payment authorization refused");
            assert!(!error.to_string().contains(precondition.label()));
        }
        let error = X402Error::from(A::PolicyDenied(Box::new(
            stellar_agent_core::policy::DenyReason::NoMatchingRule,
        )));
        assert_eq!(error.wire_code(), "policy.deny.no_matching_rule");
        assert_eq!(
            X402Error::from(A::FeatureDisabled).wire_code(),
            "network.mainnet_write_forbidden"
        );
        let error = X402Error::from(Sep43Error::ProtectedAuthorizationRefused);
        assert!(matches!(error, X402Error::ProtectedAuthorizationRefused));
        assert_eq!(error.wire_code(), "network.protected_authorization_refused");
        assert_eq!(error.to_string(), "payment authorization refused");
    }

    #[test]
    fn readiness_deadline_and_margin_variants_keep_typed_codes() {
        use stellar_agent_core::error::{NetworkError, WalletStateError};

        let not_ready =
            X402Error::Readiness(WalletError::Network(NetworkError::EndpointNotReady {
                reason: "endpoint reports an unhealthy status".to_owned(),
            }));
        assert_eq!(not_ready.wire_code(), "network.endpoint_not_ready");

        let clock = X402Error::Readiness(WalletError::WalletState(WalletStateError::ClockError {
            detail: "clock unavailable".to_owned(),
        }));
        assert_eq!(clock.wire_code(), "wallet.clock_error");

        let deadline = X402Error::Deadline;
        assert_eq!(
            deadline.wire_code(),
            "network.protected_authorization_refused"
        );
        assert_ne!(deadline.to_string(), X402Error::Margin.to_string());

        let margin = X402Error::Margin;
        assert_eq!(
            margin.wire_code(),
            "network.protected_authorization_refused"
        );
    }
}
