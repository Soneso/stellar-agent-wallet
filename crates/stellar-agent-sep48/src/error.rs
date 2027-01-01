//! The error type of previews and claim discovery.

use stellar_agent_core::error::{NetworkError, RPC_CREDENTIAL_REFUSED};
use thiserror::Error;

/// Why a preview or a list of claims could not be produced.
///
/// The text fields are displayed as they are. Callers must redact identifiers and
/// exclude secrets before constructing an error.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Sep48Error {
    /// The supplied contract address is not a valid C-strkey.
    #[error("invalid contract address: contract_id must be a C-strkey")]
    InvalidContractAddress,

    /// The code of the contract could not be read over RPC.
    ///
    /// It covers a request that failed otherwise than by a refused credential, a
    /// contract without Wasm, and code that does not match its hash.
    #[error("RPC fetch failed: {reason}")]
    RpcFetchFailure {
        /// What failed, with endpoint URLs redacted.
        reason: String,
    },

    /// The endpoint refused the RPC credential of a request.
    ///
    /// The text names the remedy and no endpoint; `source` holds the endpoint's
    /// authority and the HTTP status.
    #[error("{}", RPC_CREDENTIAL_REFUSED)]
    RpcCredentialRefused {
        /// The [`NetworkError::RpcCredentialRejected`] of the request.
        source: NetworkError,
    },

    /// The spec in the Wasm could not be parsed.
    #[error("WASM parse failed: {reason}")]
    WasmParseFailure {
        /// The error text of the parser.
        reason: String,
    },

    /// The Wasm has no `contractspecv0` section, or that section is empty.
    #[error("contract spec section missing from WASM (not a SEP-48 contract)")]
    SpecSectionMissing,

    /// The requested function was not found in the contract spec.
    #[error("function must name a function declared in the contract spec")]
    FunctionNotFound,

    /// The first contract call of the transaction could not be extracted.
    ///
    /// It covers an envelope that does not decode, a transaction without a contract
    /// call, and a first call with a bad target or function name. A later call is not
    /// tried then.
    #[error("InvokeHostFunction decode failed: {reason}")]
    InvokeDecodeFailed {
        /// What is missing or malformed.
        reason: String,
    },

    /// The renderer failed on an argument, or does not support its type.
    #[error("unsupported arg type at position {arg_index}: {type_hint}")]
    UnsupportedArgType {
        /// Position of the argument, counted from zero.
        arg_index: usize,
        /// The parameter type in the spec, and what went wrong.
        type_hint: String,
    },

    /// The call has more or fewer arguments than the spec declares.
    ///
    /// The spec does not describe such a call, so a preview would mislead.
    #[error(
        "argument count mismatch: expected {expected} (from spec), got {actual} (from invocation)"
    )]
    ArgCountMismatch {
        /// Number of parameters in the spec.
        expected: usize,
        /// Number of arguments in the call.
        actual: usize,
    },

    /// The spec declares two parameters of the invoked function under one name.
    ///
    /// A preview names each argument by its parameter, so one of the two
    /// arguments would be missing from it.
    #[error("the contract spec declares the parameter \"{parameter}\" more than once")]
    DuplicateParameterName {
        /// The repeated name, escaped and bounded, because the contract
        /// chooses it.
        parameter: String,
    },
}

impl Sep48Error {
    /// The wire code of a refused RPC credential, or `None` for every other
    /// error, which the calling tool reports under its own code.
    #[must_use]
    pub fn refused_credential_code(&self) -> Option<&'static str> {
        match self {
            Self::RpcCredentialRefused { source } => Some(source.code()),
            _ => None,
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
pub mod test_helpers {
    //! Test constructors for [`Sep48Error`] variants.
    //!
    //! Gated by `#[cfg(any(test, feature = "test-helpers"))]` so these
    //! constructors are never compiled into production binaries.

    use super::Sep48Error;

    /// Constructs a [`Sep48Error::InvalidContractAddress`] for tests.
    #[must_use]
    pub fn invalid_contract_address() -> Sep48Error {
        Sep48Error::InvalidContractAddress
    }

    /// Constructs a [`Sep48Error::RpcFetchFailure`] for tests.
    #[must_use]
    pub fn rpc_fetch_failure(reason: impl Into<String>) -> Sep48Error {
        Sep48Error::RpcFetchFailure {
            reason: reason.into(),
        }
    }

    /// Constructs a [`Sep48Error::WasmParseFailure`] for tests.
    #[must_use]
    pub fn wasm_parse_failure(reason: impl Into<String>) -> Sep48Error {
        Sep48Error::WasmParseFailure {
            reason: reason.into(),
        }
    }

    /// Constructs a [`Sep48Error::InvokeDecodeFailed`] for tests.
    #[must_use]
    pub fn invoke_decode_failed(reason: impl Into<String>) -> Sep48Error {
        Sep48Error::InvokeDecodeFailed {
            reason: reason.into(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "test-only")]
mod tests {
    use super::Sep48Error;
    use super::test_helpers;

    #[test]
    fn test_helpers_construct_correct_variants() {
        assert!(matches!(
            test_helpers::invalid_contract_address(),
            Sep48Error::InvalidContractAddress
        ));
        assert!(matches!(
            test_helpers::rpc_fetch_failure("rpc down"),
            Sep48Error::RpcFetchFailure { reason } if reason == "rpc down"
        ));
        assert!(matches!(
            test_helpers::wasm_parse_failure("bad wasm"),
            Sep48Error::WasmParseFailure { reason } if reason == "bad wasm"
        ));
        assert!(matches!(
            test_helpers::invoke_decode_failed("bad tx"),
            Sep48Error::InvokeDecodeFailed { reason } if reason == "bad tx"
        ));
    }

    #[test]
    fn error_display_messages_are_correct() {
        assert_eq!(
            Sep48Error::InvalidContractAddress.to_string(),
            "invalid contract address: contract_id must be a C-strkey"
        );

        let e = Sep48Error::ArgCountMismatch {
            expected: 2,
            actual: 3,
        };
        assert!(
            e.to_string().contains("expected 2"),
            "display must include expected count"
        );
        assert!(
            e.to_string().contains("got 3"),
            "display must include actual count"
        );

        let e = Sep48Error::UnsupportedArgType {
            arg_index: 1,
            type_hint: "Bool".to_owned(),
        };
        assert!(
            e.to_string().contains("position 1"),
            "display must include arg_index"
        );
        assert!(
            e.to_string().contains("Bool"),
            "display must include type_hint"
        );
    }
}
