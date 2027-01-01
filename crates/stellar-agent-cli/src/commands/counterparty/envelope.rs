//! Maps [`CounterpartyError`] to the wire codes of the `counterparty`
//! subcommands.

use stellar_agent_core::envelope::Envelope;
use stellar_agent_network::{CounterpartyError, CounterpartyKindParseError};

/// Builds the error envelope for a counterparty failure, under the codes that
/// the documentation of [`CounterpartyError`] lists.
///
/// [`Envelope::err_raw`] carries them because
/// [`stellar_agent_core::WalletError`] has no variant for them.
pub(in crate::commands) fn to_counterparty_envelope(err: &CounterpartyError) -> Envelope<()> {
    let code = match err {
        CounterpartyError::WriterLocked => "counterparty.writer_locked",
        CounterpartyError::CacheInvalid { .. } => "counterparty.cache_invalid",
        CounterpartyError::HmacMismatch => "counterparty.hmac_mismatch",
        CounterpartyError::FetchFailed { .. } => "counterparty.fetch_failed",
        CounterpartyError::TomlInvalid { .. } => "counterparty.toml_invalid",
        CounterpartyError::KindParseError(CounterpartyKindParseError::UnknownKind) => {
            "counterparty.kind_parse.unknown"
        }
        CounterpartyError::KindParseError(CounterpartyKindParseError::MissingField { .. }) => {
            "counterparty.kind_parse.missing_field"
        }
        CounterpartyError::KindParseError(CounterpartyKindParseError::InvalidValue { .. }) => {
            "counterparty.kind_parse.invalid_value"
        }
        CounterpartyError::HomeDomainInvalid { .. } => "counterparty.home_domain_invalid",
        CounterpartyError::KeyringUnavailable { .. } => "counterparty.keyring_unavailable",
        CounterpartyError::KeyMatchesOwnerPublicKey => "validation.key_matches_owner_public_key",
        CounterpartyError::InstallationKeyCoordinate => "validation.installation_key_coordinate",
        CounterpartyError::PolicyPinCoordinate => "validation.policy_pin_coordinate",
        CounterpartyError::Io { .. } => "counterparty.io",
        CounterpartyError::Internal(error) => error.code(),
        // `CounterpartyError` is `#[non_exhaustive]`. Give a new variant its
        // own arm: this code names no cause that a script could act on.
        _ => "counterparty.unknown",
    };
    Envelope::err_raw(code, err.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use super::*;

    #[test]
    fn counterparty_fetch_failed_wire_code() {
        let err = CounterpartyError::FetchFailed {
            transient: false,
            detail: "connection refused".to_owned(),
        };
        let env = to_counterparty_envelope(&err);
        assert!(!env.ok);
        let e = env.error.as_ref().unwrap();
        assert_eq!(e.code, "counterparty.fetch_failed");
        assert!(!e.message.is_empty());
    }

    #[test]
    fn counterparty_hmac_mismatch_wire_code() {
        let err = CounterpartyError::HmacMismatch;
        let env = to_counterparty_envelope(&err);
        assert_eq!(
            env.error.as_ref().unwrap().code,
            "counterparty.hmac_mismatch"
        );
    }

    #[test]
    fn counterparty_home_domain_invalid_wire_code() {
        let err = CounterpartyError::HomeDomainInvalid {
            detail: "contains IDN characters".to_owned(),
        };
        let env = to_counterparty_envelope(&err);
        assert!(!env.ok);
        assert_eq!(
            env.error.as_ref().unwrap().code,
            "counterparty.home_domain_invalid"
        );
    }

    #[test]
    fn counterparty_kind_parse_subvariant_wire_codes() {
        let cases = [
            (
                CounterpartyError::KindParseError(CounterpartyKindParseError::UnknownKind),
                "counterparty.kind_parse.unknown",
            ),
            (
                CounterpartyError::KindParseError(CounterpartyKindParseError::MissingField {
                    kind: "KNOWN_ISSUER".to_owned(),
                    field: "issuer".to_owned(),
                }),
                "counterparty.kind_parse.missing_field",
            ),
            (
                CounterpartyError::KindParseError(CounterpartyKindParseError::InvalidValue {
                    field: "kind".to_owned(),
                }),
                "counterparty.kind_parse.invalid_value",
            ),
        ];

        for (err, expected) in cases {
            let env = to_counterparty_envelope(&err);
            assert_eq!(env.error.as_ref().unwrap().code, expected);
        }
    }
}
