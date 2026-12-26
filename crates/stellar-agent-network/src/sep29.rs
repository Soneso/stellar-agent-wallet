//! Refuses a payment without a memo when its destination account requires one
//! (SEP-29).
//!
//! An account requires a memo when its `config.memo_required` data entry equals
//! ASCII `1`.

use crate::cross_check::MemoObservation;
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::payment_accounts::PaymentAccount;

use crate::account::fetch_data_entry;
use crate::client::StellarRpcClient;

/// Reports whether the value of a `config.memo_required` entry requires a memo.
pub(crate) fn normalise_memo_required(value: &Option<Vec<u8>>) -> bool {
    matches!(value, Some(bytes) if bytes.as_slice() == b"1")
}

/// Checks whether `destination` requires a memo that the payment lacks.
///
/// A payment with a memo and a muxed `M...` destination return
/// [`MemoObservation::NotRead`] without a read. The returned observation lets a
/// commit witness compare its own answer to the same question.
///
/// `memo_present` must describe the memo that [`crate::memo::parse_memo_fields`]
/// returned and not the caller's fields, because an empty text is no memo.
///
/// An absent entry and an absent account both require no memo, so a caller that
/// needs the account must check that it exists.
///
/// # Errors
///
/// - [`WalletError::Validation`] with [`ValidationError::MemoRequired`] when
///   the account requires a memo.
/// - The read and decode errors of the endpoint. The payment then must not
///   proceed, because the requirement is unknown.
pub async fn check_memo_required(
    client: &StellarRpcClient,
    destination: &str,
    memo_present: bool,
) -> Result<MemoObservation, WalletError> {
    if memo_present {
        return Ok(MemoObservation::NotRead);
    }

    // The muxed ID, zero included, already tells the recipient whom to credit.
    // Memo bindings of a policy still apply to it.
    if PaymentAccount::parse(destination).is_ok_and(|account| account.muxed_id().is_some()) {
        return Ok(MemoObservation::NotRead);
    }

    let primary_value = fetch_data_entry(client, destination, "config.memo_required").await?;

    if normalise_memo_required(&primary_value) {
        return Err(WalletError::Validation(ValidationError::MemoRequired {
            destination: destination.to_owned(),
        }));
    }
    if let Some(ref bytes) = primary_value {
        // The endpoint chose these bytes, so the line carries only their
        // length.
        tracing::warn!(
            destination = %stellar_agent_core::observability::redact_strkey_first5_last5(destination),
            entry_kind = "data",
            value_len = bytes.len(),
            "sep29: config.memo_required entry exists with unexpected value (not b\"1\"); \
            treating as memo-not-required per SEP-29 spec"
        );
    }
    Ok(MemoObservation::Read(false))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use super::normalise_memo_required;
    use stellar_agent_core::error::{ErrorCategory, NetworkError, WalletError};

    /// `NetworkError::RpcDivergence` has the correct wire code.
    ///
    /// The code is `"network.rpc_divergence"`.
    #[test]
    fn rpc_divergence_code() {
        let e = WalletError::Network(NetworkError::RpcDivergence {
            context: "SEP-29 config.memo_required".to_owned(),
        });
        assert_eq!(e.code(), "network.rpc_divergence");
        assert_eq!(e.category(), ErrorCategory::Network);
        // The message is descriptive only — it must NOT impersonate a wire
        // code (the typed code above is the single code surface).
        assert!(
            !e.message().contains("simulation.divergence"),
            "RpcDivergence message must not embed a wire-code-like prefix; got: {}",
            e.message()
        );
        assert!(
            e.message()
                .contains("differs between primary and secondary RPC"),
            "RpcDivergence message must describe the divergence; got: {}",
            e.message()
        );
    }

    /// The warning for a `config.memo_required` entry with an unexpected
    /// value names the entry kind and the value length, and carries none of
    /// the bytes the endpoint returned.
    #[tokio::test(flavor = "current_thread")]
    async fn unexpected_value_warning_logs_length_and_kind_only() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};
        const DESTINATION: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let marker = b"endpoint-chosen-marker-bytes".to_vec();
        let pk = stellar_strkey::ed25519::PublicKey::from_string(DESTINATION).unwrap();
        let account = stellar_xdr::AccountId(stellar_xdr::PublicKey::PublicKeyTypeEd25519(
            stellar_xdr::Uint256(pk.0),
        ));
        let name: stellar_xdr::String64 =
            stellar_xdr::StringM::<64>::try_from(b"config.memo_required".to_vec())
                .unwrap()
                .into();
        let key = stellar_xdr::LedgerKey::Data(stellar_xdr::LedgerKeyData {
            account_id: account.clone(),
            data_name: name.clone(),
        });
        let data = stellar_xdr::LedgerEntryData::Data(stellar_xdr::DataEntry {
            account_id: account,
            data_name: name,
            data_value: marker.clone().try_into().unwrap(),
            ext: stellar_xdr::DataEntryExt::V0,
        });
        use stellar_xdr::WriteXdr;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "entries": [{
                        "key": key.to_xdr_base64(stellar_xdr::Limits::none()).unwrap(),
                        "xdr": data.to_xdr_base64(stellar_xdr::Limits::none()).unwrap(),
                        "lastModifiedLedgerSeq": 5,
                    }],
                    "latestLedger": 6,
                }),
            ))
            .mount(&server)
            .await;
        let client = crate::client::StellarRpcClient::new(&server.uri()).unwrap();
        let (outcome, logs) = crate::cross_check::log_capture::capture_logs(
            tracing::Level::WARN,
            super::check_memo_required(&client, DESTINATION, false),
        )
        .await;
        assert_eq!(
            outcome.unwrap(),
            crate::cross_check::MemoObservation::Read(false)
        );
        assert_eq!(logs.lines().count(), 1, "{logs}");
        assert!(logs.contains("entry_kind=\"data\""), "{logs}");
        assert!(
            logs.contains(&format!("value_len={}", marker.len())),
            "{logs}"
        );
        let shown = String::from_utf8(marker.clone()).unwrap();
        assert!(!logs.contains(&shown), "{logs}");
        assert!(!logs.contains(&format!("{:?}", marker)), "{logs}");
    }

    /// `normalise_memo_required` returns `true` only for `Some(b"1")`.
    #[test]
    fn normalise_memo_required_cases() {
        // ASCII "1" → required.
        assert!(normalise_memo_required(&Some(b"1".to_vec())));
        // Absent → not required.
        assert!(!normalise_memo_required(&None));
        // Any other value → not required.
        assert!(!normalise_memo_required(&Some(b"0".to_vec())));
        assert!(!normalise_memo_required(&Some(b"true".to_vec())));
        assert!(!normalise_memo_required(&Some(b"".to_vec())));
    }
}
