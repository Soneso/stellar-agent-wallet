//! Parses the four optional memo fields of a payment into one
//! [`stellar_xdr::Memo`].

use stellar_agent_core::envelope_decode::ClassicMemo;
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_xdr::{Hash, Memo, StringM};

/// Parses the memo fields as [`parse_memo_fields`] does, and returns the XDR
/// memo with the policy fact of the same memo.
///
/// Build both here, so that policy evaluates the memo that is signed.
///
/// # Errors
///
/// The refusals of [`parse_memo_fields`].
///
/// # Examples
///
/// ```
/// use stellar_agent_core::envelope_decode::ClassicMemo;
/// use stellar_agent_network::memo::parse_memo_with_fact;
///
/// let (_, fact) = parse_memo_with_fact(Some("hello"), None, None, None).unwrap();
/// assert_eq!(fact, ClassicMemo::Text("hello".to_owned()));
/// ```
pub fn parse_memo_with_fact(
    memo_text: Option<&str>,
    memo_id: Option<u64>,
    memo_hash_hex: Option<&str>,
    memo_return_hex: Option<&str>,
) -> Result<(Memo, ClassicMemo), WalletError> {
    let memo = parse_memo_fields(memo_text, memo_id, memo_hash_hex, memo_return_hex)?;
    let fact = match &memo {
        Memo::None => ClassicMemo::None,
        Memo::Text(_) => ClassicMemo::Text(memo_text.unwrap_or_default().to_owned()),
        Memo::Id(id) => ClassicMemo::Id(*id),
        Memo::Hash(hash) => ClassicMemo::Hash(hash.0),
        Memo::Return(hash) => ClassicMemo::Return(hash.0),
    };
    Ok((memo, fact))
}

/// Parses up to four optional memo fields into a single [`Memo`], or
/// [`Memo::None`] when no field is set.
///
/// An empty `memo_text` counts as omitted. Otherwise an empty memo would
/// satisfy the memo requirement that [`crate::sep29::check_memo_required`]
/// enforces.
///
/// # Errors
///
/// [`WalletError::Validation`] with:
///
/// - [`ValidationError::MemoMutuallyExclusive`] when more than one field is
///   set.
/// - [`ValidationError::MemoControlCharacter`] when `memo_text` holds a
///   control, line separator or format character, see
///   [`stellar_agent_core::amount::first_memo_control_character`]. Such a
///   character can disguise the text on an approval surface.
/// - [`ValidationError::MemoInvalidType`] when `memo_text` exceeds 28 bytes, or
///   a hash is not exactly 64 hex characters.
pub fn parse_memo_fields(
    memo_text: Option<&str>,
    memo_id: Option<u64>,
    memo_hash_hex: Option<&str>,
    memo_return_hex: Option<&str>,
) -> Result<Memo, WalletError> {
    let memo_text = memo_text.filter(|text| !text.is_empty());

    let set_count = [
        memo_text.is_some(),
        memo_id.is_some(),
        memo_hash_hex.is_some(),
        memo_return_hex.is_some(),
    ]
    .iter()
    .filter(|&&b| b)
    .count();

    if set_count > 1 {
        return Err(WalletError::Validation(
            ValidationError::MemoMutuallyExclusive,
        ));
    }

    if let Some(text) = memo_text {
        let bytes = text.as_bytes();
        if bytes.len() > stellar_agent_core::amount::MCP_MEMO_TEXT_MAX_BYTES {
            return Err(WalletError::Validation(ValidationError::MemoInvalidType {
                memo_type: format!("TEXT (length {} exceeds 28-byte maximum)", bytes.len()).into(),
            }));
        }
        if let Some(code_point) = stellar_agent_core::amount::first_memo_control_character(text) {
            return Err(WalletError::Validation(
                ValidationError::MemoControlCharacter { code_point },
            ));
        }
        let string_m: StringM<28> = bytes.to_vec().try_into().map_err(|_| {
            WalletError::Validation(ValidationError::MemoInvalidType {
                memo_type: "TEXT (XDR StringM<28> conversion failed)".into(),
            })
        })?;
        return Ok(Memo::Text(string_m));
    }

    if let Some(id) = memo_id {
        return Ok(Memo::Id(id));
    }

    if let Some(hex_str) = memo_hash_hex {
        let bytes = decode_32_hex_bytes(hex_str, "HASH")?;
        return Ok(Memo::Hash(Hash(bytes)));
    }

    if let Some(hex_str) = memo_return_hex {
        let bytes = decode_32_hex_bytes(hex_str, "RETURN")?;
        return Ok(Memo::Return(Hash(bytes)));
    }

    Ok(Memo::None)
}

/// Decodes a memo hash of exactly 64 hex characters.
fn decode_32_hex_bytes(hex_str: &str, memo_type: &str) -> Result<[u8; 32], WalletError> {
    // The refusal never echoes the input: a caller can pass a secret here by
    // mistake.
    stellar_agent_core::hex::decode_hex32(hex_str).map_err(|_| {
        WalletError::Validation(ValidationError::MemoInvalidType {
            memo_type: format!("{memo_type} (must be exactly 64 hex characters)").into(),
        })
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use serde_json::json;
    use stellar_agent_test_support::EchoIdResponder;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    use super::*;

    #[test]
    fn memo_seed_inputs_are_not_echoed() {
        use stellar_agent_test_support::rejected_value::{assert_no_marker, seed_marker};
        let marker = seed_marker();
        for args in [
            (Some(marker.as_str()), None, None),
            (None, Some(marker.as_str()), None),
            (None, None, Some(marker.as_str())),
        ] {
            let error =
                parse_memo_fields(args.0, None, args.1, args.2).expect_err("a seed is not a memo");
            assert_no_marker(&error, &marker);
            assert_eq!(error.code(), "validation.memo_invalid_type");
            let json =
                serde_json::to_string(&stellar_agent_core::envelope::Envelope::<()>::err(&error))
                    .unwrap();
            assert!(!json.contains(&marker));
        }
    }

    use crate::StellarRpcClient;
    use stellar_agent_test_support::xdr_fixtures::{data_entry_xdr, data_ledger_key_xdr};
    use stellar_xdr::{Limits, WriteXdr};

    const SEP29_TEST_ACCOUNT: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

    #[test]
    fn memo_none_when_all_none() {
        let m = parse_memo_fields(None, None, None, None).unwrap();
        assert!(matches!(m, Memo::None));
    }

    #[test]
    fn memo_text_empty_coerces_to_none_with_identical_xdr() {
        let empty = parse_memo_fields(Some(""), None, None, None).unwrap();
        let none = parse_memo_fields(None, None, None, None).unwrap();

        assert!(matches!(empty, Memo::None));
        assert_eq!(
            empty.to_xdr(Limits::none()).unwrap(),
            none.to_xdr(Limits::none()).unwrap()
        );
    }

    #[tokio::test]
    async fn memo_text_empty_does_not_satisfy_sep29_memo_present() {
        let mock_server = MockServer::start().await;
        let key_xdr = data_ledger_key_xdr(SEP29_TEST_ACCOUNT, "config.memo_required");
        let entry_xdr = data_entry_xdr(SEP29_TEST_ACCOUNT, "config.memo_required", b"1");
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(json!({
                "entries": [{
                    "key": key_xdr,
                    "xdr": entry_xdr,
                    "lastModifiedLedgerSeq": 12345
                }],
                "latestLedger": 99999
            })))
            .mount(&mock_server)
            .await;
        let client = StellarRpcClient::new(&mock_server.uri()).expect("mock URL must be valid");

        let empty = parse_memo_fields(Some(""), None, None, None).unwrap();
        let none = parse_memo_fields(None, None, None, None).unwrap();

        for memo in [empty, none] {
            let memo_present = !matches!(memo, Memo::None);
            assert!(!memo_present);

            let err = crate::sep29::check_memo_required(&client, SEP29_TEST_ACCOUNT, memo_present)
                .await
                .expect_err("memo-required account must reject absent memo");
            assert!(
                matches!(
                    err,
                    WalletError::Validation(ValidationError::MemoRequired { .. })
                ),
                "empty memo_text must fail the real SEP-29 memo-present gate as None: {err:?}"
            );
            assert_eq!(err.code(), "validation.memo_required");
        }
    }

    #[test]
    fn memo_text_valid() {
        let m = parse_memo_fields(Some("hello"), None, None, None).unwrap();
        assert!(matches!(m, Memo::Text(_)));
    }

    #[test]
    fn memo_text_exactly_28_bytes() {
        let s = "a".repeat(28);
        let m = parse_memo_fields(Some(&s), None, None, None).unwrap();
        assert!(matches!(m, Memo::Text(_)));
    }

    #[test]
    fn memo_text_29_bytes_fails() {
        let s = "a".repeat(29);
        let err = parse_memo_fields(Some(&s), None, None, None).unwrap_err();
        assert_eq!(err.code(), "validation.memo_invalid_type");
        assert!(
            err.to_string().contains("exceeds 28-byte maximum"),
            "expected length-limit error, got: {err}"
        );
    }

    #[test]
    fn memo_text_multibyte_at_28_byte_boundary() {
        let exactly_28_bytes = "É".repeat(14);
        assert_eq!(exactly_28_bytes.len(), 28);
        let m = parse_memo_fields(Some(&exactly_28_bytes), None, None, None).unwrap();
        assert!(matches!(m, Memo::Text(_)));

        let too_long = format!("{exactly_28_bytes}a");
        assert_eq!(too_long.len(), 29);
        let result = parse_memo_fields(Some(&too_long), None, None, None);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), "validation.memo_invalid_type");
    }

    #[test]
    fn memo_text_control_and_bidi_characters_refused() {
        for (c, code_point) in [
            ('\u{0}', "U+0000"),
            ('\u{1b}', "U+001B"),
            ('\r', "U+000D"),
            ('\u{7f}', "U+007F"),
            ('\u{85}', "U+0085"),
            ('\u{9b}', "U+009B"),
            ('\u{202A}', "U+202A"),
            ('\u{202E}', "U+202E"),
            ('\u{2066}', "U+2066"),
            ('\u{2069}', "U+2069"),
        ] {
            let text = format!("ab{c}cd");
            let err = parse_memo_fields(Some(&text), None, None, None)
                .expect_err("control character refused");
            assert_eq!(err.code(), "validation.memo_control_character", "{c:?}");
            assert!(err.message().contains(code_point), "{}", err.message());
        }
    }

    #[test]
    fn memo_text_ordinary_non_ascii_accepted() {
        for text in [
            "Zahlung f\u{fc}r M\u{e4}rz",
            "\u{4e2d}\u{6587}",
            "\u{a0}~",
            "\u{202F}\u{2065}",
        ] {
            let memo = parse_memo_fields(Some(text), None, None, None).unwrap();
            assert!(
                matches!(&memo, Memo::Text(bytes) if bytes.as_slice() == text.as_bytes()),
                "{memo:?}"
            );
        }
    }

    #[test]
    fn memo_id() {
        let m = parse_memo_fields(None, Some(42), None, None).unwrap();
        assert!(matches!(m, Memo::Id(42)));
    }

    #[test]
    fn memo_hash_valid() {
        let hex = "0011223344556677889900aabbccddeeff0011223344556677889900aabbccdd";
        let m = parse_memo_fields(None, None, Some(hex), None).unwrap();
        assert!(matches!(m, Memo::Hash(_)));
    }

    #[test]
    fn memo_return_valid() {
        let hex = "0011223344556677889900aabbccddeeff0011223344556677889900aabbccdd";
        let m = parse_memo_fields(None, None, None, Some(hex)).unwrap();
        assert!(matches!(m, Memo::Return(_)));
    }

    #[test]
    fn memo_hash_wrong_length_fails() {
        let result = parse_memo_fields(None, None, Some("0011"), None);
        assert!(result.is_err());
    }

    #[test]
    fn memo_hash_non_hex_fails() {
        let hex = "GG11223344556677889900aabbccddeeff0011223344556677889900aabbccdd";
        let result = parse_memo_fields(None, None, Some(hex), None);
        assert!(result.is_err());
    }

    #[test]
    fn memo_two_variants_fails_with_mutually_exclusive() {
        let result = parse_memo_fields(Some("hello"), Some(42), None, None);
        assert!(result.is_err());
        let code = result.unwrap_err().code().to_owned();
        assert_eq!(code, "validation.memo_mutually_exclusive");
    }

    #[test]
    fn memo_three_variants_fails() {
        let hex = "0011223344556677889900aabbccddeeff0011223344556677889900aabbccdd";
        let result = parse_memo_fields(Some("text"), Some(1), Some(hex), None);
        assert!(result.is_err());
    }

    #[test]
    fn parse_memo_fields_rejects_all_four_set() {
        let hex = "0011223344556677889900aabbccddeeff0011223344556677889900aabbccdd";
        let result = parse_memo_fields(Some("text"), Some(1), Some(hex), Some(hex));
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().code(),
            "validation.memo_mutually_exclusive"
        );
    }

    #[test]
    fn decode_32_hex_valid_round_trip() {
        let hex = "0011223344556677889900aabbccddeeff0011223344556677889900aabbccdd";
        let bytes = decode_32_hex_bytes(hex, "HASH").unwrap();
        assert_eq!(bytes[0], 0x00);
        assert_eq!(bytes[1], 0x11);
        assert_eq!(bytes[31], 0xdd);
    }

    #[test]
    fn decode_32_hex_uppercase_lowercase_byte_equality() {
        let lower = "0011223344556677889900aabbccddeeff0011223344556677889900aabbccdd";
        let upper = lower.to_ascii_uppercase();

        assert_eq!(
            decode_32_hex_bytes(lower, "HASH").unwrap(),
            decode_32_hex_bytes(&upper, "RETURN").unwrap()
        );
    }

    #[test]
    fn decode_32_hex_too_short_fails() {
        assert!(decode_32_hex_bytes("0011", "HASH").is_err());
    }

    #[test]
    fn decode_32_hex_too_long_fails() {
        let hex = "0".repeat(66);
        assert!(decode_32_hex_bytes(&hex, "HASH").is_err());
    }
    #[test]
    fn memo_builder_refuses_every_control_range() {
        for &(first, last) in stellar_agent_core::approval::fixtures::MEMO_CONTROL_RANGES {
            for point in first..=last {
                let c = char::from_u32(point).unwrap();
                let text = format!("a{c}b");
                let err = parse_memo_fields(Some(&text), None, None, None).unwrap_err();
                assert_eq!(
                    err.code(),
                    "validation.memo_control_character",
                    "U+{point:04X}"
                );
                let mut builder = crate::builder::ClassicOpBuilder::new(
                    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
                    1,
                    stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                    100,
                );
                let memo = stellar_xdr::Memo::Text(text.into_bytes().try_into().unwrap());
                assert_eq!(
                    builder.memo(&memo).err().unwrap().code(),
                    "validation.memo_control_character",
                    "U+{point:04X}"
                );
            }
        }
    }
}
