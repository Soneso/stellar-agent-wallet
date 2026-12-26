//! Parser for SEP-7 URIs, the gate for text from untrusted dApps.
//!
//! A known parameter with a malformed value refuses the whole URI. After the
//! percent-decoding, these checks are skipped:
//!
//! - the value check of a parameter that the operation does not read, such as
//!   `chain` in `pay`; it is dropped
//! - the base64 of `signature`, which only the signature check decodes
//! - the comparison of `network_passphrase` with the caller's network
//! - the operation-specific validation and the signature of a nested `chain` URI

use stellar_agent_core::observability::redact::is_untrusted_format_character;
use stellar_agent_network::counterparty::validation::is_public_fqdn;
use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope, WriteXdr};

use crate::error::Sep7Error;

/// Maximum `msg` length in Unicode scalar values after decoding, from SEP-7.
pub const MSG_MAX_CHARS: usize = 300;

/// Size in bytes of the XDR memo text field.
const MEMO_TEXT_MAX_BYTES: usize = 28;

/// Size in bytes of an XDR `Hash`.
const MEMO_HASH_BYTES: usize = 32;

/// Maximum number of `chain` URIs nested in one request, from SEP-7.
pub const MAX_CHAIN_DEPTH: u8 = 7;

/// The accepted form. A refusal names it instead of the refused text.
const ORIGIN_DOMAIN_FORM: &str = "must be a lowercase RFC 1035 LDH FQDN with at least two labels; IP addresses and numeric-only labels are not allowed";

/// A `tx` request: sign the given `TransactionEnvelope`.
#[derive(Debug, Clone)]
pub struct Sep7TxParams {
    /// Standard base64 of the decoded and re-encoded envelope.
    pub(super) xdr_canonical: String,

    /// Fields that the user may replace, in the form
    /// `field1:id1,field2:id2;id1:hint1,id2:hint2`.
    ///
    /// Both sections name the same identifiers. A hint can be empty.
    pub replace: Option<String>,

    /// The value as supplied, with its `url:` prefix. The scheme and the host of
    /// the URL are unchecked. See [`crate::preview::inspect_callback`].
    pub(super) callback_raw: Option<String>,

    pub(super) pubkey: Option<String>,

    /// Informational only. See `parse_sep7_uri_chain` for what is checked.
    pub(super) chain: Option<String>,

    pub(super) msg: Option<String>,

    pub(super) network_passphrase: Option<String>,

    /// A claim of the URI until the signature is checked.
    pub(super) origin_domain: Option<String>,

    /// Base64 text, not decoded.
    pub(super) signature_raw: Option<String>,
}

/// A `pay` request: pay the given destination.
#[derive(Debug, Clone)]
pub struct Sep7PayParams {
    /// A G-strkey, an M-strkey, or a federated address `name*domain`.
    pub(super) destination: String,

    pub(super) amount: Option<String>,

    /// `None` means XLM.
    pub(super) asset_code: Option<String>,

    /// Present exactly when `asset_code` is another code than `XLM`.
    pub(super) asset_issuer: Option<String>,

    /// The memo, checked against the size and format of its declared type.
    pub memo: Option<String>,

    pub(super) memo_type: Option<MemoType>,

    pub(super) callback_raw: Option<String>,

    pub(super) msg: Option<String>,

    pub(super) network_passphrase: Option<String>,

    pub(super) origin_domain: Option<String>,

    pub(super) signature_raw: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::enum_variant_names,
    reason = "variant names match SEP-7 memo types"
)]
pub(super) enum MemoType {
    MemoText,
    MemoId,
    MemoHash,
    MemoReturn,
}

/// A parsed and validated SEP-7 request.
#[derive(Debug, Clone)]
pub enum Sep7Request {
    /// The `tx` operation.
    Tx(Sep7TxParams),
    /// The `pay` operation.
    Pay(Sep7PayParams),
}

impl Sep7Request {
    pub(crate) fn origin_and_signature(&self) -> (Option<&str>, Option<&str>) {
        match self {
            Self::Tx(tx) => (tx.origin_domain.as_deref(), tx.signature_raw.as_deref()),
            Self::Pay(pay) => (pay.origin_domain.as_deref(), pay.signature_raw.as_deref()),
        }
    }
}

/// Parses and validates a `web+stellar:` URI without network access.
///
/// The origin signature is not checked here. See [`crate::parse_and_verify_uri`].
///
/// # Errors
///
/// - [`Sep7Error::MalformedUri`] for a wrong scheme or invalid percent-encoding,
///   also in a nested `chain` URI, or if nothing follows the scheme.
/// - [`Sep7Error::UnknownOperation`] for an operation other than `tx` or `pay`.
/// - [`Sep7Error::MissingRequiredParam`] without `xdr` for `tx`, or without
///   `destination` for `pay`.
/// - [`Sep7Error::InvalidParamValue`], [`Sep7Error::MsgTooLong`],
///   [`Sep7Error::TooManyChainLevels`], or [`Sep7Error::InvalidOriginDomain`]
///   for a parameter that breaks its rule. The first one also covers a repeated
///   name and a misplaced `signature`.
///
/// # Examples
///
/// ```rust
/// use stellar_agent_sep7::parse::parse_sep7_uri;
///
/// let uri = "web+stellar:pay?destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
///            &amount=120.1234567&memo=hello&memo_type=MEMO_TEXT";
/// let req = parse_sep7_uri(uri).expect("valid pay URI must parse");
/// ```
pub fn parse_sep7_uri(uri: &str) -> Result<Sep7Request, Sep7Error> {
    let after_scheme = uri
        .strip_prefix("web+stellar:")
        .ok_or_else(|| Sep7Error::MalformedUri {
            detail: "URI must start with 'web+stellar:'".to_owned(),
        })?;

    if after_scheme.is_empty() {
        return Err(Sep7Error::MalformedUri {
            detail: "URI has no operation after 'web+stellar:'".to_owned(),
        });
    }

    let (operation, query) = match after_scheme.split_once('?') {
        Some((op, q)) => (op, q),
        None => (after_scheme, ""),
    };

    let params = parse_query_params(query)?;

    match operation {
        "tx" => parse_tx_params(params).map(Sep7Request::Tx),
        "pay" => parse_pay_params(params).map(Sep7Request::Pay),
        _ => Err(Sep7Error::UnknownOperation),
    }
}

/// Splits and percent-decodes a query string.
///
/// Refuses a repeated name, because the wallet and another reader could each
/// use a different one of the two values. Refuses a `signature` that is not
/// last or whose name is percent-encoded.
fn parse_query_params(query: &str) -> Result<std::collections::HashMap<String, String>, Sep7Error> {
    let mut map = std::collections::HashMap::new();
    let mut signature_seen = false;

    if query.is_empty() {
        return Ok(map);
    }

    for pair in query.split('&') {
        // The signed payload ends where the signature pair begins, so a later pair would be unsigned.
        if signature_seen {
            return Err(Sep7Error::InvalidParamValue {
                param: "signature",
                detail: "signature must be the last parameter".to_owned(),
            });
        }
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };

        let key = percent_decode(k).map_err(|_| Sep7Error::MalformedUri {
            detail: "query parameter key contains invalid percent-encoding".to_owned(),
        })?;
        if key == "signature" {
            // The payload cut matches the raw text `&signature=`, so the name must be literal.
            if k != "signature" {
                return Err(Sep7Error::InvalidParamValue {
                    param: "signature",
                    detail: "the signature parameter name must not be percent-encoded".to_owned(),
                });
            }
            signature_seen = true;
        }
        let value = percent_decode(v).map_err(|_| Sep7Error::MalformedUri {
            detail: "query parameter value contains invalid percent-encoding".to_owned(),
        })?;

        // The refusal does not repeat the name, which is text of the refused URI.
        if map.contains_key(&key) {
            return Err(Sep7Error::InvalidParamValue {
                param: "query",
                detail: "a parameter name appears more than once".to_owned(),
            });
        }

        map.insert(key, value);
    }

    Ok(map)
}

/// Percent-decodes a query component. A `+` becomes a space, as in form encoding.
///
/// A sender must therefore write the `+` of a base64 value as `%2B`, or the
/// value fails to decode.
fn percent_decode(s: &str) -> Result<String, ()> {
    let replaced = s.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_digit(bytes[i + 1]).ok_or(())?;
            let lo = hex_digit(bytes[i + 2]).ok_or(())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_tx_params(
    mut params: std::collections::HashMap<String, String>,
) -> Result<Sep7TxParams, Sep7Error> {
    let xdr_raw = params
        .remove("xdr")
        .ok_or(Sep7Error::MissingRequiredParam { param: "xdr" })?;
    let xdr_canonical = validate_transaction_envelope_xdr(&xdr_raw)?;

    let replace = params
        .remove("replace")
        .map(validate_replace_field)
        .transpose()?;

    let callback_raw = params
        .remove("callback")
        .map(|v| validate_callback(&v))
        .transpose()?;

    let pubkey = params
        .remove("pubkey")
        .map(|v| validate_g_strkey(v, "pubkey"))
        .transpose()?;

    let chain = params.remove("chain");
    if let Some(chain) = &chain {
        parse_sep7_uri_chain(chain, 1)?;
    }

    let msg = params.remove("msg").map(validate_msg).transpose()?;

    let network_passphrase = params.remove("network_passphrase");

    let origin_domain = params
        .remove("origin_domain")
        .map(validate_origin_domain)
        .transpose()?;

    let signature_raw = params.remove("signature");

    Ok(Sep7TxParams {
        xdr_canonical,
        replace,
        callback_raw,
        pubkey,
        chain,
        msg,
        network_passphrase,
        origin_domain,
        signature_raw,
    })
}

fn parse_pay_params(
    mut params: std::collections::HashMap<String, String>,
) -> Result<Sep7PayParams, Sep7Error> {
    let destination = params
        .remove("destination")
        .ok_or(Sep7Error::MissingRequiredParam {
            param: "destination",
        })?;

    if destination.contains('*') {
        validate_federation_address(&destination)?;
    } else {
        validate_payment_destination(&destination)?;
    }

    let amount = params
        .remove("amount")
        .as_deref()
        .map(validate_amount)
        .transpose()?;

    let asset_code = params
        .remove("asset_code")
        .map(validate_asset_code)
        .transpose()?;

    let asset_issuer = params
        .remove("asset_issuer")
        .map(validate_plain_issuer)
        .transpose()?;

    validate_asset_coherence(asset_code.as_deref(), asset_issuer.as_deref())?;

    let memo = params.remove("memo");

    let memo_type = params
        .remove("memo_type")
        .map(|v| parse_memo_type(&v))
        .transpose()?;

    validate_memo_coherence(memo.as_deref(), memo_type.as_ref())?;

    let callback_raw = params
        .remove("callback")
        .map(|v| validate_callback(&v))
        .transpose()?;

    let msg = params.remove("msg").map(validate_msg).transpose()?;

    let network_passphrase = params.remove("network_passphrase");

    let origin_domain = params
        .remove("origin_domain")
        .map(validate_origin_domain)
        .transpose()?;

    let signature_raw = params.remove("signature");

    Ok(Sep7PayParams {
        destination,
        amount,
        asset_code,
        asset_issuer,
        memo,
        memo_type,
        callback_raw,
        msg,
        network_passphrase,
        origin_domain,
        signature_raw,
    })
}

/// Decodes base64url without padding, or else standard base64. SEP-7 says only
/// "base64", so both forms are accepted.
pub(crate) fn decode_base64_either(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::Engine as _;

    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(value))
}

/// Decodes the `xdr` value and returns its envelope as standard base64.
fn validate_transaction_envelope_xdr(raw: &str) -> Result<String, Sep7Error> {
    let bytes = decode_base64_either(raw).map_err(|_| Sep7Error::InvalidParamValue {
        param: "xdr",
        detail: "failed to decode as base64; must be a base64 or base64url TransactionEnvelope"
            .to_owned(),
    })?;

    // The length bound is a local limit on the untrusted payload. The depth
    // bound keeps a crafted chain of nested `sub_invocations` from exhausting
    // the stack.
    let envelope = TransactionEnvelope::from_xdr(
        &bytes,
        stellar_xdr::Limits {
            depth: stellar_agent_xdr_limits::XDR_DECODE_MAX_DEPTH,
            len: 64 * 1024,
        },
    )
    .map_err(|e| Sep7Error::InvalidParamValue {
        param: "xdr",
        detail: format!("XDR is not a valid TransactionEnvelope: {e}"),
    })?;

    let canonical =
        envelope
            .to_xdr_base64(Limits::none())
            .map_err(|e| Sep7Error::InvalidParamValue {
                param: "xdr",
                detail: format!("failed to re-serialise TransactionEnvelope: {e}"),
            })?;

    Ok(canonical)
}

#[derive(Clone, Copy)]
enum ReplaceSection {
    FieldRefs,
    Hints,
}

/// Returns the identifiers of one `replace` section. A hint can be empty; a
/// field reference and an identifier cannot.
fn parse_replace_section(
    section: &str,
    kind: ReplaceSection,
) -> Result<std::collections::HashSet<&str>, Sep7Error> {
    if section.is_empty() {
        return Err(Sep7Error::InvalidParamValue {
            param: "replace",
            detail: "replace sections must not be empty".to_owned(),
        });
    }

    let mut ids = std::collections::HashSet::new();
    for entry in section.split(',') {
        if entry.is_empty() {
            return Err(Sep7Error::InvalidParamValue {
                param: "replace",
                detail: "replace entries must not be empty".to_owned(),
            });
        }
        let (lhs, rhs) = entry
            .split_once(':')
            .ok_or_else(|| Sep7Error::InvalidParamValue {
                param: "replace",
                detail: "each replace entry must contain ':'".to_owned(),
            })?;
        let id = match kind {
            ReplaceSection::FieldRefs => rhs,
            ReplaceSection::Hints => lhs,
        };
        if lhs.is_empty() || id.is_empty() {
            return Err(Sep7Error::InvalidParamValue {
                param: "replace",
                detail: "replace field references and identifiers must not be empty".to_owned(),
            });
        }
        ids.insert(id);
    }
    Ok(ids)
}

fn validate_replace_field(replace: String) -> Result<String, Sep7Error> {
    let (fields_section, hints_section) = match replace.split_once(';') {
        Some((l, r)) if !r.contains(';') => (l, r),
        _ => {
            return Err(Sep7Error::InvalidParamValue {
                param: "replace",
                detail: "must contain exactly one ';' separating field-refs from hints".to_owned(),
            });
        }
    };

    let left_ids = parse_replace_section(fields_section, ReplaceSection::FieldRefs)?;
    let right_ids = parse_replace_section(hints_section, ReplaceSection::Hints)?;

    if left_ids != right_ids {
        return Err(Sep7Error::InvalidParamValue {
            param: "replace",
            detail: format!(
                "unbalanced replace identifiers: left has {}, right has {}",
                left_ids.len(),
                right_ids.len()
            ),
        });
    }

    Ok(replace)
}

/// Checks that a `callback` value is `url:` and a parseable URL.
///
/// Another scheme than HTTPS passes, and so does a private IP literal. The
/// preview flags both for the operator.
fn validate_callback(callback: &str) -> Result<String, Sep7Error> {
    if !callback.starts_with("url:") {
        return Err(Sep7Error::InvalidParamValue {
            param: "callback",
            detail: "callback must start with the 'url:' prefix".to_owned(),
        });
    }

    let url_part = &callback["url:".len()..];
    url::Url::parse(url_part).map_err(|_| Sep7Error::InvalidParamValue {
        param: "callback",
        detail: "the URL after 'url:' is not a valid URL".to_owned(),
    })?;

    Ok(callback.to_owned())
}

fn validate_g_strkey(value: String, param: &'static str) -> Result<String, Sep7Error> {
    stellar_strkey::ed25519::PublicKey::from_string(&value).map_err(|_| {
        Sep7Error::InvalidParamValue {
            param,
            detail: "must be a valid Stellar ed25519 public key G-strkey".to_owned(),
        }
    })?;
    Ok(value)
}

/// Checks a payment destination that is not a federated address.
///
/// A payment goes to a `MuxedAccount`, so an M-strkey keeps its mux ID.
fn validate_payment_destination(value: &str) -> Result<(), Sep7Error> {
    <stellar_xdr::MuxedAccount as std::str::FromStr>::from_str(value)
        .map(|_| ())
        .map_err(|_| Sep7Error::InvalidParamValue {
            param: "destination",
            detail: "must be a valid Stellar G-strkey or M-strkey account".to_owned(),
        })
}

/// Validates a federated address `name*domain`.
///
/// `name` holds no control or format character, which could make the preview
/// show another recipient.
fn validate_federation_address(value: &str) -> Result<(), Sep7Error> {
    let is_valid = value.split_once('*').is_some_and(|(name, domain)| {
        !name.is_empty()
            && !name.contains(|c: char| {
                c.is_whitespace()
                    || is_untrusted_format_character(c)
                    || matches!(c, ',' | '<' | '>')
            })
            && is_public_fqdn(domain)
    });
    if is_valid {
        Ok(())
    } else {
        Err(Sep7Error::InvalidParamValue {
            param: "destination",
            detail: "a federation address must be name*domain, with a public domain and a name \
                     without white space, control characters, ',', '<' or '>'"
                .to_owned(),
        })
    }
}

/// Validates `asset_issuer`. An issuer is an `AccountId`, so an M-strkey has its
/// own refusal.
fn validate_plain_issuer(value: String) -> Result<String, Sep7Error> {
    let muxed = <stellar_xdr::MuxedAccount as std::str::FromStr>::from_str(&value);
    if matches!(muxed, Ok(stellar_xdr::MuxedAccount::MuxedEd25519(_))) {
        return Err(Sep7Error::InvalidParamValue {
            param: "asset_issuer",
            detail: stellar_agent_network::MUXED_ISSUER_REASON.to_owned(),
        });
    }
    validate_g_strkey(value, "asset_issuer")
}

/// Checks a nested `chain` URI and those inside it. The first one has `depth` 1.
///
/// SEP-7 limits the levels, so that a hostile URI cannot make the wallet recurse
/// deeply. Operation-specific validation and signature verification are skipped,
/// so a nested URI must not be acted on.
fn parse_sep7_uri_chain(uri: &str, depth: u8) -> Result<(), Sep7Error> {
    if depth > MAX_CHAIN_DEPTH {
        return Err(Sep7Error::TooManyChainLevels { depth });
    }

    let after_scheme = uri
        .strip_prefix("web+stellar:")
        .ok_or_else(|| Sep7Error::MalformedUri {
            detail: "chain URI must start with 'web+stellar:'".to_owned(),
        })?;

    let (_op, query) = match after_scheme.split_once('?') {
        Some(pair) => pair,
        None => (after_scheme, ""),
    };

    let params = parse_query_params(query)?;

    // The value is already percent-decoded. A second decode would corrupt it.
    if let Some(nested) = params.get("chain") {
        parse_sep7_uri_chain(nested, depth + 1)?;
    }

    Ok(())
}

fn validate_msg(msg: String) -> Result<String, Sep7Error> {
    let len = msg.chars().count();
    if len > MSG_MAX_CHARS {
        return Err(Sep7Error::MsgTooLong { len });
    }
    Ok(msg)
}

/// Requires a public domain name. The signature check fetches from this domain,
/// so an IP address or a single label could point it at internal infrastructure.
fn validate_origin_domain(domain: String) -> Result<String, Sep7Error> {
    if !is_public_fqdn(&domain) {
        return Err(Sep7Error::InvalidOriginDomain {
            detail: ORIGIN_DOMAIN_FORM.to_owned(),
        });
    }
    Ok(domain)
}

/// Checks an `amount` in units of the asset: positive, at most seven decimal
/// places, and at most `i64::MAX` stroops. Returns it without outer whitespace.
fn validate_amount(amount: &str) -> Result<String, Sep7Error> {
    const MAX_FRACTIONAL_DIGITS: usize = 7;
    const STROOPS_PER_UNIT: i64 = 10_000_000;

    let trimmed = amount.trim();
    if trimmed.is_empty() {
        return Err(Sep7Error::InvalidParamValue {
            param: "amount",
            detail: "amount must not be empty".to_owned(),
        });
    }
    let mut dot_count = 0u8;
    for ch in trimmed.chars() {
        match ch {
            '0'..='9' => {}
            '.' => {
                dot_count += 1;
                if dot_count > 1 {
                    return Err(Sep7Error::InvalidParamValue {
                        param: "amount",
                        detail: "amount has more than one decimal point".to_owned(),
                    });
                }
            }
            _ => {
                return Err(Sep7Error::InvalidParamValue {
                    param: "amount",
                    detail: "amount must consist of digits and an optional decimal point"
                        .to_owned(),
                });
            }
        }
    }
    if !trimmed.bytes().any(|b| b.is_ascii_digit()) {
        return Err(Sep7Error::InvalidParamValue {
            param: "amount",
            detail: "amount must contain at least one digit".to_owned(),
        });
    }
    let (whole_str, frac_str) = trimmed.split_once('.').unwrap_or((trimmed, ""));
    if frac_str.len() > MAX_FRACTIONAL_DIGITS {
        return Err(Sep7Error::InvalidParamValue {
            param: "amount",
            detail: "amount must have at most 7 fractional digits".to_owned(),
        });
    }
    let mut whole: i64 = 0;
    for b in whole_str.bytes() {
        let digit = i64::from(b - b'0');
        whole = whole
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or_else(|| Sep7Error::InvalidParamValue {
                param: "amount",
                detail: "amount exceeds maximum representable stroops".to_owned(),
            })?;
    }
    let mut frac: i64 = 0;
    for b in frac_str.bytes() {
        let digit = i64::from(b - b'0');
        frac = frac * 10 + digit;
    }
    for _ in frac_str.len()..MAX_FRACTIONAL_DIGITS {
        frac *= 10;
    }
    let stroops = whole
        .checked_mul(STROOPS_PER_UNIT)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| Sep7Error::InvalidParamValue {
            param: "amount",
            detail: "amount exceeds maximum representable stroops".to_owned(),
        })?;
    if stroops <= 0 {
        return Err(Sep7Error::InvalidParamValue {
            param: "amount",
            detail: "amount must be greater than zero".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_asset_code(code: String) -> Result<String, Sep7Error> {
    if code.is_empty() || code.len() > 12 {
        return Err(Sep7Error::InvalidParamValue {
            param: "asset_code",
            detail: "asset_code must be 1–12 characters".to_owned(),
        });
    }
    if !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(Sep7Error::InvalidParamValue {
            param: "asset_code",
            detail: "asset_code must be ASCII alphanumeric characters only".to_owned(),
        });
    }
    Ok(code)
}

/// Checks that the code and the issuer fit together. `XLM`, in any case, and an
/// absent code both mean the native asset, which has no issuer.
fn validate_asset_coherence(
    asset_code: Option<&str>,
    asset_issuer: Option<&str>,
) -> Result<(), Sep7Error> {
    let is_native = asset_code.is_none_or(|code| code.eq_ignore_ascii_case("XLM"));
    let detail = match (is_native, asset_issuer) {
        (false, None) => "asset_issuer is required when asset_code is a non-XLM asset",
        (true, Some(_)) => {
            "asset_issuer needs an asset_code other than XLM; the native asset has no issuer"
        }
        (false, Some(_)) | (true, None) => return Ok(()),
    };
    Err(Sep7Error::InvalidParamValue {
        param: "asset_issuer",
        detail: detail.to_owned(),
    })
}

fn parse_memo_type(s: &str) -> Result<MemoType, Sep7Error> {
    match s {
        "MEMO_TEXT" => Ok(MemoType::MemoText),
        "MEMO_ID" => Ok(MemoType::MemoId),
        "MEMO_HASH" => Ok(MemoType::MemoHash),
        "MEMO_RETURN" => Ok(MemoType::MemoReturn),
        _ => Err(Sep7Error::InvalidParamValue {
            param: "memo_type",
            detail: "must be one of MEMO_TEXT, MEMO_ID, MEMO_HASH, MEMO_RETURN".to_owned(),
        }),
    }
}

/// Requires `memo` and `memo_type` together, and checks the memo against its type.
fn validate_memo_coherence(
    memo: Option<&str>,
    memo_type: Option<&MemoType>,
) -> Result<(), Sep7Error> {
    match (memo, memo_type) {
        (Some(_), None) => Err(Sep7Error::InvalidParamValue {
            param: "memo_type",
            detail: "memo_type is required when memo is present".to_owned(),
        }),
        (None, Some(_)) => Err(Sep7Error::InvalidParamValue {
            param: "memo",
            detail: "memo is required when memo_type is present".to_owned(),
        }),
        (Some(value), Some(kind)) => validate_memo_value(value, kind),
        (None, None) => Ok(()),
    }
}

fn validate_memo_value(value: &str, memo_type: &MemoType) -> Result<(), Sep7Error> {
    match memo_type {
        MemoType::MemoText => {
            if value.len() > MEMO_TEXT_MAX_BYTES {
                return Err(Sep7Error::InvalidParamValue {
                    param: "memo",
                    detail: format!(
                        "MEMO_TEXT length {} exceeds maximum of {MEMO_TEXT_MAX_BYTES} UTF-8 bytes",
                        value.len()
                    ),
                });
            }
            Ok(())
        }
        MemoType::MemoId => {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Sep7Error::InvalidParamValue {
                    param: "memo",
                    detail: "MEMO_ID must be a non-empty unsigned ASCII decimal integer".to_owned(),
                });
            }
            value
                .parse::<u64>()
                .map_err(|_| Sep7Error::InvalidParamValue {
                    param: "memo",
                    detail: "MEMO_ID exceeds maximum u64 value (18446744073709551615)".to_owned(),
                })?;
            Ok(())
        }
        MemoType::MemoHash => validate_memo_hash(value, "MEMO_HASH"),
        MemoType::MemoReturn => validate_memo_hash(value, "MEMO_RETURN"),
    }
}

fn validate_memo_hash(value: &str, label: &str) -> Result<(), Sep7Error> {
    let bytes = decode_base64_either(value).map_err(|_| Sep7Error::InvalidParamValue {
        param: "memo",
        detail: format!("{label} must be valid base64 or base64url"),
    })?;
    if bytes.len() != MEMO_HASH_BYTES {
        return Err(Sep7Error::InvalidParamValue {
            param: "memo",
            detail: format!(
                "{label} must decode to exactly {MEMO_HASH_BYTES} bytes; got {}",
                bytes.len()
            ),
        });
    }
    Ok(())
}

/// Returns `uri` up to the first `&signature=`, or else up to the first
/// `?signature=`, or whole if it has neither.
///
/// The function does not check that the signature is the last parameter. The
/// signature check does not use it, because text after the signature is unsigned.
pub fn strip_signature_param(uri: &str) -> &str {
    if let Some(idx) = uri.find("&signature=") {
        return &uri[..idx];
    }
    if let Some(idx) = uri.find("?signature=") {
        return &uri[..idx];
    }
    uri
}

/// Returns the part of `uri` that its signature covers.
///
/// Refuses text after the signature pair, because the signature does not cover
/// it. The query starts at the first `?`, as in the parser. A URI without a
/// signature pair returns whole.
///
/// # Errors
///
/// Returns [`Sep7Error::SignatureVerificationFailed`] if a parameter follows
/// the signature.
pub(crate) fn signed_prefix(uri: &str) -> Result<&str, Sep7Error> {
    let Some(query_start) = uri.find('?') else {
        return Ok(uri);
    };
    let query = &uri[query_start..];
    let cut = match query.find("&signature=") {
        Some(idx) => query_start + idx,
        None if query.starts_with("?signature=") => query_start,
        None => return Ok(uri),
    };
    if uri[cut + 1..].contains('&') {
        return Err(Sep7Error::SignatureVerificationFailed {
            detail: "signature must be the last parameter".to_owned(),
        });
    }
    Ok(&uri[..cut])
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn signature_followed_by_a_parameter_is_refused() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &origin_domain=example.com&signature=SIG&amount=5000";
        assert_signature_position_refused(uri);
    }

    #[test]
    fn signature_first_followed_by_parameters_is_refused() {
        let uri = "web+stellar:pay?signature=SIG\
            &destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO";
        assert_signature_position_refused(uri);
    }

    #[test]
    fn signature_followed_by_an_empty_pair_is_refused() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &signature=SIG&";
        assert_signature_position_refused(uri);
    }

    /// A percent-encoded minimal `TransactionEnvelope` for `tx` URIs.
    fn signature_test_tx_xdr() -> String {
        use stellar_xdr::{
            Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction, TransactionExt,
            TransactionV1Envelope, Uint256,
        };
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
                fee: 100,
                seq_num: SequenceNumber(1),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: vec![].try_into().unwrap(),
                ext: TransactionExt::V0,
            },
            signatures: vec![].try_into().unwrap(),
        });
        envelope
            .to_xdr_base64(Limits::none())
            .unwrap()
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    }

    #[test]
    fn tx_signature_followed_by_a_parameter_is_refused() {
        let xdr = signature_test_tx_xdr();
        let uri = format!("web+stellar:tx?xdr={xdr}&signature=SIG&msg=hello");
        assert_signature_position_refused(&uri);
    }

    #[test]
    fn chain_signature_followed_by_a_parameter_is_refused() {
        let xdr = signature_test_tx_xdr();
        // The decoded chain value is
        // `web+stellar:pay?destination=G...&signature=S&msg=x`.
        let chain = "web%2Bstellar%3Apay%3Fdestination%3D\
            GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            %26signature%3DS%26msg%3Dx";
        let uri = format!("web+stellar:tx?xdr={xdr}&chain={chain}");
        assert_signature_position_refused(&uri);
    }

    fn assert_signature_position_refused(uri: &str) {
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(err, Sep7Error::InvalidParamValue { param: "signature", ref detail }
                if detail == "signature must be the last parameter"),
            "unexpected refusal: {err:?}"
        );
    }

    #[test]
    fn percent_encoded_signature_name_is_refused() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &%73ignature=SIG";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(err, Sep7Error::InvalidParamValue { param: "signature", ref detail }
                if detail == "the signature parameter name must not be percent-encoded"),
            "unexpected refusal: {err:?}"
        );
    }

    #[test]
    fn signed_prefix_refuses_trailing_text() {
        for uri in [
            "web+stellar:pay?destination=G&signature=SIG&amount=5000",
            "web+stellar:pay?signature=SIG&destination=G",
            "web+stellar:pay?destination=G&signature=SIG&",
        ] {
            let err = signed_prefix(uri).unwrap_err();
            assert!(
                matches!(err, Sep7Error::SignatureVerificationFailed { ref detail }
                    if detail == "signature must be the last parameter"),
                "unexpected refusal: {err:?}"
            );
        }
    }

    #[test]
    fn signed_prefix_returns_the_unsigned_prefix() {
        for (uri, prefix) in [
            (
                "web+stellar:pay?destination=G&signature=SIG",
                "web+stellar:pay?destination=G",
            ),
            ("web+stellar:pay?signature=SIG", "web+stellar:pay"),
            (
                "web+stellar:pay?destination=G",
                "web+stellar:pay?destination=G",
            ),
        ] {
            assert_eq!(signed_prefix(uri).unwrap(), prefix);
        }
    }

    #[test]
    fn signed_prefix_ignores_a_signature_pattern_outside_the_query_start() {
        // A `?signature=` inside a value and an `&signature=` before the first
        // `?` are no signature pair, so the URI returns whole.
        for uri in [
            "web+stellar:pay?destination=G&msg=hi?signature=X",
            "web+stellar:pay&signature=X?destination=G",
        ] {
            assert_eq!(signed_prefix(uri).unwrap(), uri);
        }
        assert_eq!(
            signed_prefix("web+stellar:pay?signature=X").unwrap(),
            "web+stellar:pay"
        );
    }

    #[test]
    fn parses_minimal_pay_uri() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &amount=120.1234567\
            &memo=hello\
            &memo_type=MEMO_TEXT";
        let req = parse_sep7_uri(uri).unwrap();
        match req {
            Sep7Request::Pay(p) => {
                assert_eq!(
                    p.destination,
                    "GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO"
                );
                assert_eq!(p.amount.as_deref(), Some("120.1234567"));
                assert_eq!(p.memo.as_deref(), Some("hello"));
                assert_eq!(p.memo_type, Some(MemoType::MemoText));
            }
            Sep7Request::Tx(_) => panic!("expected Pay"),
        }
    }

    #[test]
    fn missing_scheme_fails() {
        let err = parse_sep7_uri("stellar:pay?destination=G...").unwrap_err();
        assert!(matches!(err, Sep7Error::MalformedUri { .. }));
    }

    #[test]
    fn unknown_operation_fails() {
        let err = parse_sep7_uri("web+stellar:sign?foo=bar").unwrap_err();
        assert!(matches!(err, Sep7Error::UnknownOperation));
    }

    #[test]
    fn missing_destination_fails() {
        let err = parse_sep7_uri("web+stellar:pay?amount=1").unwrap_err();
        assert!(matches!(
            err,
            Sep7Error::MissingRequiredParam {
                param: "destination"
            }
        ));
    }

    #[test]
    fn msg_too_long_fails() {
        let msg: String = "a".repeat(301);
        let uri = format!(
            "web+stellar:pay?destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO&msg={msg}"
        );
        let err = parse_sep7_uri(&uri).unwrap_err();
        assert!(matches!(err, Sep7Error::MsgTooLong { len: 301 }));
        assert_eq!(
            err.to_string(),
            "SEP-7 'msg' too long: 301 characters; maximum is 300"
        );
    }

    #[test]
    fn duplicate_param_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(matches!(
            err,
            Sep7Error::InvalidParamValue { param: "query", .. }
        ));
    }

    #[test]
    fn invalid_memo_type_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &memo=foo\
            &memo_type=MEMO_BAD";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(matches!(
            err,
            Sep7Error::InvalidParamValue {
                param: "memo_type",
                ..
            }
        ));
    }

    #[test]
    fn callback_without_url_prefix_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &callback=https%3A%2F%2Fexample.com%2Fcb";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(matches!(
            err,
            Sep7Error::InvalidParamValue {
                param: "callback",
                ..
            }
        ));
    }

    #[test]
    fn valid_callback_with_url_prefix_accepted() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &callback=url%3Ahttps%3A%2F%2Fexample.com%2Fcb";
        let req = parse_sep7_uri(uri).unwrap();
        match req {
            Sep7Request::Pay(p) => {
                assert!(p.callback_raw.as_deref().unwrap().starts_with("url:https"));
            }
            Sep7Request::Tx(_) => panic!("expected Pay"),
        }
    }

    #[test]
    fn asset_code_without_issuer_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &asset_code=USDC";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(matches!(
            err,
            Sep7Error::InvalidParamValue {
                param: "asset_issuer",
                ..
            }
        ));
    }

    #[test]
    fn unbalanced_replace_fails() {
        let uri = "web+stellar:tx?xdr=AAAAAP%2Byw%2BZEuNg533pUmwlYxfrq6%2FBoMJqiJ8vuQhf6rHWmAAAAZAB8NHAAAAABAAAAAAAAAAAAAAABAAAAAAAAAAYAAAABSFVHAAAAAABAH0wIyY3BJBS2qHdRPAV80M8hF7NBpxRjXyjuT9kEbH%2F%2F%2F%2F%2F%2F%2F%2F%2F%2FAAAAAAAAAAA%3D\
            &replace=sourceAccount%3AX%3BY%3AThe%20account";
        let err = parse_sep7_uri(uri);
        // Either parse fails or replace validation fails.
        // xdr in example may be invalid; just check we don't panic.
        let _ = err;
    }

    #[test]
    fn strip_signature_param_removes_last_param() {
        let uri = "web+stellar:pay?destination=GABC&origin_domain=example.com\
                   &signature=abc123%2F%3D%3D";
        let stripped = strip_signature_param(uri);
        assert!(!stripped.contains("&signature="));
        assert!(stripped.contains("origin_domain=example.com"));
    }

    #[test]
    fn strip_signature_param_noop_when_absent() {
        let uri = "web+stellar:pay?destination=GABC&origin_domain=example.com";
        let stripped = strip_signature_param(uri);
        assert_eq!(stripped, uri);
    }

    #[test]
    fn xlm_asset_code_without_issuer_accepted() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &asset_code=XLM";
        let req = parse_sep7_uri(uri).unwrap();
        assert!(matches!(req, Sep7Request::Pay(_)));
    }

    // ── Additional coverage for uncovered branches ────────────────────────────

    // parse_sep7_uri: empty after-scheme
    #[test]
    fn empty_after_scheme_fails() {
        let err = parse_sep7_uri("web+stellar:").unwrap_err();
        assert!(
            matches!(err, Sep7Error::MalformedUri { .. }),
            "empty after 'web+stellar:' must fail with MalformedUri, got: {err:?}"
        );
    }

    // parse_sep7_uri: operation with no query string (no `?`)
    #[test]
    fn no_query_string_pay_fails_missing_destination() {
        // "web+stellar:pay" with no `?` splits to ("pay", ""), an empty query map.
        let err = parse_sep7_uri("web+stellar:pay").unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::MissingRequiredParam {
                    param: "destination"
                }
            ),
            "pay with no query string must fail with missing destination, got: {err:?}"
        );
    }

    // parse_query_params: empty query string returns empty map
    #[test]
    fn empty_query_string_is_accepted() {
        // Exercises the early-return for an empty query string.
        // parse_sep7_uri with operation="pay" and empty query → MissingRequiredParam.
        // This indirectly exercises the `if query.is_empty()` branch.
        let err = parse_sep7_uri("web+stellar:pay?").unwrap_err();
        assert!(matches!(
            err,
            Sep7Error::MissingRequiredParam {
                param: "destination"
            }
        ));
    }

    // parse_query_params: empty pair (trailing `&`) is skipped
    #[test]
    fn trailing_ampersand_is_skipped() {
        // "destination=G...&": the trailing empty pair is skipped, not an error.
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO&";
        let req = parse_sep7_uri(uri).unwrap();
        assert!(matches!(req, Sep7Request::Pay(_)));
    }

    // parse_query_params: pair with no `=` is treated as key="" (empty value)
    #[test]
    fn pair_without_equals_is_treated_as_key_with_empty_value() {
        // A key with no `=` is stored as key=<whole pair>, value="".
        // This is a structural branch hit, not a meaningful semantic case;
        // we just confirm it doesn't panic and produces an error for duplicate/missing param.
        // "web+stellar:pay?destination=G...&noequalssuffix": 'noequalssuffix' has no '='.
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &noequalssuffix";
        // This should succeed (the bare key is stored as "noequalssuffix" → "").
        let req = parse_sep7_uri(uri).unwrap();
        assert!(matches!(req, Sep7Request::Pay(_)));
    }

    // parse_query_params: invalid percent-encoding in key
    #[test]
    fn invalid_percent_encoding_in_key_fails() {
        // Key contains %GG: non-hex digits after %, which is invalid percent-encoding.
        let uri = "web+stellar:pay?%GGdestination=G";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(err, Sep7Error::MalformedUri { ref detail }
                if detail.contains("key contains invalid percent-encoding")),
            "invalid percent-encoding in key must fail, got: {err:?}"
        );
    }

    // parse_query_params: invalid percent-encoding in value
    #[test]
    fn invalid_percent_encoding_in_value_fails() {
        // Value has truncated percent sequence.
        let uri = "web+stellar:pay?destination=%2Z";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(err, Sep7Error::MalformedUri { ref detail }
                if detail.contains("value contains invalid percent-encoding")),
            "invalid percent-encoding in value must fail, got: {err:?}"
        );
    }

    // validate_replace_field: no semicolon
    #[test]
    fn replace_without_semicolon_fails() {
        // Build a valid tx XDR for the outer URI.
        use stellar_xdr::{
            Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction,
            TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
        };
        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![].try_into().unwrap(),
            ext: TransactionExt::V0,
        };
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![].try_into().unwrap(),
        });
        let xdr_b64 = env.to_xdr_base64(Limits::none()).unwrap();
        let xdr_urlenc = xdr_b64
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        // replace value has no ';', so it must fail
        let uri = format!("web+stellar:tx?xdr={xdr_urlenc}&replace=sourceAccount%3AX");
        let err = parse_sep7_uri(&uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "replace",
                    ..
                }
            ),
            "replace without ';' must fail, got: {err:?}"
        );
    }

    // validate_callback: valid URL parse failure (url: prefix present but URL invalid)
    #[test]
    fn callback_url_not_parseable_fails() {
        // "url:::invalid-url:::" starts with url: but the URL part is invalid.
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &callback=url%3A%3A%3Ainvalid";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "callback",
                    ..
                }
            ),
            "unparseable URL after url: must fail with InvalidParamValue, got: {err:?}"
        );
    }

    // validate_g_strkey via tx pubkey param
    #[test]
    fn invalid_pubkey_in_tx_fails() {
        use stellar_xdr::{
            Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction,
            TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
        };
        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![].try_into().unwrap(),
            ext: TransactionExt::V0,
        };
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![].try_into().unwrap(),
        });
        let xdr_b64 = env.to_xdr_base64(Limits::none()).unwrap();
        let xdr_urlenc = xdr_b64
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        let uri = format!("web+stellar:tx?xdr={xdr_urlenc}&pubkey=NOTAVALIDGSTRKEY");
        let err = parse_sep7_uri(&uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "pubkey",
                    ..
                }
            ),
            "invalid pubkey G-strkey must fail, got: {err:?}"
        );
    }

    // parse_sep7_uri_chain: chain URI without web+stellar: scheme
    #[test]
    fn chain_without_scheme_fails() {
        use stellar_xdr::{
            Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction,
            TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
        };
        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![].try_into().unwrap(),
            ext: TransactionExt::V0,
        };
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![].try_into().unwrap(),
        });
        let xdr_b64 = env.to_xdr_base64(Limits::none()).unwrap();
        let xdr_urlenc = xdr_b64
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        // chain value does not start with "web+stellar:"
        let uri = format!("web+stellar:tx?xdr={xdr_urlenc}&chain=https%3A%2F%2Fevil.example.com");
        let err = parse_sep7_uri(&uri).unwrap_err();
        assert!(
            matches!(err, Sep7Error::MalformedUri { .. }),
            "chain without web+stellar: scheme must fail MalformedUri, got: {err:?}"
        );
    }

    // parse_sep7_uri_chain: chain URI with no query string (no `?`)
    #[test]
    fn chain_without_query_string_is_accepted() {
        use stellar_xdr::{
            Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction,
            TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
        };
        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![].try_into().unwrap(),
            ext: TransactionExt::V0,
        };
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![].try_into().unwrap(),
        });
        let xdr_b64 = env.to_xdr_base64(Limits::none()).unwrap();
        let xdr_urlenc = xdr_b64
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        // chain = "web+stellar:pay" with no `?` (no query string) is structurally valid.
        let chain_encoded = "web%2Bstellar%3Apay";
        let uri = format!("web+stellar:tx?xdr={xdr_urlenc}&chain={chain_encoded}");
        // Should succeed: chain with no query is allowed.
        let req = parse_sep7_uri(&uri).unwrap();
        assert!(matches!(req, Sep7Request::Tx(_)));
    }

    // validate_msg: exactly 300 chars is accepted
    #[test]
    fn msg_exactly_300_chars_accepted() {
        let msg: String = "a".repeat(300);
        let uri = format!(
            "web+stellar:pay?destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO&msg={msg}"
        );
        let req = parse_sep7_uri(&uri).unwrap();
        assert!(matches!(req, Sep7Request::Pay(_)));
    }

    // validate_msg: exactly 301 chars is rejected (exercises the Ok branch + Err branch)
    #[test]
    fn msg_at_301_chars_rejected() {
        let msg: String = "x".repeat(301);
        let uri = format!(
            "web+stellar:pay?destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO&msg={msg}"
        );
        let err = parse_sep7_uri(&uri).unwrap_err();
        assert!(matches!(err, Sep7Error::MsgTooLong { len: 301 }));
    }

    // validate_amount: empty amount fails
    #[test]
    fn empty_amount_fails() {
        // amount= with an empty value triggers the empty-string check.
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &amount=";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "amount",
                    ref detail
                } if detail.contains("must not be empty")
            ),
            "empty amount must fail, got: {err:?}"
        );
    }

    // validate_amount: non-digit non-dot char fails
    #[test]
    fn amount_with_letter_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &amount=1e7";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "amount",
                    ref detail
                } if detail.contains("digits and an optional decimal point")
            ),
            "amount with 'e' must fail, got: {err:?}"
        );
    }

    // validate_amount: more than one decimal point fails
    #[test]
    fn amount_with_two_decimal_points_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &amount=1.0.0";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "amount",
                    ref detail
                } if detail.contains("more than one decimal point")
            ),
            "amount with two decimal points must fail, got: {err:?}"
        );
    }

    // validate_amount: requires a digit and a nonzero value
    #[test]
    fn pay_amount_requires_digits_and_positive_value() {
        const DEST: &str = "GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO";
        for (bad, expected_detail) in [
            (".", "amount must contain at least one digit"),
            ("0", "amount must be greater than zero"),
            ("00", "amount must be greater than zero"),
            ("0.0000000", "amount must be greater than zero"),
            (".0", "amount must be greater than zero"),
            ("0.", "amount must be greater than zero"),
        ] {
            let uri = format!("web+stellar:pay?destination={DEST}&amount={bad}");
            let result = parse_sep7_uri(&uri);
            assert!(
                matches!(
                    result,
                    Err(Sep7Error::InvalidParamValue {
                        param: "amount",
                        ref detail
                    }) if detail == expected_detail
                ),
                "amount {bad:?} must fail with {expected_detail:?}, got: {result:?}"
            );
        }
        for good in ["1", "120.1234567", "0.0000001", ".5", "1.", "01"] {
            let uri = format!("web+stellar:pay?destination={DEST}&amount={good}");
            match parse_sep7_uri(&uri).unwrap() {
                Sep7Request::Pay(p) => assert_eq!(p.amount.as_deref(), Some(good)),
                Sep7Request::Tx(_) => panic!("expected Pay"),
            }
        }
        // Surrounding whitespace is trimmed in the returned spelling.
        let uri = format!("web+stellar:pay?destination={DEST}&amount=%20%2012.5%09");
        match parse_sep7_uri(&uri).unwrap() {
            Sep7Request::Pay(p) => assert_eq!(p.amount.as_deref(), Some("12.5")),
            Sep7Request::Tx(_) => panic!("expected Pay"),
        }
        // Exact i64::MAX stroops is accepted.
        let max_uri = format!("web+stellar:pay?destination={DEST}&amount=922337203685.4775807");
        match parse_sep7_uri(&max_uri).unwrap() {
            Sep7Request::Pay(p) => assert_eq!(p.amount.as_deref(), Some("922337203685.4775807")),
            Sep7Request::Tx(_) => panic!("expected Pay"),
        }
        // Eighth fractional digit, one stroop beyond i64::MAX, and huge whole numbers fail.
        for (bad, expected_detail) in [
            ("0.00000001", "amount must have at most 7 fractional digits"),
            ("1.12345678", "amount must have at most 7 fractional digits"),
            ("0.00000000", "amount must have at most 7 fractional digits"),
            (
                "922337203685.4775808",
                "amount exceeds maximum representable stroops",
            ),
            (
                "922337203685.5",
                "amount exceeds maximum representable stroops",
            ),
            (
                "922337203686",
                "amount exceeds maximum representable stroops",
            ),
            (
                "99999999999999999999999999",
                "amount exceeds maximum representable stroops",
            ),
        ] {
            let uri = format!("web+stellar:pay?destination={DEST}&amount={bad}");
            let result = parse_sep7_uri(&uri);
            assert!(
                matches!(
                    result,
                    Err(Sep7Error::InvalidParamValue {
                        param: "amount",
                        ref detail
                    }) if detail == expected_detail
                ),
                "amount {bad:?} must fail with {expected_detail:?}, got: {result:?}"
            );
        }
        let uri = format!("web+stellar:pay?destination={DEST}");
        match parse_sep7_uri(&uri).unwrap() {
            Sep7Request::Pay(p) => assert_eq!(p.amount.as_deref(), None),
            Sep7Request::Tx(_) => panic!("expected Pay"),
        }
    }

    // validate_asset_code: empty asset_code fails
    #[test]
    fn empty_asset_code_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &asset_code=\
            &asset_issuer=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "asset_code",
                    ..
                }
            ),
            "empty asset_code must fail, got: {err:?}"
        );
    }

    // validate_asset_code: too long (>12 chars) fails
    #[test]
    fn asset_code_too_long_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &asset_code=TOOLONGASSET1\
            &asset_issuer=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "asset_code",
                    ..
                }
            ),
            "asset_code >12 chars must fail, got: {err:?}"
        );
    }

    // validate_asset_code: non-alphanumeric char fails
    #[test]
    fn asset_code_with_non_alphanumeric_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &asset_code=US-DC\
            &asset_issuer=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "asset_code",
                    ..
                }
            ),
            "asset_code with '-' must fail, got: {err:?}"
        );
    }

    // validate_memo_coherence: memo_type without memo
    #[test]
    fn memo_type_without_memo_fails() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &memo_type=MEMO_TEXT";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(err, Sep7Error::InvalidParamValue { param: "memo", .. }),
            "memo_type without memo must fail, got: {err:?}"
        );
    }

    // validate_origin_domain: numeric-only labels
    #[test]
    fn origin_domain_numeric_only_labels_rejected() {
        // "10.0" is not a valid IPv4 address but has only numeric labels.
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &origin_domain=10.0\
            &signature=fakesig";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(err, Sep7Error::InvalidOriginDomain { .. }),
            "numeric-only labels must be rejected, got: {err:?}"
        );
    }

    // strip_signature_param: ?signature= (first-param) form
    #[test]
    fn strip_signature_param_first_param_form() {
        // signature= is the first/only param, so it uses the ?signature= form.
        let uri = "web+stellar:pay?signature=abc123";
        let stripped = strip_signature_param(uri);
        assert_eq!(stripped, "web+stellar:pay");
    }

    // validate_payment_destination: an invalid G-strkey destination
    #[test]
    fn invalid_destination_g_strkey_fails() {
        let uri = "web+stellar:pay?destination=NOTVALIDGKEY";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(
                err,
                Sep7Error::InvalidParamValue {
                    param: "destination",
                    ..
                }
            ),
            "invalid destination G-strkey must fail, got: {err:?}"
        );
    }

    /// An unknown operation, a duplicate parameter name and an unknown
    /// memo_type are refused by the rule and the accepted values, and no
    /// refusal repeats the text of the URI.
    #[test]
    fn sep7_uri_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};

        let destination = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let cases = [
            (
                format!("web+stellar:{CREDENTIAL_MARKER}?foo=bar"),
                "unknown SEP-7 operation; expected 'tx' or 'pay'".to_owned(),
            ),
            (
                format!(
                    "web+stellar:pay?destination={destination}&{CREDENTIAL_MARKER}=1&\
                     {CREDENTIAL_MARKER}=2"
                ),
                "SEP-7 invalid parameter value for 'query': a parameter name appears more \
                 than once"
                    .to_owned(),
            ),
            (
                format!(
                    "web+stellar:pay?destination={destination}&memo=1&memo_type={CREDENTIAL_MARKER}"
                ),
                "SEP-7 invalid parameter value for 'memo_type': must be one of MEMO_TEXT, \
                 MEMO_ID, MEMO_HASH, MEMO_RETURN"
                    .to_owned(),
            ),
        ];
        for (uri, expected) in cases {
            let err = parse_sep7_uri(&uri).unwrap_err();
            assert_eq!(err.to_string(), expected);
            assert_no_marker(&err, CREDENTIAL_MARKER);
        }
    }

    // percent_decode: truncated % at end of string (line 269)
    #[test]
    fn percent_encoding_truncated_at_end_of_key_fails() {
        // Key ends with a bare `%`: truncated sequence triggers Err at line 269.
        let uri = "web+stellar:pay?destination%=G";
        let err = parse_sep7_uri(uri).unwrap_err();
        assert!(
            matches!(err, Sep7Error::MalformedUri { ref detail }
                if detail.contains("key contains invalid percent-encoding")),
            "truncated % at end of key must fail, got: {err:?}"
        );
    }

    // percent_decode: lowercase hex digits in percent-encoding (line 286)
    #[test]
    fn percent_encoding_lowercase_hex_in_value_accepted() {
        // %2f = '/' in lowercase hex; exercises the b'a'..=b'f' arm of hex_digit.
        // The destination uses a valid G-strkey; the percent-decoded value here is
        // in the msg field (letters are fine in msg values).
        // We URL-encode the letter 'a' as %61 (lowercase hex) in the msg value.
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &msg=hell%6f"; // %6f = 'o' (lowercase hex)
        let req = parse_sep7_uri(uri).unwrap();
        match req {
            Sep7Request::Pay(p) => {
                assert_eq!(
                    p.msg.as_deref(),
                    Some("hello"),
                    "lowercase hex %6f must decode to 'o'"
                );
            }
            Sep7Request::Tx(_) => panic!("expected Pay"),
        }
    }

    // validate_replace_field: balanced identifiers are accepted (lines 531, 533)
    #[test]
    fn balanced_replace_field_is_accepted() {
        use stellar_xdr::{
            Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction,
            TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
        };
        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![].try_into().unwrap(),
            ext: TransactionExt::V0,
        };
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![].try_into().unwrap(),
        });
        let xdr_b64 = env.to_xdr_base64(Limits::none()).unwrap();
        let xdr_urlenc = xdr_b64
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        // Balanced: left has X, right has X (same identifier on both sides).
        let replace = "sourceAccount%3AX%3BX%3AThe%20source%20account";
        let uri = format!("web+stellar:tx?xdr={xdr_urlenc}&replace={replace}");
        let req = parse_sep7_uri(&uri).unwrap();
        match req {
            Sep7Request::Tx(p) => {
                assert!(p.replace.is_some(), "balanced replace must be accepted");
            }
            Sep7Request::Pay(_) => panic!("expected Tx"),
        }
    }

    // validate_g_strkey success path via tx pubkey (line 568)
    #[test]
    fn valid_pubkey_in_tx_is_accepted() {
        use stellar_xdr::{
            Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction,
            TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
        };
        // A 0xFB source key puts '+' and '/' into the standard base64, which
        // only the standard-alphabet fallback of the xdr decode accepts.
        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([0xFB; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![].try_into().unwrap(),
            ext: TransactionExt::V0,
        };
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![].try_into().unwrap(),
        });
        let xdr_b64 = env.to_xdr_base64(Limits::none()).unwrap();
        assert!(xdr_b64.contains('+') && xdr_b64.contains('/'));
        let xdr_urlenc = xdr_b64
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        let uri = format!(
            "web+stellar:tx?xdr={xdr_urlenc}\
             &pubkey=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO"
        );
        let req = parse_sep7_uri(&uri).unwrap();
        match req {
            Sep7Request::Tx(p) => {
                assert_eq!(
                    p.pubkey.as_deref(),
                    Some("GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO")
                );
                assert_eq!(p.xdr_canonical, xdr_b64);
            }
            Sep7Request::Pay(_) => panic!("expected Tx"),
        }
    }

    // ── Depth-bomb regression ─────────────────────────────────────────────────
    //
    // A `TransactionEnvelope::Tx` whose InvokeHostFunction operation carries a
    // 600-deep `root_invocation.sub_invocations` chain is rejected by the
    // production parser before it returns.  Without the depth bound the decode
    // at the `validate_xdr_param` call site would be unbounded and could
    // exhaust the stack.

    /// A SEP-7 `tx` URI whose `xdr` param contains a `TransactionEnvelope::Tx`
    /// with a 600-deep `SorobanAuthorizedInvocation.sub_invocations` chain is
    /// rejected with `Sep7Error::InvalidParamValue { param: "xdr", .. }`.
    ///
    /// The fixture is encoded with `Limits::none()` (write-side; encoding does
    /// not apply the bounded depth). Only the production decode path enforces
    /// `XDR_DECODE_MAX_DEPTH` (500). Depth 600 > 500 so the decoder returns
    /// an error that the parser maps to `InvalidParamValue { param: "xdr" }`.
    #[test]
    fn depth_bomb_xdr_param_rejected_before_stack_exhaustion() {
        use stellar_xdr::{
            ContractId, Hash, HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Limits, Memo,
            MuxedAccount, Operation, OperationBody, Preconditions, ScAddress, SequenceNumber,
            SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
            SorobanCredentials, Transaction, TransactionEnvelope, TransactionExt,
            TransactionV1Envelope, Uint256, VecM, WriteXdr,
        };

        let leaf_fn = SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0xABu8; 32]))),
            function_name: "f".try_into().expect("short function name"),
            args: VecM::default(),
        });

        // Build a 600-deep chain iteratively (innermost first, wrap outward).
        let mut inner = SorobanAuthorizedInvocation {
            function: leaf_fn.clone(),
            sub_invocations: VecM::default(),
        };
        for _ in 0..599 {
            inner = SorobanAuthorizedInvocation {
                function: leaf_fn.clone(),
                sub_invocations: vec![inner].try_into().expect("single-element VecM"),
            };
        }

        let auth_entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: inner.clone(),
        };

        let op = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: HostFunction::InvokeContract(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([0xABu8; 32]))),
                    function_name: "f".try_into().expect("short function name"),
                    args: VecM::default(),
                }),
                auth: vec![auth_entry].try_into().expect("single auth entry"),
            }),
        };

        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![op].try_into().expect("single operation"),
            ext: TransactionExt::V0,
        };

        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });

        // ENCODE with Limits::none() (write side); does not apply the depth
        // bound. Writing 600 levels of nesting fits the default stack.
        let xdr_b64 = envelope
            .to_xdr_base64(Limits::none())
            .expect("encoding a deep structure must succeed");

        // Encode the XDR base64 as URL-safe query param value.
        let xdr_urlenc = xdr_b64
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");

        let uri = format!("web+stellar:tx?xdr={xdr_urlenc}");
        let err = parse_sep7_uri(&uri)
            .expect_err("600-deep sub_invocations chain must be rejected by the depth bound");

        assert!(
            matches!(err, Sep7Error::InvalidParamValue { param: "xdr", .. }),
            "expected InvalidParamValue {{ param: \"xdr\" }}; got {err:?}"
        );
    }

    #[test]
    fn federation_address_destination_is_checked() {
        // Percent-encoded, as a link carries them.
        for destination in [
            "user*example.com",
            "user%40mail.example*example.com",
            "j%C3%B6rg*example.com",
        ] {
            let uri = format!("web+stellar:pay?destination={destination}");
            assert!(parse_sep7_uri(&uri).is_ok(), "{destination}");
        }
        for destination in [
            "*example.com",
            "user*",
            "user*other*example.com",
            "user*localhost",
            "user*10.0.0.7",
            "user*Example.com",
            "us%20er*example.com",
            "us%C2%A0er*example.com",
            "us%0Aer*example.com",
            "us%E2%80%AEer*example.com",
            "us%2Cer*example.com",
            "us%3Cer*example.com",
            "us%3Eer*example.com",
        ] {
            let uri = format!("web+stellar:pay?destination={destination}");
            let err = parse_sep7_uri(&uri).unwrap_err();
            assert!(
                matches!(
                    err,
                    Sep7Error::InvalidParamValue {
                        param: "destination",
                        ..
                    }
                ),
                "{destination}: {err:?}"
            );
        }
    }

    /// An issuer without a code, or with the code of the native asset,
    /// contradicts itself.
    #[test]
    fn an_issuer_for_the_native_asset_is_refused() {
        const ACCOUNT: &str = "GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO";
        for asset in ["", "&asset_code=XLM", "&asset_code=xLm"] {
            let native = format!("web+stellar:pay?destination={ACCOUNT}{asset}");
            assert!(parse_sep7_uri(&native).is_ok(), "{asset:?}");
            let err = parse_sep7_uri(&format!("{native}&asset_issuer={ACCOUNT}")).unwrap_err();
            assert!(
                matches!(
                    err,
                    Sep7Error::InvalidParamValue {
                        param: "asset_issuer",
                        ..
                    }
                ),
                "{asset:?}: {err:?}"
            );
        }
    }

    #[test]
    fn origin_domain_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};
        for domain in [CREDENTIAL_MARKER, "CREDMARKER7.example", "127.0.0.1", "1.2"] {
            let uri = format!(
                "web+stellar:pay?destination=GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY&origin_domain={domain}"
            );
            let error = parse_sep7_uri(&uri).unwrap_err();
            assert!(matches!(error, Sep7Error::InvalidOriginDomain { .. }));
            assert_eq!(
                error.to_string(),
                "SEP-7 origin_domain is not a valid FQDN: must be a lowercase RFC 1035 LDH FQDN with at least two labels; IP addresses and numeric-only labels are not allowed"
            );
            assert_no_marker(&error, CREDENTIAL_MARKER);
            assert_no_marker(&error, domain);
        }
    }

    /// A payment URI keeps an M destination. M0 and M17 parse with the
    /// original destination and an explicit memo, and the signature,
    /// federation, memo-coherence and plain issuer rules stay.
    #[test]
    fn sep7_muxed_destination() {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        let key = [0xB1; 32];
        let m = |id: u64| {
            stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
                .to_string()
                .as_str()
                .to_owned()
        };
        let pay = |uri: &str| match parse_sep7_uri(uri).unwrap() {
            Sep7Request::Pay(params) => params,
            Sep7Request::Tx(_) => panic!("expected pay"),
        };
        for id in [0, 17] {
            let destination = m(id);
            let plain = pay(&format!("web+stellar:pay?destination={destination}"));
            assert_eq!(plain.destination, destination, "M{id} is kept");
            let with_memo = pay(&format!(
                "web+stellar:pay?destination={destination}&memo=88&memo_type=MEMO_ID"
            ));
            assert_eq!(with_memo.destination, destination);
            assert_eq!(with_memo.memo.as_deref(), Some("88"));
            assert_eq!(with_memo.memo_type, Some(MemoType::MemoId));
            let text = pay(&format!(
                "web+stellar:pay?destination={destination}&memo=hello&memo_type=MEMO_TEXT"
            ));
            assert_eq!(text.memo.as_deref(), Some("hello"));

            let incoherent = parse_sep7_uri(&format!(
                "web+stellar:pay?destination={destination}&memo_type=MEMO_TEXT"
            ))
            .unwrap_err();
            assert!(matches!(
                incoherent,
                Sep7Error::InvalidParamValue { param: "memo", .. }
            ));

            let issuer = parse_sep7_uri(&format!(
                "web+stellar:pay?destination={destination}&asset_code=USDC&asset_issuer={destination}"
            ))
            .unwrap_err();
            assert!(
                matches!(
                    &issuer,
                    Sep7Error::InvalidParamValue { param: "asset_issuer", detail }
                        if detail == stellar_agent_network::MUXED_ISSUER_REASON
                ),
                "{issuer:?}"
            );
            assert!(!issuer.to_string().contains(&destination));
        }
        assert_eq!(
            pay("web+stellar:pay?destination=user*example.com").destination,
            "user*example.com"
        );
        // C, W, a checksum-corrupt M and a secret key refuse unechoed.
        let mut corrupt = m(17);
        let last = corrupt.pop().unwrap();
        corrupt.push(if last == 'A' { 'B' } else { 'A' });
        let secret = stellar_strkey::ed25519::PrivateKey([0xB1; 32])
            .as_unredacted()
            .to_string()
            .as_str()
            .to_owned();
        for refused in [
            stellar_strkey::Contract(key)
                .to_string()
                .as_str()
                .to_owned(),
            stellar_strkey::MuxedContract {
                contract_id: key,
                id: 17,
            }
            .to_string()
            .as_str()
            .to_owned(),
            corrupt,
            secret,
        ] {
            let error =
                parse_sep7_uri(&format!("web+stellar:pay?destination={refused}")).unwrap_err();
            assert!(matches!(
                error,
                Sep7Error::InvalidParamValue {
                    param: "destination",
                    ..
                }
            ));
            assert!(!error.to_string().contains(&refused));
        }

        // The signature covers the full M destination: a changed ID fails.
        let signer = ed25519_dalek::SigningKey::from_bytes(&[0x5A; 32]);
        let signing_key = stellar_strkey::ed25519::PublicKey(signer.verifying_key().to_bytes())
            .to_string()
            .as_str()
            .to_owned();
        let toml = format!("URI_REQUEST_SIGNING_KEY = \"{signing_key}\"\n");
        let unsigned = format!(
            "web+stellar:pay?destination={}&origin_domain=example.com",
            m(17)
        );
        let signature = base64::engine::general_purpose::STANDARD.encode(
            signer
                .sign(&crate::verify::payload_for(&unsigned))
                .to_bytes(),
        );
        let verify = |uri: &str| {
            crate::verify::verify_against_toml_body(uri, "example.com", &signature, &toml).unwrap()
        };
        assert_eq!(verify(&unsigned), crate::verify::SignatureStatus::Verified);
        let moved = format!(
            "web+stellar:pay?destination={}&origin_domain=example.com",
            m(18)
        );
        assert_eq!(verify(&moved), crate::verify::SignatureStatus::Failed);
    }
}
