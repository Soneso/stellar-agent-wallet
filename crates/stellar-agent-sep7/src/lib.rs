//! SEP-7 `web+stellar:` URIs: parsing, origin signature check, and preview.
//!
//! The crate reads a URI from an untrusted dApp and describes it. It signs no
//! transaction, submits none, and sends nothing to a `callback`. The caller
//! obtains the operator's approval before it acts on a request.
//!
//! [`parse_uri`] works offline. [`parse_and_verify_uri`] also checks the origin
//! signature. [`preview::build_preview`] turns either result into JSON.
//!
//! # Replay
//!
//! The signature covers the URI up to the `signature` parameter, and SEP-7 asks
//! for no nonce and no expiry in it. A signed URI therefore verifies each time it
//! is presented while the domain keeps its key. The crate keeps no state. A
//! caller that needs each request to run once must detect repeats.
pub mod error;
pub mod parse;
pub mod preview;
pub mod verify;

pub use error::Sep7Error;
pub use parse::{Sep7Request, parse_sep7_uri};
pub use verify::SignatureStatus;

// Lets an integration test supply the stellar.toml body.
#[cfg(any(test, feature = "test-helpers"))]
pub use verify::verify_against_toml_body;

/// Parses a `web+stellar:` URI without network access.
///
/// A signature is not checked: the status is [`SignatureStatus::NotChecked`]
/// when the URI has both `origin_domain` and `signature`. Use
/// [`parse_and_verify_uri`] to check it.
///
/// # Errors
///
/// Returns the errors of [`parse_sep7_uri`].
pub fn parse_uri(uri: &str) -> Result<(Sep7Request, SignatureStatus), Sep7Error> {
    let request = parse_sep7_uri(uri)?;

    let (origin_domain, signature_raw) = request.origin_and_signature();
    let status = determine_static_status(origin_domain, signature_raw);

    Ok((request, status))
}

/// Parses a `web+stellar:` URI and checks the signature of its `origin_domain`.
///
/// When both `origin_domain` and `signature` are present, the function fetches
/// `stellar.toml` from that domain and bypasses the counterparty cache, so a
/// key that the domain replaced no longer verifies. Otherwise it uses no network.
///
/// `Ok` does not mean that the signature is valid. The caller must read the
/// returned [`SignatureStatus`].
///
/// # Errors
///
/// - The errors of [`parse_sep7_uri`].
/// - [`Sep7Error::TomlFetchFailed`] if `stellar.toml` cannot be fetched or parsed.
/// - [`Sep7Error::SigningKeyNotInToml`] if it has no `URI_REQUEST_SIGNING_KEY`.
/// - [`Sep7Error::SignatureVerificationFailed`] if the key or the signature
///   cannot be decoded.
pub async fn parse_and_verify_uri(uri: &str) -> Result<(Sep7Request, SignatureStatus), Sep7Error> {
    let request = parse_sep7_uri(uri)?;

    let (origin_domain, signature_raw) = request.origin_and_signature();

    let status = verify::verify_origin_signature(uri, origin_domain, signature_raw).await?;

    Ok((request, status))
}

fn determine_static_status(
    origin_domain: Option<&str>,
    signature_raw: Option<&str>,
) -> SignatureStatus {
    match (origin_domain, signature_raw) {
        (None, _) => SignatureStatus::Absent,
        (Some(_), None) => SignatureStatus::MissingRequired,
        // Not `Absent`: the preview must show that a signature exists and is unchecked.
        (Some(_), Some(_)) => SignatureStatus::NotChecked,
    }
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

    // Builds a minimal but valid TransactionEnvelope base64 string for tx-URI tests.
    fn minimal_tx_xdr_urlenc() -> String {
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
        let b64 = env.to_xdr_base64(Limits::none()).unwrap();
        b64.replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    }

    #[test]
    fn parse_uri_returns_absent_when_no_origin() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO";
        let (_, status) = parse_uri(uri).unwrap();
        assert_eq!(status, SignatureStatus::Absent);
    }

    #[test]
    fn parse_uri_returns_missing_required_when_origin_without_signature() {
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &origin_domain=example.com";
        let (_, status) = parse_uri(uri).unwrap();
        assert_eq!(status, SignatureStatus::MissingRequired);
    }

    #[test]
    fn parse_uri_returns_not_checked_when_origin_and_signature_both_present() {
        // When both origin_domain and signature are present but verify_origin=false
        // (i.e. parse_uri, not parse_and_verify_uri), the status is NotChecked,
        // distinct from Absent to signal "signature present but not verified".
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &origin_domain=example.com\
            &signature=dummysig";
        let (_, status) = parse_uri(uri).unwrap();
        assert_eq!(
            status,
            SignatureStatus::NotChecked,
            "parse_uri with both origin_domain and signature must yield NotChecked"
        );
    }

    #[test]
    fn parse_uri_tx_arm_yields_sep7request_tx() {
        // Exercises the Sep7Request::Tx arm of parse_uri (lib.rs lines 87-88).
        let xdr = minimal_tx_xdr_urlenc();
        let uri = format!("web+stellar:tx?xdr={xdr}");
        let (req, status) = parse_uri(&uri).unwrap();
        assert!(
            matches!(req, Sep7Request::Tx(_)),
            "tx URI must yield Sep7Request::Tx"
        );
        assert_eq!(
            status,
            SignatureStatus::Absent,
            "tx URI without origin_domain must yield Absent"
        );
    }

    #[test]
    fn parse_uri_tx_with_origin_and_sig_yields_not_checked() {
        // Exercises the Tx arm with both origin_domain and signature: NotChecked.
        let xdr = minimal_tx_xdr_urlenc();
        let uri = format!("web+stellar:tx?xdr={xdr}&origin_domain=example.com&signature=dummysig");
        let (req, status) = parse_uri(&uri).unwrap();
        assert!(matches!(req, Sep7Request::Tx(_)));
        assert_eq!(status, SignatureStatus::NotChecked);
    }

    #[tokio::test]
    async fn parse_and_verify_uri_pay_no_origin_returns_absent() {
        // parse_and_verify_uri with no origin_domain calls verify_origin_signature
        // which returns Absent immediately, with no network I/O.
        // This exercises the entire parse_and_verify_uri body (lines 114-125).
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO";
        let (req, status) = parse_and_verify_uri(uri).await.unwrap();
        assert!(matches!(req, Sep7Request::Pay(_)));
        assert_eq!(
            status,
            SignatureStatus::Absent,
            "pay URI without origin_domain must return Absent (no network)"
        );
    }

    #[tokio::test]
    async fn parse_and_verify_uri_tx_no_origin_returns_absent() {
        // Exercises the Sep7Request::Tx arm inside parse_and_verify_uri (line 118).
        let xdr = minimal_tx_xdr_urlenc();
        let uri = format!("web+stellar:tx?xdr={xdr}");
        let (req, status) = parse_and_verify_uri(&uri).await.unwrap();
        assert!(matches!(req, Sep7Request::Tx(_)));
        assert_eq!(status, SignatureStatus::Absent);
    }

    #[tokio::test]
    async fn parse_and_verify_uri_with_origin_no_sig_returns_missing_required() {
        // origin_domain present, signature absent → MissingRequired from
        // verify_origin_signature early-return, no network fetch performed.
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &origin_domain=example.com";
        let (_, status) = parse_and_verify_uri(uri).await.unwrap();
        assert_eq!(status, SignatureStatus::MissingRequired);
    }
}
