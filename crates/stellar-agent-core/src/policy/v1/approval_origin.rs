//! The `approval_origin` and `approval_cert_spki_sha256` fields of the
//! protections table.
//!
//! ```toml
//! approval_origin = "https://approve.example.invalid:8443"
//! approval_cert_spki_sha256 = "<64 lowercase hex characters>"
//! ```
//!
//! Together they select the RP ID, the exact origin, and the certificate that a
//! passkey approval binds. Without them, approval uses `localhost`. They come
//! only from the signed policy; no profile setting can supply or replace them.
//!
//! The origin has one spelling: `https://<host>[:<port>]`. The host is a
//! lowercase ASCII DNS name and is the RP ID. No URL parser may read it as an
//! IPv4 address, so its last label is neither all digits nor `0x` with hex
//! digits. The port has no leading zero, and the default port 443 is left out.
//! The pin is the SHA-256 of the SPKI DER of the served leaf certificate.

use crate::policy::PolicyError;
use toml_edit::{Item, TableLike};

const SCHEME: &str = "https://";

/// The default HTTPS port, which an origin leaves out.
pub const HTTPS_DEFAULT_PORT: u16 = 443;

/// Longest accepted host in bytes, the limit of a DNS name in text form.
const HOST_MAX: usize = 253;

/// Longest accepted DNS label in bytes.
const LABEL_MAX: usize = 63;

/// Requirement name for a certificate pin without an origin.
pub const REQUIREMENT_PIN_WITHOUT_ORIGIN: &str = "approval.cert_pin_without_origin";

/// Requirement name for an origin without a certificate pin.
pub const REQUIREMENT_ORIGIN_WITHOUT_PIN: &str = "approval.origin_without_cert_pin";

/// Fixed texts, so an error never repeats policy content.
const DETAIL_ORIGIN: &str = "approval_origin must be a canonical HTTPS DNS origin";
const DETAIL_PIN: &str = "approval_cert_spki_sha256 must be 64 lowercase hex characters";

/// A valid approval origin in its one spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalOrigin(String);

impl ApprovalOrigin {
    /// Returns the origin, with its port when it has one.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the RP ID: the host without scheme and port.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        let authority = &self.0[SCHEME.len()..];
        authority
            .split_once(':')
            .map_or(authority, |(host, _)| host)
    }

    fn parse(text: &str) -> Result<Self, PolicyError> {
        let authority = text.strip_prefix(SCHEME).ok_or_else(origin_error)?;
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if !is_canonical_host(host) || port.is_some_and(|port| !valid_port(port)) {
            return Err(origin_error());
        }
        Ok(Self(text.to_owned()))
    }
}

fn origin_error() -> PolicyError {
    PolicyError::PolicyFileParseFailed {
        detail: DETAIL_ORIGIN.to_owned(),
    }
}

fn pin_error() -> PolicyError {
    PolicyError::PolicyFileParseFailed {
        detail: DETAIL_PIN.to_owned(),
    }
}

/// Whether `host` is a lowercase DNS name that no URL parser reads as an IPv4
/// address, so a browser sends it unchanged in `Host` and `Origin`.
#[must_use]
pub fn is_canonical_host(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or_default();
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
    !numeric
        && host.len() <= HOST_MAX
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= LABEL_MAX
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Whether `port` is 1 through 65535 without a sign or leading zero, and not
/// the default.
fn valid_port(port: &str) -> bool {
    !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|n| n != HTTPS_DEFAULT_PORT)
}

fn parse_pin(item: &Item) -> Result<[u8; 32], PolicyError> {
    let text = item.as_str().ok_or_else(pin_error)?;
    crate::hex::decode_lower_hex32(text).map_err(|_| pin_error())
}

/// Parses the origin and the pin of a protections table; `None` for an absent
/// field.
///
/// It accepts one without the other. [`validate_pair`] refuses that.
///
/// # Errors
/// Returns [`PolicyError::PolicyFileParseFailed`] with a fixed detail for a
/// present field of the wrong type or grammar.
pub(crate) fn parse_fields(
    table: &dyn TableLike,
) -> Result<(Option<ApprovalOrigin>, Option<[u8; 32]>), PolicyError> {
    let origin = table
        .get("approval_origin")
        .map(|item| ApprovalOrigin::parse(item.as_str().ok_or_else(origin_error)?))
        .transpose()?;
    let pin = table
        .get("approval_cert_spki_sha256")
        .map(parse_pin)
        .transpose()?;
    Ok((origin, pin))
}

/// Refuses a certificate pin without an origin, and an origin without a
/// certificate pin.
///
/// The protected minimum of a load and [`validate_bootstrap`] both use it, so
/// enrollment accepts no pairing that a load refuses.
///
/// # Errors
/// Returns [`PolicyError::ProtectedMinimumUnmet`] without a rule index, naming
/// [`REQUIREMENT_PIN_WITHOUT_ORIGIN`] or [`REQUIREMENT_ORIGIN_WITHOUT_PIN`].
pub fn validate_pair(origin_present: bool, pin_present: bool) -> Result<(), PolicyError> {
    let requirement = match (origin_present, pin_present) {
        (false, true) => REQUIREMENT_PIN_WITHOUT_ORIGIN,
        (true, false) => REQUIREMENT_ORIGIN_WITHOUT_PIN,
        _ => return Ok(()),
    };
    Err(PolicyError::ProtectedMinimumUnmet {
        requirement,
        rule: None,
    })
}

/// Reads the origin and the pin of an unsigned protections table.
///
/// It serves the enrollment of the first credential, when the policy is not
/// complete. It checks the table's keys, both fields, and [`validate_pair`],
/// but no credential and no signature.
///
/// # Errors
/// Returns [`PolicyError::PolicyFileParseFailed`] for an unknown key or a
/// malformed field, and [`PolicyError::ProtectedMinimumUnmet`] for a lone
/// origin or pin.
pub fn validate_bootstrap(
    table: &dyn TableLike,
) -> Result<(Option<ApprovalOrigin>, Option<[u8; 32]>), PolicyError> {
    super::schema::reject_unknown_keys(
        table,
        super::schema::PROTECTIONS_KEYS,
        None,
        super::schema::PROTECTIONS_CONTAINER,
    )?;
    let (origin, pin) = parse_fields(table)?;
    validate_pair(origin.is_some(), pin.is_some())?;
    Ok((origin, pin))
}
