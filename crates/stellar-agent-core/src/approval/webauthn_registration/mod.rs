//! Verification of a WebAuthn registration, and the code that ties the new passkey
//! to the person at the terminal.
//!
//! # What a verified response does not prove
//!
//! The accepted attestation format `none` carries no statement about the
//! authenticator. So a verified response is no evidence of certified hardware, and
//! it does not prove possession of the private key. Whoever ran the ceremony wrote
//! the response.
//!
//! It proves that the response answers the caller's challenge, at the caller's
//! origin and for the caller's relying party. The posted ID and key are those that
//! the authenticator data names.
//!
//! The [`ConfirmationCode`] closes the gap. The page computes it from the passkey
//! that its own ceremony created. The caller must accept the passkey only when the
//! person types that code at the terminal. A substituted passkey is
//! detected unless the confirmation codes collide.

mod cbor;

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use self::cbor::{Cbor, decode_complete, decode_prefix};
use super::webauthn::{FLAG_AT, FLAG_BE, FLAG_BS, FLAG_ED, FLAG_UP, FLAG_UV};

pub use super::registration_input::{
    CREDENTIAL_ID_MAX_BYTES, CREDENTIAL_ID_MIN_BYTES, PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN,
};

/// The COSE algorithm that a registration requests and the verifier accepts: ES256.
pub const COSE_ALG_ES256: i64 = -7;

// Labels and values of a COSE_Key with key type EC2 (RFC 9052 and RFC 9053).
const COSE_KEY_LABEL_KTY: i64 = 1;
const COSE_KEY_LABEL_ALG: i64 = 3;
const COSE_KEY_LABEL_CRV: i64 = -1;
const COSE_KEY_LABEL_X: i64 = -2;
const COSE_KEY_LABEL_Y: i64 = -3;
const COSE_KTY_EC2: i64 = 2;
const COSE_CRV_P256: i64 = 1;
const P256_COORD_BYTES: usize = 32;

/// The longest decoded `clientDataJSON` that the verifier accepts, in bytes.
pub const MAX_CLIENT_DATA_JSON_BYTES: usize = 1024;

/// The longest decoded `attestationObject` that the verifier accepts, in bytes.
pub const MAX_ATTESTATION_OBJECT_BYTES: usize = 2048;

/// The domain of the [`ConfirmationCode`] of a smart-account passkey registration.
///
/// Each kind of enrollment has its own domain, so a code of one never confirms
/// another.
pub const PASSKEY_REGISTRATION_CODE_DOMAIN: &[u8] =
    b"stellar-agent-passkey-registration-confirmation:v1";

/// RP-ID hash (32), flags (1), counter (4), AAGUID (16) and credential-ID length (2).
const AUTH_DATA_FIXED_LEN: usize = 32 + 1 + 4 + 16 + 2;

const CONFIRMATION_CODE_HEX_LEN: usize = 16;

/// Decodes canonical unpadded base64url of 1 to `max` bytes, or returns `None`.
#[must_use]
pub fn decode_b64url_capped(text: &str, max: usize) -> Option<Vec<u8>> {
    super::presence::decode_canonical_b64url(text, 1, max)
}

/// Returns `bytes` as an uncompressed SEC1 point, or `None` when it is no point on
/// P-256.
pub(super) fn uncompressed_p256_point(
    bytes: &[u8],
) -> Option<[u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN]> {
    let key: [u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN] = bytes.try_into().ok()?;
    (key[0] == 0x04 && p256::PublicKey::from_sec1_bytes(&key).is_ok()).then_some(key)
}

/// The decoded fields of a registration response, as the page posted them.
///
/// `Debug` shows only the field lengths.
#[derive(Clone, Copy)]
pub struct RegistrationResponse<'a> {
    /// The raw credential ID the page posted.
    pub credential_id: &'a [u8],
    /// The uncompressed SEC1 public key the page posted.
    pub public_key_sec1: &'a [u8],
    /// The raw `clientDataJSON` bytes.
    pub client_data_json: &'a [u8],
    /// The raw CBOR `attestationObject` bytes.
    pub attestation_object: &'a [u8],
}

impl std::fmt::Debug for RegistrationResponse<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistrationResponse")
            .field("credential_id_len", &self.credential_id.len())
            .field("public_key_sec1_len", &self.public_key_sec1.len())
            .field("client_data_json_len", &self.client_data_json.len())
            .field("attestation_object_len", &self.attestation_object.len())
            .finish()
    }
}

/// What the caller issued the registration for. `Debug` omits the challenge.
#[derive(Clone, Copy)]
pub struct RegistrationExpectation<'a> {
    /// The challenge that the page passed to `navigator.credentials.create()`.
    pub challenge: &'a [u8; 32],
    /// The exact origin that served the page, for example `http://localhost:8080`.
    pub origin: &'a str,
    /// The relying-party ID that the page requested, for example `localhost`.
    pub rp_id: &'a str,
}

impl std::fmt::Debug for RegistrationExpectation<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistrationExpectation")
            .field("origin", &self.origin)
            .field("rp_id", &self.rp_id)
            .finish_non_exhaustive()
    }
}

/// A registration response that passed [`verify_registration_response`].
///
/// Only the verifier constructs one. `Debug` shows no field.
pub struct VerifiedRegistration {
    credential_id: Vec<u8>,
    public_key_sec1: [u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN],
    sign_count: u32,
}

impl VerifiedRegistration {
    /// Returns the raw credential ID.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// Returns the uncompressed SEC1 public key.
    #[must_use]
    pub fn public_key_sec1(&self) -> &[u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN] {
        &self.public_key_sec1
    }

    /// Returns the signature counter of the registration. No signature covers it.
    #[must_use]
    pub fn sign_count(&self) -> u32 {
        self.sign_count
    }
}

impl std::fmt::Debug for VerifiedRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedRegistration")
            .finish_non_exhaustive()
    }
}

/// The refusal of a registration response.
///
/// It is one value for each rule, so an attacker does not learn which rule the
/// response broke.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationVerifyError {
    /// The response breaks a rule of [`verify_registration_response`].
    Invalid,
}

impl std::fmt::Display for RegistrationVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the registration response does not verify")
    }
}

impl std::error::Error for RegistrationVerifyError {}

/// Verifies `response` as the answer to the ceremony that `expected` describes.
///
/// The rules are:
///
/// - The credential ID has 16 to 64 bytes, and the key is an uncompressed point on
///   P-256.
/// - The client data has at most [`MAX_CLIENT_DATA_JSON_BYTES`] and the type
///   `webauthn.create`. It names the expected challenge and origin, and
///   [`ClientDataOrigin::matches`](super::webauthn::ClientDataOrigin::matches)
///   holds.
/// - The attestation object has at most [`MAX_ATTESTATION_OBJECT_BYTES`]. It holds
///   exactly `fmt`, `attStmt` and `authData`, with the format `none` and an empty
///   statement.
/// - The authenticator data names the expected relying party. Its flags report that
///   the user was present and verified. No signature proves those flags. No backup
///   state is set without backup eligibility.
/// - The authenticator data holds the posted credential ID and, as an ES256 key, the
///   posted public key. Only an announced extension map may follow.
///
/// # Errors
///
/// [`RegistrationVerifyError::Invalid`] for any broken rule.
pub fn verify_registration_response(
    response: &RegistrationResponse<'_>,
    expected: &RegistrationExpectation<'_>,
) -> Result<VerifiedRegistration, RegistrationVerifyError> {
    use RegistrationVerifyError::Invalid;

    if !(CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&response.credential_id.len())
    {
        return Err(Invalid);
    }
    let public_key_sec1 = uncompressed_p256_point(response.public_key_sec1).ok_or(Invalid)?;
    if response.client_data_json.len() > MAX_CLIENT_DATA_JSON_BYTES
        || response.attestation_object.len() > MAX_ATTESTATION_OBJECT_BYTES
    {
        return Err(Invalid);
    }

    verify_client_data(
        response.client_data_json,
        expected.challenge,
        expected.origin,
    )?;

    let attested = parse_attestation_object(response.attestation_object, expected.rp_id)?;
    if attested.credential_id != response.credential_id {
        return Err(Invalid);
    }
    if attested.public_key_sec1 != public_key_sec1 {
        return Err(Invalid);
    }

    Ok(VerifiedRegistration {
        credential_id: response.credential_id.to_vec(),
        public_key_sec1,
        sign_count: attested.sign_count,
    })
}

/// The members of the client data that decide. A duplicate of one is refused, and
/// other members are ignored, as WebAuthn requires.
#[derive(Deserialize)]
struct CollectedClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    #[serde(flatten)]
    security: super::webauthn::ClientDataOrigin,
}

fn verify_client_data(
    client_data_json: &[u8],
    challenge: &[u8; 32],
    expected_origin: &str,
) -> Result<(), RegistrationVerifyError> {
    use RegistrationVerifyError::Invalid;

    let client_data: CollectedClientData =
        serde_json::from_slice(client_data_json).map_err(|_| Invalid)?;
    if client_data.kind != "webauthn.create" {
        return Err(Invalid);
    }
    let submitted = decode_b64url_capped(&client_data.challenge, 32).ok_or(Invalid)?;
    if submitted.len() != 32 || !bool::from(submitted.ct_eq(challenge)) {
        return Err(Invalid);
    }
    if !client_data.security.matches(expected_origin) {
        return Err(Invalid);
    }
    Ok(())
}

struct AttestedCredential<'a> {
    credential_id: &'a [u8],
    public_key_sec1: [u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN],
    sign_count: u32,
}

fn parse_attestation_object<'a>(
    attestation_object: &'a [u8],
    rp_id: &str,
) -> Result<AttestedCredential<'a>, RegistrationVerifyError> {
    use RegistrationVerifyError::Invalid;

    let Cbor::Map(entries) = decode_complete(attestation_object).map_err(|_| Invalid)? else {
        return Err(Invalid);
    };
    if entries.len() != 3 {
        return Err(Invalid);
    }
    let (mut fmt, mut att_stmt, mut auth_data) = (None, None, None);
    for (key, value) in entries {
        match key {
            Cbor::Text("fmt") => fmt = Some(value),
            Cbor::Text("attStmt") => att_stmt = Some(value),
            Cbor::Text("authData") => auth_data = Some(value),
            _ => return Err(Invalid),
        }
    }
    if !matches!(fmt, Some(Cbor::Text("none"))) {
        return Err(Invalid);
    }
    if !matches!(att_stmt, Some(Cbor::Map(ref stmt)) if stmt.is_empty()) {
        return Err(Invalid);
    }
    let Some(Cbor::Bytes(auth_data)) = auth_data else {
        return Err(Invalid);
    };
    parse_auth_data(auth_data, rp_id)
}

fn parse_auth_data<'a>(
    auth_data: &'a [u8],
    rp_id: &str,
) -> Result<AttestedCredential<'a>, RegistrationVerifyError> {
    use RegistrationVerifyError::Invalid;

    if auth_data.len() < AUTH_DATA_FIXED_LEN {
        return Err(Invalid);
    }
    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    if auth_data[..32] != rp_id_hash[..] {
        return Err(Invalid);
    }
    let flags = auth_data[32];
    for required in [FLAG_UP, FLAG_UV, FLAG_AT] {
        if flags & required == 0 {
            return Err(Invalid);
        }
    }
    if flags & FLAG_BS != 0 && flags & FLAG_BE == 0 {
        return Err(Invalid);
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    if !(CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&id_len) {
        return Err(Invalid);
    }
    let rest = &auth_data[AUTH_DATA_FIXED_LEN..];
    if rest.len() < id_len {
        return Err(Invalid);
    }
    let (credential_id, rest) = rest.split_at(id_len);
    let (cose_key, used) = decode_prefix(rest).map_err(|_| Invalid)?;
    let public_key_sec1 = parse_cose_es256(&cose_key)?;
    let rest = &rest[used..];
    if flags & FLAG_ED != 0 {
        if !matches!(decode_complete(rest), Ok(Cbor::Map(_))) {
            return Err(Invalid);
        }
    } else if !rest.is_empty() {
        return Err(Invalid);
    }
    Ok(AttestedCredential {
        credential_id,
        public_key_sec1,
        sign_count,
    })
}

/// Reads a COSE_Key with exactly the five labels of an ES256 key on P-256, and
/// refuses a point off the curve.
fn parse_cose_es256(
    key: &Cbor<'_>,
) -> Result<[u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN], RegistrationVerifyError> {
    use RegistrationVerifyError::Invalid;

    let Cbor::Map(entries) = key else {
        return Err(Invalid);
    };
    if entries.len() != 5 {
        return Err(Invalid);
    }
    let (mut kty, mut alg, mut crv, mut x, mut y) = (false, false, false, None, None);
    for (label, value) in entries {
        match (label.as_integer(), value) {
            (Some(COSE_KEY_LABEL_KTY), value) => kty = value.as_integer() == Some(COSE_KTY_EC2),
            (Some(COSE_KEY_LABEL_ALG), value) => alg = value.as_integer() == Some(COSE_ALG_ES256),
            (Some(COSE_KEY_LABEL_CRV), value) => crv = value.as_integer() == Some(COSE_CRV_P256),
            (Some(COSE_KEY_LABEL_X), Cbor::Bytes(bytes)) if bytes.len() == P256_COORD_BYTES => {
                x = Some(*bytes);
            }
            (Some(COSE_KEY_LABEL_Y), Cbor::Bytes(bytes)) if bytes.len() == P256_COORD_BYTES => {
                y = Some(*bytes);
            }
            _ => return Err(Invalid),
        }
    }
    let (true, true, true, Some(x), Some(y)) = (kty, alg, crv, x, y) else {
        return Err(Invalid);
    };
    let mut sec1 = [0u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN];
    sec1[0] = 0x04;
    sec1[1..1 + P256_COORD_BYTES].copy_from_slice(x);
    sec1[1 + P256_COORD_BYTES..].copy_from_slice(y);
    uncompressed_p256_point(&sec1).ok_or(Invalid)
}

/// The code that a registration page shows for the passkey it created.
///
/// It is the first 16 lowercase hex characters of
/// `SHA-256(domain || challenge32 || u32be(len(id)) || id || public_key_sec1)`. The
/// page shows them in four groups of four with `-` between them.
///
/// The server compares the typed code with the code of the passkey that it holds.
/// They match only when the page created that passkey. The type has no `Display` and
/// no serde, so the expected code reaches neither a log nor a file.
pub struct ConfirmationCode {
    digits: [u8; CONFIRMATION_CODE_HEX_LEN],
}

impl ConfirmationCode {
    /// Computes the code of a passkey that was registered over `challenge`.
    #[must_use]
    pub fn compute(
        domain: &[u8],
        challenge: &[u8; 32],
        credential_id: &[u8],
        public_key_sec1: &[u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN],
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(challenge);
        let id_len = u32::try_from(credential_id.len()).unwrap_or(u32::MAX);
        hasher.update(id_len.to_be_bytes());
        hasher.update(credential_id);
        hasher.update(public_key_sec1);
        let digest = hasher.finalize();
        let mut digits = [0u8; CONFIRMATION_CODE_HEX_LEN];
        digits.copy_from_slice(
            crate::hex::encode(&digest[..CONFIRMATION_CODE_HEX_LEN / 2]).as_bytes(),
        );
        Self { digits }
    }

    /// Returns whether `typed` is this code, compared in constant time.
    ///
    /// Outer whitespace, `-`, spaces and the letter case do not count.
    #[must_use]
    pub fn matches(&self, typed: &str) -> bool {
        normalize_submitted_code(typed)
            .is_some_and(|submitted| bool::from(submitted.ct_eq(&self.digits)))
    }

    /// The code in the form the page shows, `xxxx-xxxx-xxxx-xxxx`. The
    /// server compares only the digits, so this form exists for the tests
    /// and the test support that play the page's part.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn display(&self) -> String {
        let mut display = String::with_capacity(CONFIRMATION_CODE_HEX_LEN + 3);
        for (index, digit) in self.digits.iter().enumerate() {
            if index > 0 && index % 4 == 0 {
                display.push('-');
            }
            display.push(char::from(*digit));
        }
        display
    }
}

impl std::fmt::Debug for ConfirmationCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmationCode").finish_non_exhaustive()
    }
}

fn normalize_submitted_code(typed: &str) -> Option<[u8; CONFIRMATION_CODE_HEX_LEN]> {
    let mut digits = [0u8; CONFIRMATION_CODE_HEX_LEN];
    let mut count = 0;
    for byte in typed.trim().bytes() {
        if byte == b'-' || byte == b' ' {
            continue;
        }
        if !byte.is_ascii_hexdigit() || count == CONFIRMATION_CODE_HEX_LEN {
            return None;
        }
        digits[count] = byte.to_ascii_lowercase();
        count += 1;
    }
    (count == CONFIRMATION_CODE_HEX_LEN).then_some(digits)
}

#[cfg(test)]
mod tests;
