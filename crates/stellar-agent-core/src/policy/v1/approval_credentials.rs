//! The `approval_credentials` array of the protections table.
//!
//! ```toml
//! approval_credentials = [
//!   { credential_id_b64url = "<id>", public_key_sec1_b64url = "<key>" },
//! ]
//! ```
//!
//! The array holds 1 to 16 inline tables with exactly these two keys. Both
//! values are unpadded base64url in canonical form: an ID of 16 to 64 bytes,
//! and an uncompressed SEC1 P-256 point of 65 bytes. IDs are unique, but two
//! entries may share a key.

use toml_edit::{InlineTable, Item, Value};

use crate::approval::presence::{
    PRESENCE_APPROVAL_CREDENTIALS_MAX, PRESENCE_APPROVAL_CREDENTIALS_MIN,
    PresenceApprovalCredential,
};
use crate::policy::PolicyError;

/// Keys of one entry, in canonical order.
const APPROVAL_CREDENTIAL_KEYS: &[&str] = &["credential_id_b64url", "public_key_sec1_b64url"];

const REQUIREMENT: &str = "approval_credentials";

/// Fixed texts, so an error never repeats policy content.
const DETAIL_SHAPE: &str = "approval_credentials must be an array of 1 to 16 inline tables";
const DETAIL_UNKNOWN_FIELD: &str = "approval_credentials contains an unknown field";
const DETAIL_DUPLICATE_ID: &str = "approval_credentials contains a duplicate credential id";
const DETAIL_INVALID_ID: &str = "approval_credentials contains an invalid credential id";
const DETAIL_INVALID_KEY: &str = "approval_credentials contains an invalid P-256 public key";

/// Detail of the minimum report for an absent or empty array.
pub(super) const DETAIL_MISSING: &str =
    "approval_credentials must contain at least one approval credential";

fn parse_error(detail: &str) -> PolicyError {
    PolicyError::PolicyFileParseFailed {
        detail: detail.to_owned(),
    }
}

fn entries(item: Option<&Item>) -> Result<Option<Vec<&InlineTable>>, PolicyError> {
    let Some(item) = item else {
        return Ok(None);
    };
    let Some(array) = item.as_value().and_then(Value::as_array) else {
        return Err(parse_error(DETAIL_SHAPE));
    };
    array
        .iter()
        .map(|value| {
            value
                .as_inline_table()
                .ok_or_else(|| parse_error(DETAIL_SHAPE))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn reject_entry_unknown_fields(entry: &InlineTable) -> Result<(), PolicyError> {
    if entry
        .iter()
        .any(|(key, _)| !APPROVAL_CREDENTIAL_KEYS.contains(&key))
    {
        return Err(parse_error(DETAIL_UNKNOWN_FIELD));
    }
    Ok(())
}

/// Refuses an entry with an unknown key.
///
/// It runs before the signature is verified. Another shape passes here, and
/// [`parse_approval_credentials`] refuses it.
pub(super) fn reject_unknown_fields(item: Option<&Item>) -> Result<(), PolicyError> {
    let Some(Value::Array(array)) = item.and_then(Item::as_value) else {
        return Ok(());
    };
    for entry in array.iter().filter_map(Value::as_inline_table) {
        reject_entry_unknown_fields(entry)?;
    }
    Ok(())
}

/// Parses the array and sorts the credentials by raw ID.
///
/// # Errors
///
/// - [`PolicyError::ProtectedMinimumUnmet`] for an absent or empty array.
/// - [`PolicyError::PolicyFileParseFailed`] with a fixed text for every other
///   defect.
pub fn parse_approval_credentials(
    item: Option<&Item>,
) -> Result<Vec<PresenceApprovalCredential>, PolicyError> {
    let entries = entries(item)?.unwrap_or_default();
    if entries.len() < PRESENCE_APPROVAL_CREDENTIALS_MIN {
        return Err(PolicyError::ProtectedMinimumUnmet {
            requirement: REQUIREMENT,
            rule: None,
        });
    }
    if entries.len() > PRESENCE_APPROVAL_CREDENTIALS_MAX {
        return Err(parse_error(DETAIL_SHAPE));
    }
    let mut credentials = Vec::with_capacity(entries.len());
    for entry in entries {
        reject_entry_unknown_fields(entry)?;
        let id = entry
            .get("credential_id_b64url")
            .and_then(Value::as_str)
            .ok_or_else(|| parse_error(DETAIL_INVALID_ID))?;
        let key = entry
            .get("public_key_sec1_b64url")
            .and_then(Value::as_str)
            .ok_or_else(|| parse_error(DETAIL_INVALID_KEY))?;
        let credential = PresenceApprovalCredential::from_encoded(id, key).map_err(|error| {
            parse_error(match error {
                crate::approval::presence::ApprovalCredentialError::CredentialId => {
                    DETAIL_INVALID_ID
                }
                _ => DETAIL_INVALID_KEY,
            })
        })?;
        credentials.push(credential);
    }
    credentials.sort_by(|a, b| a.credential_id().cmp(b.credential_id()));
    if credentials
        .windows(2)
        .any(|pair| pair[0].credential_id() == pair[1].credential_id())
    {
        return Err(parse_error(DETAIL_DUPLICATE_ID));
    }
    Ok(credentials)
}

/// Reasons an enrollment cannot extend the list.
#[derive(Debug, thiserror::Error)]
pub enum EnrollmentError {
    /// The existing policy or list cannot be parsed.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// The next entry would exceed the policy limit.
    #[error(
        "The rules already list {PRESENCE_APPROVAL_CREDENTIALS_MAX} passkeys. Remove an unused entry before enrolling another."
    )]
    Full,
    /// Credential IDs must be unique even across different public keys.
    #[error("These rules already list this passkey ID. Use a different passkey.")]
    Duplicate,
}

/// Appends a confirmed passkey to a copy of the rules, returning the new count
/// and any fee cap added. With no credential, builds a preview for validation
/// only. The preview uses a public curve point and must never be saved.
///
/// # Errors
/// Returns an error for malformed protections, a full list, or a duplicate ID.
pub fn append_approval_credential(
    document: &mut toml_edit::DocumentMut,
    chain: crate::profile::caip2::Caip2,
    credential: Option<&PresenceApprovalCredential>,
) -> Result<(usize, Option<u32>), EnrollmentError> {
    use super::schema::{PROTECTIONS_TABLE, protections_table_key};
    use crate::approval::presence::CREDENTIAL_ID_MIN_BYTES;
    use p256::elliptic_curve::sec1::ToEncodedPoint as _;

    let key = protections_table_key(document)?.unwrap_or(PROTECTIONS_TABLE);
    if !document.contains_key(key) {
        let mut table = toml_edit::Table::new();
        if !chain.is_mainnet() {
            table.insert("chain", toml_edit::value(chain.caip2_str()));
        }
        document.insert(key, Item::Table(table));
    }
    let table = document[key]
        .as_table_like_mut()
        .ok_or_else(|| parse_error("the protections entry must be a table"))?;
    let existing = match parse_approval_credentials(table.get(REQUIREMENT)) {
        Ok(list) => list,
        Err(PolicyError::ProtectedMinimumUnmet { .. }) => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    if existing.len() == PRESENCE_APPROVAL_CREDENTIALS_MAX {
        return Err(EnrollmentError::Full);
    }
    let used = |id: &[u8]| existing.iter().any(|entry| entry.credential_id() == id);
    let placeholder;
    let entry = if let Some(credential) = credential {
        if used(credential.credential_id()) {
            return Err(EnrollmentError::Duplicate);
        }
        credential
    } else {
        // Fewer than 16 IDs are taken, so a free repeated byte always exists.
        let id = (0..=u8::MAX)
            .map(|byte| [byte; CREDENTIAL_ID_MIN_BYTES])
            .find(|id| !used(id))
            .ok_or(EnrollmentError::Full)?;
        placeholder = PresenceApprovalCredential::from_raw(
            &id,
            p256::AffinePoint::GENERATOR
                .to_encoded_point(false)
                .as_bytes(),
        )
        .map_err(|_| parse_error(DETAIL_INVALID_KEY))?;
        &placeholder
    };
    let fee = super::presets::fill_classic_fee_cap(table);
    let array = table
        .entry(REQUIREMENT)
        .or_insert(toml_edit::value(toml_edit::Array::new()))
        .as_array_mut()
        .ok_or_else(|| parse_error(DETAIL_SHAPE))?;
    super::presets::insert_array_value(
        array,
        None,
        entry
            .policy_entry_toml()
            .parse::<Value>()
            .map_err(|_| parse_error(DETAIL_SHAPE))?,
    );
    Ok((existing.len() + 1, fee))
}

/// Returns the array in canonical form: sorted by raw ID, with the keys in
/// [`APPROVAL_CREDENTIAL_KEYS`] order.
pub(super) fn canonical_approval_credentials(item: &Item) -> Result<Value, PolicyError> {
    let credentials = parse_approval_credentials(Some(item))?;
    let mut array = toml_edit::Array::new();
    for credential in &credentials {
        let mut table = InlineTable::new();
        table.insert(
            "credential_id_b64url",
            Value::from(credential.credential_id_b64url()),
        );
        table.insert(
            "public_key_sec1_b64url",
            Value::from(credential.public_key_sec1_b64url()),
        );
        array.push(Value::InlineTable(table));
    }
    Ok(Value::Array(array))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use stellar_agent_test_support::webauthn::TestAuthenticator;
    use toml_edit::DocumentMut;

    use super::*;

    fn authenticator(seed: u8, id: Vec<u8>) -> TestAuthenticator {
        TestAuthenticator::from_seed([seed; 32], id)
    }

    fn entry(id: &str, key: &str) -> String {
        format!("{{ credential_id_b64url = \"{id}\", public_key_sec1_b64url = \"{key}\" }}")
    }

    fn parse(array: &str) -> Result<Vec<PresenceApprovalCredential>, PolicyError> {
        let doc: DocumentMut = format!("approval_credentials = {array}\n")
            .parse()
            .expect("test TOML parses");
        parse_approval_credentials(doc.get("approval_credentials"))
    }

    fn detail(result: Result<Vec<PresenceApprovalCredential>, PolicyError>) -> String {
        match result {
            Err(PolicyError::PolicyFileParseFailed { detail }) => detail,
            other => panic!("expected a parse failure, got {other:?}"),
        }
    }

    #[test]
    fn enrollment_appends_without_reformatting_the_first_entry_or_the_fee() {
        use crate::profile::caip2::Caip2;
        let first = authenticator(1, vec![0; 16]);
        let second = authenticator(2, vec![2; 16]);
        let third = authenticator(3, vec![3; 16]);
        let credential =
            PresenceApprovalCredential::from_raw(third.credential_id(), &third.public_key_sec1())
                .unwrap();
        let a = entry(
            &first.credential_id_b64url(),
            &first.public_key_sec1_b64url(),
        );
        let b = entry(
            &second.credential_id_b64url(),
            &second.public_key_sec1_b64url(),
        );
        let added = credential.policy_entry_toml();
        let rules = |line: &str| {
            format!(
                "# rules\n[mainnet] # legacy\nclassic_max_fee_per_op_stroops  =  321 # agreed\n{line}\n[signature]\n# keep this too\n"
            )
        };
        for (original, expected, count) in [
            (
                format!("approval_credentials = [\n  {a}, # laptop\n]\n"),
                format!("approval_credentials = [\n  {a}, # laptop\n  {added},\n]\n"),
                2,
            ),
            (
                format!("approval_credentials = [\n  {a} # laptop\n  ]\n"),
                format!("approval_credentials = [\n  {a}, # laptop\n  {added}\n  ]\n"),
                2,
            ),
            (
                format!("approval_credentials = [\n  {a}, # laptop\n    {b}, # phone\n]\n"),
                format!(
                    "approval_credentials = [\n  {a}, # laptop\n    {b}, # phone\n    {added},\n]\n"
                ),
                3,
            ),
            (
                format!("approval_credentials = [{a}\n]\n"),
                format!("approval_credentials = [{a},\n{added}\n]\n"),
                2,
            ),
            (
                format!("approval_credentials = [{a}] # devices\n"),
                format!("approval_credentials = [{a}, {added}] # devices\n"),
                2,
            ),
            (
                "approval_credentials = []\n".to_owned(),
                format!("approval_credentials = [{added}]\n"),
                1,
            ),
            (
                String::new(),
                format!("approval_credentials = [{added}]\n"),
                1,
            ),
        ] {
            let mut document = rules(&original).parse::<DocumentMut>().unwrap();
            let mut preview = document.clone();
            append_approval_credential(&mut preview, Caip2::Mainnet, None).unwrap();
            assert_eq!(
                parse_approval_credentials(preview["mainnet"].get(REQUIREMENT))
                    .unwrap()
                    .len(),
                count
            );
            assert_eq!(
                append_approval_credential(&mut document, Caip2::Mainnet, Some(&credential))
                    .unwrap(),
                (count, None)
            );
            assert_eq!(document.to_string(), rules(&expected));
        }
    }

    #[test]
    fn approval_credentials_reject_malformed_or_ambiguous_entries() {
        let auth = authenticator(0x31, vec![1; 16]);
        let key = auth.public_key_sec1_b64url();
        let id16 = URL_SAFE_NO_PAD.encode([1u8; 16]);
        let id64 = URL_SAFE_NO_PAD.encode([2u8; 64]);

        // Both ID bounds pass.
        let ok = parse(&format!("[{}, {}]", entry(&id16, &key), entry(&id64, &key)))
            .expect("bounds parse");
        assert_eq!(ok.len(), 2);

        // Absent and empty arrays are a minimum failure.
        let doc: DocumentMut = "other = 1\n".parse().expect("toml");
        assert!(matches!(
            parse_approval_credentials(doc.get("approval_credentials")),
            Err(PolicyError::ProtectedMinimumUnmet {
                requirement: "approval_credentials",
                rule: None
            })
        ));
        assert!(matches!(
            parse("[]"),
            Err(PolicyError::ProtectedMinimumUnmet {
                requirement: "approval_credentials",
                rule: None
            })
        ));

        // Wrong shapes.
        assert_eq!(detail(parse("\"text\"")), DETAIL_SHAPE);
        assert_eq!(detail(parse("[\"text\"]")), DETAIL_SHAPE);
        let doc: DocumentMut = format!(
            "[[approval_credentials]]\ncredential_id_b64url = \"{id16}\"\npublic_key_sec1_b64url = \"{key}\"\n"
        )
        .parse()
        .expect("toml");
        assert_eq!(
            detail(parse_approval_credentials(doc.get("approval_credentials"))),
            DETAIL_SHAPE
        );
        let seventeen: Vec<String> = (0u8..17)
            .map(|i| entry(&URL_SAFE_NO_PAD.encode([i; 16]), &key))
            .collect();
        assert_eq!(
            detail(parse(&format!("[{}]", seventeen.join(", ")))),
            DETAIL_SHAPE
        );
        let sixteen: Vec<String> = (0u8..16)
            .map(|i| entry(&URL_SAFE_NO_PAD.encode([i; 16]), &key))
            .collect();
        assert_eq!(
            parse(&format!("[{}]", sixteen.join(", ")))
                .expect("16")
                .len(),
            16
        );

        // Unknown and missing fields.
        assert_eq!(
            detail(parse(&format!(
                "[{{ credential_id_b64url = \"{id16}\", public_key_sec1_b64url = \"{key}\", label = \"x\" }}]"
            ))),
            DETAIL_UNKNOWN_FIELD
        );
        assert_eq!(
            detail(parse(&format!(
                "[{{ public_key_sec1_b64url = \"{key}\" }}]"
            ))),
            DETAIL_INVALID_ID
        );
        assert_eq!(
            detail(parse(&format!("[{{ credential_id_b64url = \"{id16}\" }}]"))),
            DETAIL_INVALID_KEY
        );

        // Noncanonical base64url and ID lengths outside 16..=64.
        let padded = base64::engine::general_purpose::URL_SAFE.encode([1u8; 16]);
        assert!(padded.ends_with('='));
        assert_eq!(
            detail(parse(&format!("[{}]", entry(&padded, &key)))),
            DETAIL_INVALID_ID
        );
        let standard_alphabet = base64::engine::general_purpose::STANDARD_NO_PAD.encode([0xfb; 16]);
        assert_ne!(standard_alphabet, URL_SAFE_NO_PAD.encode([0xfb; 16]));
        assert_eq!(
            detail(parse(&format!("[{}]", entry(&standard_alphabet, &key)))),
            DETAIL_INVALID_ID
        );
        // A trailing character whose unused bits are set decodes to the same
        // bytes under a lenient decoder but is not the canonical text.
        let mut alias = URL_SAFE_NO_PAD.encode([1u8; 16]);
        let last = alias.pop().expect("nonempty");
        alias.push(if last == 'Q' { 'R' } else { 'Q' });
        assert_eq!(
            detail(parse(&format!("[{}]", entry(&alias, &key)))),
            DETAIL_INVALID_ID
        );
        for len in [15usize, 65] {
            let id = URL_SAFE_NO_PAD.encode(vec![3u8; len]);
            assert_eq!(
                detail(parse(&format!("[{}]", entry(&id, &key)))),
                DETAIL_INVALID_ID
            );
        }

        // Duplicate IDs refuse, also when the keys differ.
        let other = authenticator(0x32, vec![1; 16]).public_key_sec1_b64url();
        assert_eq!(
            detail(parse(&format!(
                "[{}, {}]",
                entry(&id16, &key),
                entry(&id16, &other)
            ))),
            DETAIL_DUPLICATE_ID
        );

        // Keys: 64 and 66 bytes, a wrong SEC1 prefix, an off-curve point.
        let raw = auth.public_key_sec1();
        for bad in [
            raw[..64].to_vec(),
            [raw.as_slice(), &[0]].concat(),
            {
                let mut compressed_prefix = raw.to_vec();
                compressed_prefix[0] = 0x02;
                compressed_prefix
            },
            {
                let mut off_curve = raw.to_vec();
                off_curve[64] ^= 1;
                off_curve
            },
        ] {
            assert_eq!(
                detail(parse(&format!(
                    "[{}]",
                    entry(&id16, &URL_SAFE_NO_PAD.encode(&bad))
                ))),
                DETAIL_INVALID_KEY
            );
        }
    }

    #[test]
    fn credentials_sort_by_raw_id_and_may_share_a_key() {
        let key = authenticator(0x33, vec![1; 16]).public_key_sec1_b64url();
        let high = URL_SAFE_NO_PAD.encode([0xf0u8; 16]);
        let low = URL_SAFE_NO_PAD.encode([0x01u8; 20]);
        let parsed =
            parse(&format!("[{}, {}]", entry(&high, &key), entry(&low, &key))).expect("parse");
        assert_eq!(parsed[0].credential_id(), &[0x01u8; 20]);
        assert_eq!(parsed[1].credential_id(), &[0xf0u8; 16]);
    }
}
