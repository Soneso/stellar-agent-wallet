//! The authenticated record of where a protected consent row was written.
//!
//! The inbox file is editable, so a stored attestation cannot vouch for the
//! audit sink named beside it. The strict attester therefore seals the sink
//! that accepted the row. For a queued row the seal covers the full outbox
//! reference. The seal uses the attestation key with its own domain and is
//! stored in the same file replacement as the attestation and the receipt. Read
//! the sink only through [`verify_consent_publication`].

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::attestation::AttestationBinding;
use super::store::PendingApproval;
use super::subject::SubjectKind;
use crate::audit_log::OutboxRowRef;
use crate::error::{ApprovalFailure, WalletError};

/// MAC domain of a publication handoff, so no other tag under the attestation
/// key can stand for one.
pub const CONSENT_PUBLICATION_DOMAIN: &[u8] = b"stellar-agent-consent-publication:v1";

/// Subject-kind bytes of the MAC input. Changing one invalidates stored
/// handoffs.
const SUBJECT_KIND_TAG_ENVELOPE_TEXT: u8 = 1;
const SUBJECT_KIND_TAG_INTENT_DIGEST: u8 = 2;

/// The audit sink that accepted the consent row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PublicationSink {
    /// The direct writer appended the row and advanced its anchor.
    DirectAnchored,
    /// The keyed outbox queued the row under the stored reference.
    Queued,
}

/// The stored handoff of one inbox entry. Its fields are untrusted until
/// [`verify_consent_publication`] returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPublicationV1 {
    #[serde(deserialize_with = "publication_version")]
    v: u8,
    sink: PublicationSink,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outbox_row: Option<OutboxRowRef>,
    #[serde(with = "hex32")]
    subject: [u8; 32],
    #[serde(with = "hex32")]
    tag: [u8; 32],
}

fn publication_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
    let version = u8::deserialize(d)?;
    if version != 1 {
        return Err(serde::de::Error::custom(
            "unsupported consent publication version",
        ));
    }
    Ok(version)
}

mod hex32 {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::hex::encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        crate::hex::decode_lower_hex32(&text).map_err(|_| {
            serde::de::Error::custom("a publication digest is 64 lowercase hex characters")
        })
    }
}

/// The entry facts a handoff binds beside its sink.
pub(super) struct PublicationFacts<'a> {
    pub(super) binding: &'a AttestationBinding<'a>,
    pub(super) entry: &'a PendingApproval,
    pub(super) subject: [u8; 32],
    pub(super) attestation: [u8; 32],
    pub(super) receipt: [u8; 32],
}

/// The MAC input, in encoded order. Text is prefixed with its `u32` big-endian
/// length; other integers are big-endian `u64`.
///
/// 1. [`CONSENT_PUBLICATION_DOMAIN`] and the version byte `1`.
/// 2. Profile, chain, nonce and kind name, each as text.
/// 3. The subject-kind byte and the 32-byte subject.
/// 4. Creation and expiry in Unix milliseconds.
/// 5. The process user as text.
/// 6. SHA-256 of the attestation and the receipt digest, 32 bytes each.
/// 7. The sink: byte `1` for a direct anchor. For a queued row, byte `2`, the
///    generation, the sequence and the 32-byte row digest.
fn publication_input(facts: &PublicationFacts<'_>, outbox_row: Option<&OutboxRowRef>) -> Vec<u8> {
    let mut input = CONSENT_PUBLICATION_DOMAIN.to_vec();
    let prefixed = |input: &mut Vec<u8>, bytes: &[u8]| {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        input.extend_from_slice(&len.to_be_bytes());
        input.extend_from_slice(bytes);
    };
    input.push(1);
    let entry = facts.entry;
    prefixed(&mut input, facts.binding.profile_name.as_bytes());
    prefixed(&mut input, facts.binding.chain_id.as_bytes());
    prefixed(&mut input, entry.approval_nonce.as_bytes());
    prefixed(&mut input, entry.kind.kind_name().as_bytes());
    input.push(match entry.subject_kind {
        SubjectKind::EnvelopeText => SUBJECT_KIND_TAG_ENVELOPE_TEXT,
        SubjectKind::IntentDigest => SUBJECT_KIND_TAG_INTENT_DIGEST,
    });
    input.extend_from_slice(&facts.subject);
    input.extend_from_slice(&entry.created_at_unix_ms.to_be_bytes());
    input.extend_from_slice(&entry.expires_at_unix_ms.to_be_bytes());
    prefixed(&mut input, entry.process_uid.as_bytes());
    input.extend_from_slice(&Sha256::digest(facts.attestation));
    input.extend_from_slice(&facts.receipt);
    match outbox_row {
        Some(row) => {
            input.push(2);
            input.extend_from_slice(&row.generation().to_be_bytes());
            input.extend_from_slice(&row.sequence().to_be_bytes());
            input.extend_from_slice(row.digest());
        }
        None => input.push(1),
    }
    input
}

fn publication_mac(key: &[u8; 32], input: &[u8]) -> Hmac<Sha256> {
    #[allow(
        clippy::expect_used,
        reason = "HMAC accepts keys of any length; Hmac<Sha256>::new_from_slice is infallible"
    )]
    let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(key)
        .expect("HmacSha256 key initialisation with 32-byte array is infallible");
    mac.update(input);
    mac
}

impl ConsentPublicationV1 {
    /// Seals `facts` with the queued sink when `outbox_row` is present, else
    /// with the direct sink.
    pub(super) fn seal(
        key: &[u8; 32],
        facts: &PublicationFacts<'_>,
        outbox_row: Option<OutboxRowRef>,
    ) -> Self {
        let sink = if outbox_row.is_some() {
            PublicationSink::Queued
        } else {
            PublicationSink::DirectAnchored
        };
        let input = publication_input(facts, outbox_row.as_ref());
        Self {
            v: 1,
            sink,
            outbox_row,
            subject: facts.subject,
            tag: publication_mac(key, &input).finalize().into_bytes().into(),
        }
    }
}

/// A handoff whose tag verified over its inbox entry. Only
/// [`verify_consent_publication`] creates one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedConsentPublication {
    outbox_row: Option<OutboxRowRef>,
    subject: [u8; 32],
}

impl VerifiedConsentPublication {
    /// The reference of the queued row, or `None` for a direct anchor.
    #[must_use]
    pub fn outbox_row(&self) -> Option<&OutboxRowRef> {
        self.outbox_row.as_ref()
    }

    /// Whether the direct writer anchored the row.
    #[must_use]
    pub fn is_direct_anchored(&self) -> bool {
        self.outbox_row.is_none()
    }

    /// The subject the handoff was sealed over. [`verify_consent_publication`]
    /// does not compare it with the entry: the caller compares it with the
    /// subject it expects.
    #[must_use]
    pub fn subject(&self) -> [u8; 32] {
        self.subject
    }
}

/// Verifies the publication handoff of the attested `entry`.
///
/// The tag covers the entry's nonce, kind, times, process user, attestation and
/// receipt, so an edit to any of them refuses. The attestation itself is not
/// verified here. The subject comes from the handoff, so the caller must
/// compare [`VerifiedConsentPublication::subject`].
///
/// # Errors
///
/// Returns `approval.attestation_invalid` when the handoff, the attestation or
/// the receipt is missing or malformed. The same code answers a key that is not
/// 32 bytes, a sink that disagrees with its reference, and a tag that does not
/// verify.
pub fn verify_consent_publication(
    entry: &PendingApproval,
    key_bytes: &[u8],
    binding: &AttestationBinding<'_>,
) -> Result<VerifiedConsentPublication, WalletError> {
    let invalid = |detail: &str| {
        WalletError::Approval(ApprovalFailure::AttestationInvalid {
            detail: detail.to_owned(),
        })
    };
    let publication = entry
        .consent_publication
        .as_ref()
        .ok_or_else(|| invalid("the consent publication is missing"))?;
    let key: &[u8; 32] = key_bytes
        .try_into()
        .map_err(|_| invalid("the attestation key is not 32 bytes"))?;
    let attestation = entry
        .attestation_blob_b64
        .as_deref()
        .and_then(|blob| {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(blob)
                .ok()
        })
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| invalid("the consent publication has no attestation"))?;
    let receipt = entry
        .mainnet_presence
        .as_ref()
        .and_then(super::presence::PresenceReceipt::digest)
        .ok_or_else(|| invalid("the consent publication has no receipt"))?;
    if (publication.sink == PublicationSink::Queued) != publication.outbox_row.is_some() {
        return Err(invalid(
            "the consent publication sink and reference disagree",
        ));
    }
    let facts = PublicationFacts {
        binding,
        entry,
        subject: publication.subject,
        attestation,
        receipt,
    };
    let input = publication_input(&facts, publication.outbox_row.as_ref());
    publication_mac(key, &input)
        .verify_slice(&publication.tag)
        .map_err(|_| invalid("the consent publication does not verify"))?;
    Ok(VerifiedConsentPublication {
        outbox_row: publication.outbox_row,
        subject: publication.subject,
    })
}

#[cfg(test)]
#[path = "publication_tests.rs"]
mod tests;
