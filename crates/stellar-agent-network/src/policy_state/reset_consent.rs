//! The latest verified owner authorization consumed by a window reset.

use stellar_agent_core::profile::owner_key::owner_key_fingerprint;

use super::WindowStoreError;
use super::store::{ResetRecord, WIRE_VERSION_OPERATIONS, WireFile};
use stellar_agent_core::hex::{SHA256_HEX_LEN, is_lower_hex};

/// The longest reset request identifier, in bytes.
const RESET_REQUEST_ID_MAX_BYTES: usize = 128;

/// The latest committed reset authorization. Older ones are not kept: a reset
/// statement binds a fresh store challenge, so an older signature cannot verify
/// again.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResetConsentRecord {
    pub(super) request_id: String,
    pub(super) statement_digest: String,
    pub(super) owner_key_fingerprint: String,
    pub(super) consumed_at_ms: u64,
}

/// A consent whose owner matched and whose signature verified. The caller builds
/// it only after both checks.
pub(super) struct VerifiedResetConsent {
    request_id: String,
    statement_digest: [u8; 32],
    owner: [u8; 32],
}

impl VerifiedResetConsent {
    pub(super) fn new(record: &ResetRecord<'_>, owner: [u8; 32]) -> Self {
        Self {
            request_id: record.request_id.to_owned(),
            statement_digest: record.statement_digest(),
            owner,
        }
    }
}

pub(super) struct ResetConsents;

impl ResetConsents {
    pub(super) fn validate(wire: &WireFile) -> Result<(), WindowStoreError> {
        let Some(record) = &wire.reset_consent else {
            return Ok(());
        };
        if wire.version < WIRE_VERSION_OPERATIONS {
            return Err(invalid_reset_consent());
        }
        validate_record(record)
    }

    /// The consent record of the reset successor: the new one, or the stored one for
    /// a reset without an owner signature.
    ///
    /// # Errors
    ///
    /// [`WindowStoreError::ResetConsentReplayed`] when the stored record already
    /// carries the request id.
    pub(super) fn on_reset(
        wire: Option<&WireFile>,
        verified: Option<VerifiedResetConsent>,
        now_ms: u64,
    ) -> Result<Option<ResetConsentRecord>, WindowStoreError> {
        let previous = wire.and_then(|wire| wire.reset_consent.as_ref());
        let Some(verified) = verified else {
            return Ok(previous.cloned());
        };
        if previous.is_some_and(|record| record.request_id == verified.request_id) {
            return Err(WindowStoreError::ResetConsentReplayed);
        }
        let record = ResetConsentRecord {
            request_id: verified.request_id,
            statement_digest: stellar_agent_core::hex::encode(&verified.statement_digest),
            owner_key_fingerprint: owner_key_fingerprint(&verified.owner),
            consumed_at_ms: now_ms,
        };
        validate_record(&record)?;
        Ok(Some(record))
    }
}

fn invalid_reset_consent() -> WindowStoreError {
    WindowStoreError::Invalid {
        detail: "invalid reset consent record".into(),
    }
}

fn validate_record(record: &ResetConsentRecord) -> Result<(), WindowStoreError> {
    if record.request_id.is_empty()
        || record.request_id.len() > RESET_REQUEST_ID_MAX_BYTES
        || !record.request_id.bytes().all(|c| c.is_ascii_graphic())
        || !is_lower_hex(&record.statement_digest, SHA256_HEX_LEN)
        || !record
            .owner_key_fingerprint
            .strip_prefix("sha256:")
            .is_some_and(|value| is_lower_hex(value, 32))
        || record.consumed_at_ms == 0
    {
        return Err(invalid_reset_consent());
    }
    Ok(())
}
