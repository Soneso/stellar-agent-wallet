//! The keyring record of spent approvals. It outlives the editable pending
//! file, so a restored copy of that file cannot replay an approval.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};

/// Most live records under one keyring entry. Profiles that share an
/// attestation key entry share this capacity.
///
/// The bound comes from the 2560-byte value limit of Windows Credential
/// Manager. Sixteen records and the time floor encode to 867 characters, which
/// fit as UTF-16.
pub const MAX_SPENT_RULE_APPROVALS: usize = 16;

/// Length of the time floor and of each expiry, as big-endian `u64`.
const FLOOR_BYTES: usize = 8;
const MARKER_BYTES: usize = 32;
const RECORD_BYTES: usize = MARKER_BYTES + FLOOR_BYTES;

/// Appends the big-endian `u64` byte length of `value`, then `value`.
pub(super) fn update_u64_len_prefixed(hash: &mut Sha256, value: &[u8]) {
    hash.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
    hash.update(value);
}

fn spent_marker(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    for part in parts {
        update_u64_len_prefixed(&mut hash, part);
    }
    hash.finalize().into()
}

/// The marker of a spent approval nonce. It needs no part of the pending entry,
/// so consumption stays provable after the entry is collected.
#[must_use]
pub fn approval_nonce_spent_marker(
    profile: &str,
    chain_id: &str,
    approval_nonce: &str,
) -> [u8; 32] {
    spent_marker(
        b"stellar-agent-approval-nonce-spent:v1\0",
        &[
            profile.as_bytes(),
            chain_id.as_bytes(),
            approval_nonce.as_bytes(),
        ],
    )
}

/// The marker of a spent rule approval and its proposal. Its domain differs
/// from [`approval_nonce_spent_marker`].
#[must_use]
pub fn rule_approval_spent_marker(
    profile: &str,
    chain_id: &str,
    approval_nonce: &str,
    proposal_sha256: &[u8; 32],
) -> [u8; 32] {
    spent_marker(
        b"stellar-agent-rule-approval-spent:v1\0",
        &[
            profile.as_bytes(),
            chain_id.as_bytes(),
            approval_nonce.as_bytes(),
            proposal_sha256,
        ],
    )
}

/// Why a spent record cannot be used. No message contains a stored value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpentSetError {
    /// The value is not `v1.` with a time floor and complete records.
    #[error("spent rule approval record does not parse")]
    Malformed,
    /// The set has no room until a recorded approval expires.
    #[error("spent rule approval record is full")]
    Full,
    /// The backend refused the operation.
    #[error("spent rule approval record unavailable ({code})")]
    Unavailable {
        /// The backend's fixed error code.
        code: &'static str,
    },
}

/// The spent markers of one keyring entry with their expiries, and a time
/// floor.
///
/// The floor is the latest clock reading an insert saw, and it never moves
/// back. Pruning and [`Self::lapsed`] both use it. An approval whose record was
/// pruned therefore stays refused when the clock is set back before its expiry.
#[derive(Default)]
pub struct SpentSet {
    floor_unix_ms: u64,
    records: Vec<([u8; 32], u64)>,
}

impl SpentSet {
    /// Decodes a stored record; an absent value is the empty set.
    ///
    /// # Errors
    /// Returns [`SpentSetError::Malformed`] for any other text than
    /// [`Self::encode`] produces. The number of records is not checked against
    /// [`MAX_SPENT_RULE_APPROVALS`].
    pub fn parse(value: Option<&str>) -> Result<Self, SpentSetError> {
        let Some(value) = value else {
            return Ok(Self::default());
        };
        let payload = value.strip_prefix("v1.").ok_or(SpentSetError::Malformed)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| SpentSetError::Malformed)?;
        let (floor, records) = bytes
            .split_first_chunk::<FLOOR_BYTES>()
            .ok_or(SpentSetError::Malformed)?;
        let (records, remainder) = records.as_chunks::<RECORD_BYTES>();
        if !remainder.is_empty() {
            return Err(SpentSetError::Malformed);
        }
        let records = records
            .iter()
            .map(|record| {
                let mut marker = [0; MARKER_BYTES];
                marker.copy_from_slice(&record[..MARKER_BYTES]);
                let mut expiry = [0; FLOOR_BYTES];
                expiry.copy_from_slice(&record[MARKER_BYTES..]);
                (marker, u64::from_be_bytes(expiry))
            })
            .collect();
        Ok(Self {
            floor_unix_ms: u64::from_be_bytes(*floor),
            records,
        })
    }

    /// Whether `marker` is recorded. A pruned marker is absent, so also check
    /// [`Self::lapsed`] with the approval's expiry.
    #[must_use]
    pub fn contains(&self, marker: &[u8; 32]) -> bool {
        self.records.iter().any(|(stored, _)| stored == marker)
    }

    /// Whether an approval with this expiry must be refused because its record
    /// may already be pruned. The floor itself counts as lapsed.
    #[must_use]
    pub fn lapsed(&self, expires_at_unix_ms: u64) -> bool {
        expires_at_unix_ms <= self.floor_unix_ms
    }

    /// Raises the time floor to `now_unix_ms`, prunes the records that expired
    /// below it, and adds `marker`.
    ///
    /// Only memory changes: the caller stores [`Self::encode`]. A marker
    /// already present is added again, so check [`Self::contains`] first.
    ///
    /// # Errors
    /// Returns [`SpentSetError::Full`] when the live records reach
    /// [`MAX_SPENT_RULE_APPROVALS`]. The raised floor and the pruning stay in
    /// memory.
    pub fn insert(
        &mut self,
        marker: [u8; 32],
        expires_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<(), SpentSetError> {
        self.floor_unix_ms = self.floor_unix_ms.max(now_unix_ms);
        self.records
            .retain(|(_, expiry)| *expiry >= self.floor_unix_ms);
        if self.records.len() >= MAX_SPENT_RULE_APPROVALS {
            return Err(SpentSetError::Full);
        }
        self.records.push((marker, expires_at_unix_ms));
        Ok(())
    }

    /// Encodes `v1.` and the unpadded URL-safe base64 of the floor and the
    /// records.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(FLOOR_BYTES + self.records.len() * RECORD_BYTES);
        bytes.extend_from_slice(&self.floor_unix_ms.to_be_bytes());
        for (marker, expiry) in &self.records {
            bytes.extend_from_slice(marker);
            bytes.extend_from_slice(&expiry.to_be_bytes());
        }
        format!("v1.{}", URL_SAFE_NO_PAD.encode(bytes))
    }
}

/// Protected storage of one spent record.
///
/// Writers hold the lock of the keyring entry from [`Self::load`] to
/// [`Self::store`]; otherwise two writers can lose a marker. A read without the
/// lock may refuse a replay, or prove that a consumed entry can be collected.
/// It must not authorize anything.
pub trait RuleApprovalSpentStore: Send + Sync {
    /// Reads the record; `None` means that no entry exists.
    ///
    /// # Errors
    /// Returns [`SpentSetError::Unavailable`] when the backend cannot be read.
    fn load(&self) -> Result<Option<String>, SpentSetError>;
    /// Replaces the record. Call it before the approval takes effect, so a
    /// crash cannot leave a used approval unrecorded.
    ///
    /// # Errors
    /// Returns [`SpentSetError::Unavailable`] when the backend refuses the
    /// write. A backend can replace the value and then fail, so the stored
    /// value is unknown after an error.
    fn store(&self, value: &str) -> Result<(), SpentSetError>;
}

/// In-memory spent record with independent read and write failure switches,
/// and a switch for a write that stores the value and then fails.
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Default)]
pub struct InMemoryRuleApprovalSpentStore {
    value: std::sync::Mutex<Option<String>>,
    /// Refuses reads while set.
    pub fail_read: std::sync::atomic::AtomicBool,
    /// Refuses writes while set.
    pub fail_write: std::sync::atomic::AtomicBool,
    /// Stores each write, then reports its failure, while set.
    pub fail_after_write: std::sync::atomic::AtomicBool,
}

#[cfg(any(test, feature = "test-helpers"))]
impl RuleApprovalSpentStore for InMemoryRuleApprovalSpentStore {
    fn load(&self) -> Result<Option<String>, SpentSetError> {
        if self.fail_read.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(SpentSetError::Unavailable { code: "test.read" });
        }
        self.value
            .lock()
            .map(|value| value.clone())
            .map_err(|_| SpentSetError::Unavailable { code: "test.lock" })
    }

    fn store(&self, value: &str) -> Result<(), SpentSetError> {
        if self.fail_write.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(SpentSetError::Unavailable { code: "test.write" });
        }
        *self
            .value
            .lock()
            .map_err(|_| SpentSetError::Unavailable { code: "test.lock" })? =
            Some(value.to_owned());
        if self
            .fail_after_write
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(SpentSetError::Unavailable {
                code: "test.after_write",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn nonce_markers_are_domain_separated_and_use_the_existing_layout() {
        let marker = approval_nonce_spent_marker("unit", "stellar:testnet", "nonce");
        assert_eq!(
            crate::hex::encode(&marker),
            "c44d05b8571a99d4e5aa13bf9335bd803eeae503012c1bc983880df7a070e124"
        );
        assert_ne!(
            marker,
            rule_approval_spent_marker("unit", "stellar:testnet", "nonce", &[7; 32])
        );
        for (profile, chain, nonce) in [
            ("other", "stellar:testnet", "nonce"),
            ("unit", "stellar:mainnet", "nonce"),
            ("unit", "stellar:testnet", "other"),
        ] {
            assert_ne!(marker, approval_nonce_spent_marker(profile, chain, nonce));
        }
        assert_ne!(
            approval_nonce_spent_marker("ab", "c", "d"),
            approval_nonce_spent_marker("a", "bc", "d")
        );
        let old = rule_approval_spent_marker("unit", "stellar:testnet", "nonce", &[7; 32]);
        let mut set = SpentSet::default();
        set.insert(old, 100, 1).unwrap();
        let before = set.encode();
        set.insert(marker, 100, 1).unwrap();
        let parsed = SpentSet::parse(Some(&set.encode())).unwrap();
        assert!(parsed.contains(&old));
        assert!(parsed.contains(&marker));
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(set.encode().strip_prefix("v1.").unwrap())
                .unwrap()
                .len(),
            88
        );
        assert_eq!(SpentSet::parse(Some(&before)).unwrap().encode(), before);
    }

    #[test]
    fn the_marker_covers_every_input() {
        let marker = rule_approval_spent_marker("unit", "stellar:testnet", "nonce", &[7; 32]);
        assert_eq!(
            crate::hex::encode(&marker),
            "3d109ff90c291a422e7128d744ee5fe8ca30adc6e167c70866105807e406cef8"
        );
        assert_ne!(
            marker,
            rule_approval_spent_marker("other", "stellar:testnet", "nonce", &[7; 32])
        );
        assert_ne!(
            marker,
            rule_approval_spent_marker("unit", "stellar:other", "nonce", &[7; 32])
        );
        assert_ne!(
            marker,
            rule_approval_spent_marker("unit", "stellar:testnet", "other", &[7; 32])
        );
        for i in 0..32 {
            let mut digest = [7; 32];
            digest[i] ^= 1;
            assert_ne!(
                marker,
                rule_approval_spent_marker("unit", "stellar:testnet", "nonce", &digest)
            );
        }
        assert_ne!(
            rule_approval_spent_marker("ab", "c", "nonce", &[7; 32]),
            rule_approval_spent_marker("a", "bc", "nonce", &[7; 32])
        );
    }

    #[test]
    fn a_set_round_trips_and_prunes_expired_records() {
        let mut set = SpentSet::parse(None).unwrap();
        assert_eq!(set.encode(), "v1.AAAAAAAAAAA");
        set.insert([1; 32], 9, 0).unwrap();
        set.insert([2; 32], 10, 0).unwrap();
        let mut restored = SpentSet::parse(Some(&set.encode())).unwrap();
        assert!(restored.contains(&[1; 32]));
        restored.insert([3; 32], 20, 10).unwrap();
        assert!(!restored.contains(&[1; 32]));
        assert!(restored.contains(&[2; 32]));
        assert!(restored.contains(&[3; 32]));
        assert_eq!(
            SpentSet::parse(Some(&restored.encode())).unwrap().encode(),
            restored.encode()
        );
    }

    #[test]
    fn a_full_set_refuses_an_insert() {
        let mut set = SpentSet::default();
        for i in 0..MAX_SPENT_RULE_APPROVALS {
            set.insert([i as u8; 32], 10, 0).unwrap();
        }
        assert_eq!(set.encode().len(), 867);
        assert!(set.encode().encode_utf16().count() * 2 < 2560);
        assert_eq!(set.insert([99; 32], 20, 10), Err(SpentSetError::Full));
        assert!(!set.contains(&[99; 32]));
        set.insert([99; 32], 20, 11).unwrap();
        assert!(set.contains(&[99; 32]));
    }

    #[test]
    fn a_malformed_value_is_not_an_empty_set() {
        let short_record = format!("v1.{}", URL_SAFE_NO_PAD.encode([0; 47]));
        for value in [
            "",
            "v2.",
            "v1.",
            "v1.!!!",
            "v1.AA",
            "v1.AA==",
            short_record.as_str(),
        ] {
            assert!(matches!(
                SpentSet::parse(Some(value)),
                Err(SpentSetError::Malformed)
            ));
        }
    }

    #[test]
    fn the_time_floor_outlives_a_pruned_record_and_never_moves_back() {
        let mut set = SpentSet::default();
        set.insert([1; 32], 100, 10).unwrap();
        assert!(!set.lapsed(100));
        set.insert([2; 32], 500, 101).unwrap();
        let mut restored = SpentSet::parse(Some(&set.encode())).unwrap();
        assert!(!restored.contains(&[1; 32]));
        assert!(restored.lapsed(100));
        assert!(restored.lapsed(101));
        assert!(!restored.lapsed(102));
        restored.insert([3; 32], 600, 50).unwrap();
        assert!(restored.lapsed(101));
        assert!(restored.contains(&[2; 32]));
    }
}
