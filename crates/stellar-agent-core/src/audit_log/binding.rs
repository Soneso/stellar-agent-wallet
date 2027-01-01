//! The audit binding: which log a persisted profile writes.
//!
//! A binding pairs the digest of the lexically normalized log path with the
//! keyring coordinate of the audit key. The tip anchor derives its own keyring
//! coordinate from both, so a profile file that changes either one points at an
//! anchor that was never stored, which would disarm the rollback guard. The
//! keyring therefore records the pair at
//! [`KeyringEntryRef::default_audit_binding`], and a keyed use of a profile
//! whose pair differs refuses with `audit.log_binding_changed`.
//!
//! This module builds, renders, parses, and compares bindings. The store and
//! the refusal live in `stellar-agent-network`.
//!
//! # Wire form
//!
//! ```text
//! {"version":1,"log_path_sha256":"<64 lowercase hex>","audit_key":{"service":"...","account":"..."}}
//! ```
//!
//! Parsing is strict: the version is exactly 1, the digest is 64 lowercase hex
//! characters, and no other key is accepted at either level.
//!
//! # Limits
//!
//! A deleted binding is recorded again from the profile file at the next
//! successful use under [`BindingCheck::Enforce`]. [`super::tip_anchor`] states
//! what write access to the keyring's storage allows.
//!
//! The record's coordinate derives from the profile name alone. Two data roots
//! that share one keyring therefore refuse each other's profile of the same
//! name, unless both profiles name the same log path and the same audit key.

use serde::{Deserialize, Serialize};

use crate::profile::schema::{KeyringEntryRef, Profile};

use super::tip_anchor::log_path_sha256;

const BINDING_WIRE_VERSION: u32 = 1;

/// The log a profile writes, as the keyring records it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditBinding {
    /// The [`log_path_sha256`] of the profile's `audit_log_path`.
    pub log_path_sha256: [u8; 32],
    /// The profile's audit chain-root key coordinate.
    pub audit_key: KeyringEntryRef,
}

/// Whether a keyed writer may record an absent binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingCheck {
    /// For ordinary keyed use of a persisted profile: an absent binding is
    /// recorded from the profile, an equal one continues, and any other refuses.
    Enforce,
    /// For a synthesized profile, an inspection, or a recovery command: an
    /// absent binding continues without being recorded, an equal one continues,
    /// and any other refuses.
    CheckOnly,
}

/// Whether the profile's audit binding was already recorded when a keyed use
/// of its log began.
///
/// An ordinary keyed use records an absent binding only once the audit key has
/// loaded, and a key rotation only once it has opened the log. A recorded one
/// therefore shows an earlier keyed use, which
/// [`PriorAnchoring`](super::tip_anchor::PriorAnchoring) takes as evidence of a
/// missing anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingHistory {
    /// No binding was recorded before the current use.
    NotRecorded,
    /// A binding equal to the profile's was recorded before the current use.
    Recorded,
}

/// A stored binding that is not a well-formed version 1 record.
///
/// Carries no part of the stored value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuditBindingParseError {
    /// The value is not the JSON object of the wire form.
    #[error("audit binding: the record is not a version 1 binding object")]
    Malformed,
    /// The record carries a version other than 1.
    #[error("audit binding: the record version is not 1")]
    Version,
    /// The path digest is not 64 lowercase hex characters.
    #[error("audit binding: the path digest is not 64 lowercase hex characters")]
    PathDigest,
}

/// How a stored record compares with the profile's binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedBinding {
    /// Nothing is recorded.
    Absent,
    /// The record equals the profile's binding.
    Equal,
    /// The record parses and differs from the profile's binding.
    Changed(AuditBinding),
    /// The record does not parse.
    Unparseable,
}

impl RecordedBinding {
    /// Compares a raw stored record with `expected`.
    #[must_use]
    pub fn classify(raw: Option<&str>, expected: &AuditBinding) -> Self {
        match raw {
            None => Self::Absent,
            Some(raw) => match AuditBinding::parse(raw) {
                Ok(recorded) if &recorded == expected => Self::Equal,
                Ok(recorded) => Self::Changed(recorded),
                Err(_) => Self::Unparseable,
            },
        }
    }

    /// Whether a keyed writer refuses this record.
    #[must_use]
    pub fn refuses(&self) -> bool {
        matches!(self, Self::Changed(_) | Self::Unparseable)
    }

    /// What this record says about earlier keyed use of the profile's log.
    ///
    /// A changed or unparseable record says nothing about the log the profile
    /// names now, so it counts as not recorded.
    #[must_use]
    pub fn history(&self) -> BindingHistory {
        match self {
            Self::Equal => BindingHistory::Recorded,
            Self::Absent | Self::Changed(_) | Self::Unparseable => BindingHistory::NotRecorded,
        }
    }

    /// The wire label an operator-facing report uses for this record.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Equal => "equal",
            Self::Changed(_) => "changed",
            Self::Unparseable => "unreadable",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAuditKey {
    service: String,
    account: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBinding {
    version: u32,
    log_path_sha256: String,
    audit_key: WireAuditKey,
}

impl AuditBinding {
    /// Builds the binding a profile's log path and audit-key coordinate imply.
    #[must_use]
    pub fn for_profile(profile: &Profile) -> Self {
        Self {
            log_path_sha256: log_path_sha256(&profile.audit_log_path),
            audit_key: profile.audit_log_hash_chain_key_id.clone(),
        }
    }

    /// Renders the wire form of the module documentation.
    #[must_use]
    pub fn to_keyring_value(&self) -> String {
        let wire = WireBinding {
            version: BINDING_WIRE_VERSION,
            log_path_sha256: crate::hex::encode(&self.log_path_sha256),
            audit_key: WireAuditKey {
                service: self.audit_key.service.clone(),
                account: self.audit_key.account.clone(),
            },
        };
        // Serializing a struct of strings and an integer cannot fail.
        serde_json::to_string(&wire).unwrap_or_default()
    }

    /// Parses the wire form strictly.
    ///
    /// # Errors
    ///
    /// [`AuditBindingParseError`] naming the malformed part, never echoing the
    /// value.
    pub fn parse(value: &str) -> Result<Self, AuditBindingParseError> {
        let wire: WireBinding =
            serde_json::from_str(value).map_err(|_| AuditBindingParseError::Malformed)?;
        if wire.version != BINDING_WIRE_VERSION {
            return Err(AuditBindingParseError::Version);
        }
        let log_path_sha256 = crate::hex::decode_lower_hex32(&wire.log_path_sha256)
            .map_err(|_| AuditBindingParseError::PathDigest)?;
        Ok(Self {
            log_path_sha256,
            audit_key: KeyringEntryRef::new(wire.audit_key.service, wire.audit_key.account),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test-only")]

    use super::*;

    fn profile(path: &str) -> Profile {
        let mut profile = Profile::builder_testnet_named("alice", "s", "a", "n", "a").build();
        profile.audit_log_path = std::path::PathBuf::from(path);
        profile
    }

    #[test]
    #[serial_test::serial]
    fn the_wire_form_is_the_documented_json() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let binding = AuditBinding::for_profile(&profile("/var/log/alice.jsonl"));
        let value: serde_json::Value =
            serde_json::from_str(&binding.to_keyring_value()).expect("JSON");
        let digest = crate::hex::encode(&log_path_sha256(std::path::Path::new(
            "/var/log/alice.jsonl",
        )));
        assert_eq!(
            value,
            serde_json::json!({
                "version": 1,
                "log_path_sha256": digest,
                "audit_key": {
                    "service": "stellar-agent-audit-alice",
                    "account": "default"
                }
            })
        );
        assert!(
            binding
                .to_keyring_value()
                .starts_with("{\"version\":1,\"log_path_sha256\":\"")
        );
    }

    #[test]
    #[serial_test::serial]
    fn the_digest_follows_the_lexically_normalized_path() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let plain = AuditBinding::for_profile(&profile("/var/log/alice.jsonl"));
        let dotted = AuditBinding::for_profile(&profile("/var/log/./x/../alice.jsonl"));
        let other = AuditBinding::for_profile(&profile("/var/log/bob.jsonl"));
        assert_eq!(plain, dotted);
        assert_ne!(plain, other);
    }

    #[test]
    #[serial_test::serial]
    fn parsing_is_strict() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let good = AuditBinding::for_profile(&profile("/a.jsonl")).to_keyring_value();
        assert!(AuditBinding::parse(&good).is_ok());
        let upper = good.replace(
            &crate::hex::encode(&log_path_sha256(std::path::Path::new("/a.jsonl"))),
            &crate::hex::encode(&log_path_sha256(std::path::Path::new("/a.jsonl"))).to_uppercase(),
        );
        for (bad, expected) in [
            (String::new(), AuditBindingParseError::Malformed),
            ("not json".to_owned(), AuditBindingParseError::Malformed),
            (
                good.replace("\"version\":1", "\"version\":2"),
                AuditBindingParseError::Version,
            ),
            (
                good.replace("}}", "},\"extra\":1}"),
                AuditBindingParseError::Malformed,
            ),
            (
                good.replace("\"account\"", "\"extra\":\"x\",\"account\""),
                AuditBindingParseError::Malformed,
            ),
            (upper, AuditBindingParseError::PathDigest),
            (
                good.replace("\"log_path_sha256\":\"", "\"log_path_sha256\":\"0"),
                AuditBindingParseError::PathDigest,
            ),
        ] {
            assert_eq!(AuditBinding::parse(&bad), Err(expected), "{bad}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn classification_covers_every_record() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let expected = AuditBinding::for_profile(&profile("/a.jsonl"));
        let other = AuditBinding::for_profile(&profile("/b.jsonl"));
        assert_eq!(
            RecordedBinding::classify(None, &expected),
            RecordedBinding::Absent
        );
        assert_eq!(
            RecordedBinding::classify(Some(&expected.to_keyring_value()), &expected),
            RecordedBinding::Equal
        );
        assert_eq!(
            RecordedBinding::classify(Some(&other.to_keyring_value()), &expected),
            RecordedBinding::Changed(other)
        );
        assert_eq!(
            RecordedBinding::classify(Some("garbage"), &expected),
            RecordedBinding::Unparseable
        );
        let mut rekeyed = profile("/a.jsonl");
        rekeyed.audit_log_hash_chain_key_id = KeyringEntryRef::new("svc", "acct");
        assert!(
            RecordedBinding::classify(
                Some(&AuditBinding::for_profile(&rekeyed).to_keyring_value()),
                &expected
            )
            .refuses()
        );
    }
}
