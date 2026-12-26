//! The types that authorizations, their ledger records and their refusals
//! share.

use rand_core::{OsRng, RngCore as _};
use serde::{Deserialize, Serialize};

/// The identity of one authorization.
///
/// It is random. The mint draws it again under the store lock when a retained
/// record of the store already has it. It also names the window reservation of
/// the authorization.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AuthorizationId([u8; 32]);

impl AuthorizationId {
    /// The identity with these bytes.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The stored form: 64 lowercase hex characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        stellar_agent_core::hex::encode(&self.0)
    }

    /// Accepts lowercase only, so that each identity has one stored form.
    fn from_hex(hex: &str) -> Option<Self> {
        if hex.len() != 64 || hex.bytes().any(|b| b.is_ascii_uppercase()) {
            return None;
        }
        stellar_agent_core::hex::decode_hex32(hex).ok().map(Self)
    }

    pub(crate) fn random() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }
}

impl Serialize for AuthorizationId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for AuthorizationId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::from_hex(&text)
            .ok_or_else(|| serde::de::Error::custom("expected 64 lowercase hex characters"))
    }
}

impl std::fmt::Debug for AuthorizationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hex = self.to_hex();
        write!(f, "AuthorizationId({}…)", &hex[..8])
    }
}

/// What an authorization permits.
///
/// The discriminants are stored in the content digest and must not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum AuthorizationDomain {
    /// Sign a classic transaction. The digest subject is the unsigned
    /// transaction hash.
    Transaction = 1,
    /// Sign the inner transaction of a fee bump. The digest subject is its
    /// hash.
    FeeBumpInner = 2,
    /// Sign the outer transaction of a fee bump. The digest subject is its
    /// hash.
    FeeBumpOuter = 3,
    /// Submit a signed fee bump. The digest subject is the outer hash.
    FeeBumpSubmit = 4,
    /// Release a signed x402 payment. The digest subject is the SHA-256 of the
    /// final envelope's base64 text.
    X402Submit = 5,
    /// Sign the Soroban authorization of an x402 payment. The digest subject is
    /// the intent digest.
    Soroban = 6,
    /// Sign a SEP-10 challenge. The digest subject is the digest of its
    /// content.
    Message = 7,
}

/// The window entries an authorization holds from its mint on.
#[allow(
    clippy::enum_variant_names,
    reason = "variant names match the frozen domain table"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldOwner {
    /// The entries of the moved value.
    ValueHolds,
    /// The entries of the fee, for the fee payer.
    FeeHolds,
    /// Nothing, because another authorization holds the value or no value
    /// moves.
    NoHolds,
}

impl AuthorizationDomain {
    #[must_use]
    pub(in crate::checked) fn tag(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub(crate) fn hold_owner(self) -> HoldOwner {
        match self {
            Self::Transaction | Self::FeeBumpInner | Self::Soroban => HoldOwner::ValueHolds,
            Self::FeeBumpOuter => HoldOwner::FeeHolds,
            Self::FeeBumpSubmit | Self::X402Submit | Self::Message => HoldOwner::NoHolds,
        }
    }
}

/// The command or tool an authorization is minted for.
///
/// Every use compares it, so an authorization for one command never serves
/// another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CheckedConsumer {
    /// CLI `pay`.
    CliPay,
    /// CLI `claim`.
    CliClaim,
    /// CLI `accounts create`.
    CliCreateAccount,
    /// CLI `trustline`.
    CliTrustline,
    /// MCP `stellar_pay_commit`.
    McpPay,
    /// MCP `stellar_claim_commit`.
    McpClaim,
    /// MCP `stellar_create_account_commit`.
    McpCreateAccount,
    /// MCP `stellar_trustline_commit`.
    McpTrustline,
    /// MCP `x402_create_payment`.
    X402Create,
    /// MCP `x402_authenticated_payment`.
    X402Authenticated,
}

/// The role in which a key signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SignerRole {
    /// The enrolled agent signer.
    AgentSigner,
    /// The payer of a fee bump, which is the enrolled agent key.
    FeePayer,
    /// The ephemeral key of a SEP-10 session.
    Sep10Ephemeral,
}

impl SignerRole {
    #[must_use]
    pub(in crate::checked) fn tag(self) -> u8 {
        match self {
            Self::AgentSigner => 1,
            Self::FeePayer => 2,
            Self::Sep10Ephemeral => 3,
        }
    }
}

/// The domains and the server key of a SEP-10 session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageDomain {
    /// The home domain the session is for.
    pub home_domain: String,
    /// The web authentication domain.
    pub web_auth_domain: String,
    /// The server's signing key, stored as lowercase hex.
    #[serde(with = "crate::checked::types::hex32")]
    pub server_key: [u8; 32],
}

/// The state of the audit log at one verification.
///
/// A consumer must read it at the time of use from
/// [`verified_tip_facts`](stellar_agent_core::audit_log::AuditWriter::verified_tip_facts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditFacts {
    /// The hash that the first entry of the active file links to. It identifies
    /// the file.
    pub(crate) segment: [u8; 32],
    /// The digest of the path of the active log.
    pub log_path_digest: [u8; 32],
    /// The number of entries, read only while the anchor covers the last one.
    pub anchored_count: u64,
}

/// The digests a consumer computed again from the action it is about to
/// perform.
///
/// The ledger compares them with the record at the consumption, so an
/// authorization cannot pay for a changed action. The values alone grant no
/// authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecomputedFacts {
    /// The content digest of the action.
    pub(crate) content_digest: [u8; 32],
    /// The digest of the entries the action holds.
    pub(crate) entries_digest: [u8; 32],
    /// The current audit facts.
    pub(crate) audit: AuditFacts,
}

/// Stores 32 bytes as 64 lowercase hex characters and refuses every other form.
pub(crate) mod hex32 {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(value: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&stellar_agent_core::hex::encode(value))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        if text.len() != 64 || text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(serde::de::Error::custom(
                "expected 64 lowercase hex characters",
            ));
        }
        stellar_agent_core::hex::decode_hex32(&text)
            .map_err(|_| serde::de::Error::custom("expected 64 lowercase hex characters"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use super::*;

    /// The table of domains, generated from the enum: tag, domain, and hold
    /// owner. The ledger, the digests, and the consumers agree on exactly
    /// these seven rows.
    #[test]
    fn the_domain_table_is_frozen() {
        let domains = [
            AuthorizationDomain::Transaction,
            AuthorizationDomain::FeeBumpInner,
            AuthorizationDomain::FeeBumpOuter,
            AuthorizationDomain::FeeBumpSubmit,
            AuthorizationDomain::X402Submit,
            AuthorizationDomain::Soroban,
            AuthorizationDomain::Message,
        ];
        let rows: Vec<String> = domains
            .iter()
            .map(|domain| {
                format!(
                    "{} | {:?} | {:?}",
                    domain.tag(),
                    domain,
                    domain.hold_owner()
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                "1 | Transaction | ValueHolds",
                "2 | FeeBumpInner | ValueHolds",
                "3 | FeeBumpOuter | FeeHolds",
                "4 | FeeBumpSubmit | NoHolds",
                "5 | X402Submit | NoHolds",
                "6 | Soroban | ValueHolds",
                "7 | Message | NoHolds",
            ]
        );
    }

    #[test]
    fn identities_round_trip_their_stored_form() {
        let id = AuthorizationId::random();
        assert_eq!(AuthorizationId::from_hex(&id.to_hex()), Some(id));
        assert_eq!(
            AuthorizationId::from_hex(&id.to_hex().to_ascii_uppercase()),
            None
        );
        assert_eq!(AuthorizationId::from_hex("ab"), None);
        assert_ne!(AuthorizationId::random(), id);
        let shown = format!("{id:?}");
        assert!(
            shown.starts_with("AuthorizationId(") && shown.len() < 30,
            "{shown}"
        );
    }
}
