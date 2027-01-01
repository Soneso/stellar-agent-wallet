//! Audit-log event schema: the event kinds and the field types they carry.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::signer_set::{BaselineReason, SignerPubkey};
use crate::observability::RedactedStrkey;

/// Decimal-string wire form for `i128` fields of [`EventKind`] rows.
///
/// serde buffers an internally tagged enum before it picks the variant, and
/// that buffer cannot hold an `i128`, so a bare field fails to deserialize.
/// The string also keeps amounts above 2^53 exact for readers that parse JSON
/// numbers as doubles.
mod i128_decimal_str {
    use serde::{Deserialize, Deserializer};

    pub(super) use crate::wire_stroops::i128::serialize;

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<i128, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse::<i128>()
            .map_err(|_| serde::de::Error::custom("invalid decimal i128"))
    }
}

/// Decimal-string wire form for `Option<i128>` fields; see `i128_decimal_str`.
mod i128_decimal_str_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S>(value: &Option<i128>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(v) => serializer.serialize_some(&v.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<i128>, D::Error>
    where
        D: Deserializer<'de>,
    {
        match Option::<String>::deserialize(deserializer)? {
            Some(s) => s
                .parse::<i128>()
                .map(Some)
                .map_err(|_| serde::de::Error::custom("invalid decimal i128")),
            None => Ok(None),
        }
    }
}

/// The policy outcome an audit entry records.
///
/// The serialized form is `"allow"`, `{"deny":"<reason>"}` or
/// `"require_approval"`. [`fmt::Display`] renders a denial as
/// `deny:<reason>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PolicyDecision {
    /// The policy engine allowed the operation.
    Allow,
    /// The policy engine denied the operation, for the reason code it carries.
    #[serde(rename = "deny")]
    Deny(String),
    /// The policy engine requires explicit user approval.
    RequireApproval,
}

impl fmt::Display for PolicyDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => write!(f, "allow"),
            Self::Deny(reason) => write!(f, "deny:{reason}"),
            Self::RequireApproval => write!(f, "require_approval"),
        }
    }
}

// ── ContractKind ─────────────────────────────────────────────────────────────

/// Which contract kind triggered an override or drift event.
///
/// Closed two-value set, mirrors the `contract_kind` field on
/// [`EventKind::SaMutableContractOverride`] and
/// [`EventKind::SaUnknownContractOverride`].
///
/// # Schema additivity
///
/// `#[non_exhaustive]` posture allows future kinds to be added without breaking
/// existing `match` arms in downstream consumers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ContractKind {
    /// WebAuthn / signature verifier contract.
    Verifier,
    /// Threshold-policy contract.
    Policy,
}

impl fmt::Display for ContractKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verifier => f.write_str("verifier"),
            Self::Policy => f.write_str("policy"),
        }
    }
}

// ── WasmHashPin ───────────────────────────────────────────────────────────────

/// The full 32-byte SHA-256 hash of a Wasm executable, as a verifier or
/// policy pin records it.
///
/// Two pins are equal exactly when all 32 bytes are equal; a pin never
/// carries a truncated hash. [`Self::first8_display`] renders the first
/// eight bytes for labeled display fields, and no such projection is
/// compared or turned back into a pin.
///
/// # Wire form
///
/// Exactly 64 lowercase hexadecimal characters. [`Self::parse`] and the
/// `Deserialize` implementation refuse any other length, a character that
/// is not a hexadecimal digit, and uppercase digits.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::audit_log::WasmHashPin;
///
/// let pin = WasmHashPin::new([0x42; 32]);
/// let mut twin = [0x42; 32];
/// twin[8..].fill(0x43);
/// assert!(pin.matches(&[0x42; 32]));
/// assert!(!pin.matches(&twin));
/// assert_eq!(WasmHashPin::parse(&pin.to_hex()), Ok(pin));
/// assert!(WasmHashPin::parse("4242424242424242").is_err());
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WasmHashPin([u8; 32]);

/// Why a string is not the wire form of a [`WasmHashPin`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WasmHashPinParseError {
    /// The string is not 64 characters long.
    #[error("a Wasm hash pin is 64 lowercase hex characters, got {actual} characters")]
    InvalidLength {
        /// The length of the refused string in characters, or twice the byte
        /// length (the length of its hexadecimal form) for `TryFrom<&[u8]>`.
        actual: usize,
    },
    /// A character is not a lowercase hexadecimal digit.
    #[error("a Wasm hash pin is lowercase hex; offset {offset} is not a lowercase hex digit")]
    InvalidChar {
        /// Zero-based byte offset of the first refused character.
        offset: usize,
    },
}

impl WasmHashPin {
    /// Wraps the 32 bytes of a Wasm hash.
    #[must_use]
    pub const fn new(hash: [u8; 32]) -> Self {
        Self(hash)
    }

    /// Returns the 32 bytes of the pinned hash.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns `true` when `hash` equals the pinned hash in all 32 bytes.
    #[must_use]
    pub fn matches(&self, hash: &[u8; 32]) -> bool {
        self.0 == *hash
    }

    /// Returns the wire form: 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        crate::hex::encode(&self.0)
    }

    /// Returns the first eight bytes as 16 lowercase hexadecimal characters,
    /// for display fields whose name carries the `first8` label.
    #[must_use]
    pub fn first8_display(&self) -> String {
        crate::hex::wasm_hash_first8_hex(&self.0)
    }

    /// Parses the wire form.
    ///
    /// # Errors
    ///
    /// [`WasmHashPinParseError::InvalidLength`] when `text` is not 64
    /// characters, and [`WasmHashPinParseError::InvalidChar`] at the first
    /// character that is not a lowercase hexadecimal digit.
    pub fn parse(text: &str) -> Result<Self, WasmHashPinParseError> {
        let char_len = text.chars().count();
        if char_len != crate::hex::SHA256_HEX_LEN {
            return Err(WasmHashPinParseError::InvalidLength { actual: char_len });
        }
        crate::hex::decode_lower_hex32(text)
            .map(Self)
            .map_err(|error| match error {
                crate::hex::HexDecodeError::InvalidLength { .. } => {
                    let offset = text
                        .bytes()
                        .position(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        .unwrap_or(0);
                    WasmHashPinParseError::InvalidChar { offset }
                }
                crate::hex::HexDecodeError::InvalidChar { offset } => {
                    WasmHashPinParseError::InvalidChar { offset }
                }
            })
    }
}

impl From<[u8; 32]> for WasmHashPin {
    fn from(hash: [u8; 32]) -> Self {
        Self(hash)
    }
}

impl TryFrom<&[u8]> for WasmHashPin {
    type Error = WasmHashPinParseError;

    /// Accepts exactly 32 bytes; any other length is refused with
    /// [`WasmHashPinParseError::InvalidLength`] carrying twice the byte
    /// length, the length of its hexadecimal form.
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| WasmHashPinParseError::InvalidLength {
                actual: bytes.len().saturating_mul(2),
            })
    }
}

impl fmt::Display for WasmHashPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for WasmHashPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WasmHashPin({})", self.to_hex())
    }
}

impl Serialize for WasmHashPin {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for WasmHashPin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

// ── ExecutableRefPin ──────────────────────────────────────────────────────────

/// Install-time pin of a verifier or policy contract whose executable is a
/// CAP-85 external reference.
///
/// Such a contract runs the Wasm whose hash its owner stores under the
/// owner's executable-tag entry, and the owner can repoint that entry at any
/// time. The pin records which owner and tag the instance named at install
/// time and the full hash the tag resolved to, so the signing-time drift
/// check can refuse when the owner repoints the tag, the instance names a
/// different reference, or the executable is not a reference.
///
/// Carried by [`EventKind::SaContextRuleCreatedV2`] and
/// [`EventKind::SaContextRulePinsUpdatedV2`] beside the full hash lists, and
/// by the rule-install JSON envelopes.
///
/// # Rendering
///
/// Every field is already a bounded rendering: the owner is redacted
/// first-5-last-5, the tag is rendered through
/// [`crate::observability::untrusted_display_bounded`], and the key and hash
/// are hex. The derived `Debug` form therefore prints no unbounded
/// ledger-supplied bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutableRefPin {
    /// Executable owner, redacted first-5-last-5, or the unsupported-address
    /// placeholder for an address variant with no strkey form.
    pub owner_redacted: RedactedStrkey,
    /// Owner-chosen tag, rendered through
    /// [`crate::observability::untrusted_display_bounded`].
    pub tag: String,
    /// Lower-case hex of the full SHA-256 digest of the owner's
    /// executable-tag `LedgerKey` XDR
    /// ([`crate::sc_address::executable_tag_key_digest`]); identifies the
    /// owner and tag pair exactly.
    pub ref_key_hex: String,
    /// The full Wasm hash the tag resolved to at install time.
    pub resolved_hash: WasmHashPin,
}

impl ExecutableRefPin {
    /// Builds the pin for the external reference `owner` / `tag` that
    /// resolved to `resolved`, keeping all 32 bytes of `resolved`.
    ///
    /// # Errors
    ///
    /// Returns the XDR encoder's error from
    /// [`crate::sc_address::executable_tag_key_digest`].
    pub fn new(
        owner: &stellar_xdr::ScAddress,
        tag: &stellar_xdr::ScString,
        resolved: &[u8; 32],
    ) -> Result<Self, stellar_xdr::Error> {
        let ref_key = crate::sc_address::executable_tag_key_digest(owner, tag)?;
        Ok(Self {
            owner_redacted: RedactedStrkey::from_already_redacted(
                crate::sc_address::scaddress_redacted(owner),
            ),
            tag: crate::observability::untrusted_display_bounded(tag.0.as_vec()),
            ref_key_hex: crate::hex::encode(&ref_key),
            resolved_hash: WasmHashPin::new(*resolved),
        })
    }

    /// Returns `true` when every field has the shape [`Self::new`] produces:
    /// a 64-character lower-case hex reference key, a tag within
    /// [`crate::observability::UNTRUSTED_DISPLAY_MAX_BYTES`], and a redacted
    /// owner at most as long as the placeholder. The resolved hash is a
    /// [`WasmHashPin`], whose wire form deserialization already validates.
    ///
    /// Audit readers refuse a record holding a pin of any other shape.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        crate::hex::is_lower_hex(&self.ref_key_hex, crate::hex::SHA256_HEX_LEN)
            && bounded_display_fields(&self.tag, &self.owner_redacted)
    }
}

// ── ExecutableRefPinFirst8 ────────────────────────────────────────────────────

/// The executable-reference pin of a version-1 pin row
/// ([`EventKind::SaContextRuleCreated`] and
/// [`EventKind::SaContextRulePinsUpdated`]), which recorded only the first
/// eight bytes of the resolved hash.
///
/// The wallet reads such rows for inspection and never signs against them:
/// the audit reader reports a record holding a hash as incomplete, and the
/// signing check refuses it. Its serialization is the version-1 row's, byte
/// for byte, so existing rows keep their chain digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutableRefPinFirst8 {
    /// Executable owner, redacted first-5-last-5.
    pub owner_redacted: RedactedStrkey,
    /// Owner-chosen tag, bounded for display.
    pub tag: String,
    /// Lower-case hex of the full SHA-256 digest of the owner's
    /// executable-tag `LedgerKey` XDR.
    pub ref_key_hex: String,
    /// First eight bytes of the resolved hash, as 16 lower-case hex
    /// characters.
    pub resolved_hash_first8: String,
}

impl ExecutableRefPinFirst8 {
    /// Builds the version-1 pin for the external reference `owner` / `tag`
    /// that resolved to `resolved`, recording its first eight bytes. It
    /// builds version-1 rows for compatibility fixtures.
    ///
    /// # Errors
    ///
    /// Returns the XDR encoder's error from
    /// [`crate::sc_address::executable_tag_key_digest`].
    pub fn new(
        owner: &stellar_xdr::ScAddress,
        tag: &stellar_xdr::ScString,
        resolved: &[u8; 32],
    ) -> Result<Self, stellar_xdr::Error> {
        let full = ExecutableRefPin::new(owner, tag, resolved)?;
        Ok(Self {
            owner_redacted: full.owner_redacted,
            tag: full.tag,
            ref_key_hex: full.ref_key_hex,
            resolved_hash_first8: crate::hex::wasm_hash_first8_hex(resolved),
        })
    }

    /// Returns `true` when every field has the shape [`Self::new`] produces:
    /// a 64-character and a 16-character lower-case hex string, a tag within
    /// [`crate::observability::UNTRUSTED_DISPLAY_MAX_BYTES`], and a redacted
    /// owner no longer than the placeholder.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        crate::hex::is_lower_hex(&self.ref_key_hex, crate::hex::SHA256_HEX_LEN)
            && crate::hex::is_lower_hex(&self.resolved_hash_first8, 16)
            && bounded_display_fields(&self.tag, &self.owner_redacted)
    }
}

fn bounded_display_fields(tag: &str, owner_redacted: &RedactedStrkey) -> bool {
    tag.len() <= crate::observability::UNTRUSTED_DISPLAY_MAX_BYTES
        && owner_redacted.len() <= crate::sc_address::UNSUPPORTED_ADDRESS_PLACEHOLDER.len()
}

/// Returns `refs` unchanged when at least one entry is a pin, or an empty
/// list when every entry is `None`.
///
/// An executable-reference list on a pin row or an install envelope is
/// either aligned with its hash list or empty; recording an all-`None` list
/// as empty keeps rules without an external reference in the shortest form.
#[must_use]
pub fn executable_refs_or_empty<T>(refs: Vec<Option<T>>) -> Vec<Option<T>> {
    if refs.iter().all(Option::is_none) {
        Vec::new()
    } else {
        refs
    }
}

// ── PinsUpdateReason ──────────────────────────────────────────────────────────

/// The wallet mutation that changed a pinned rule's live verifier or policy
/// set.
///
/// Carried by [`EventKind::SaContextRulePinsUpdatedV2`], the row the wallet
/// writes, and by [`EventKind::SaContextRulePinsUpdated`]. The pin record of
/// a rule is one `SaContextRuleCreatedV2`, `SaContextRulePinsUpdatedV2`,
/// `SaContextRuleCreated` or `SaContextRulePinsUpdated` row, selected as
/// `AuditReader::find_latest_context_rule_pinned_hashes` documents; a
/// version 1 row that holds hashes is an incomplete record. This reason records which wallet verb wrote an update row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PinsUpdateReason {
    /// `smart-account migrate-verifier` replaced the rule's External signers
    /// on the source verifier with signers on the destination verifier.
    #[serde(rename = "verifier_migrated")]
    VerifierMigrated,
    /// `smart-account signers add` or `signers batch-add` added an External
    /// signer to the rule.
    #[serde(rename = "signer_added")]
    SignerAdded,
    /// `smart-account rules add-policy` attached a policy to the rule.
    #[serde(rename = "policy_added")]
    PolicyAdded,
    /// `smart-account rules remove-policy` detached a policy from the rule.
    #[serde(rename = "policy_removed")]
    PolicyRemoved,
    /// `smart-account signers refresh` pinned the live verifier of a rule
    /// whose pin record pinned none while the rule held an External signer.
    #[serde(rename = "baseline_refreshed")]
    BaselineRefreshed,
}

impl fmt::Display for PinsUpdateReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VerifierMigrated => f.write_str("verifier_migrated"),
            Self::SignerAdded => f.write_str("signer_added"),
            Self::PolicyAdded => f.write_str("policy_added"),
            Self::PolicyRemoved => f.write_str("policy_removed"),
            Self::BaselineRefreshed => f.write_str("baseline_refreshed"),
        }
    }
}

// ── VerifierAdvisoryKind ──────────────────────────────────────────────────────

/// Classification of the allowlist-advisory status for a verifier wasm hash.
///
/// Closed two-value set, carried by [`EventKind::SaVerifierAllowlistAdvisory`].
/// A typed enum rather than a `&'static str` discriminator so exhaustiveness is
/// compiler-enforced and serde round-trips are schema-stable.
///
/// # Schema additivity
///
/// `#[non_exhaustive]` allows future advisory classes to be added without
/// breaking existing `match` arms in downstream consumers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum VerifierAdvisoryKind {
    /// The verifier wasm hash has `VerifierAuditStatus::Revoked`.
    Revoked,
    /// The verifier wasm hash has `VerifierAuditStatus::Retired` (24-month
    /// rotation past `Revoked`; still an unconditional advisory trigger).
    Retired,
}

impl fmt::Display for VerifierAdvisoryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Revoked => f.write_str("revoked"),
            Self::Retired => f.write_str("retired"),
        }
    }
}

// ── SaInvocationResult ────────────────────────────────────────────────────────

/// Outcome tag for [`EventKind::SaRawInvocation`].
///
/// `#[non_exhaustive]` ensures adding a new outcome variant is non-breaking for
/// downstream `match` arms.
///
/// # Variant taxonomy
///
/// | Variant | When emitted | Example `SaError` |
/// |---|---|---|
/// | `Success` | on-chain confirmed | (none) |
/// | `PreSubmissionRefused` | before tx signed/sent | `SimulationFailed`, `AuditWriterPoisoned` |
/// | `OnChainRejected` | on-chain `__check_auth` reject | `Unauthorized`, `InvalidOperationState` |
/// | `PostSubmitVerificationFailed` | tx confirmed; post-submit check failed | `EventConfirmationMissing` |
///
/// `PostSubmitVerificationFailed` distinguishes the case where the transaction
/// was submitted and confirmed on-chain, but a subsequent integrity check (e.g.
/// OZ contract event-emission confirmation) did not find the expected evidence
/// in the transaction meta. This is observationally distinct from both a
/// pre-submission refusal (no tx sent) and an on-chain rejection (`__check_auth`
/// returned an error): the op MAY have executed on-chain, but the wallet cannot
/// verify it.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::audit_log::schema::SaInvocationResult;
///
/// let r = SaInvocationResult::Success;
/// let s = serde_json::to_string(&r).unwrap();
/// assert_eq!(s, r#""success""#);
///
/// let r = SaInvocationResult::PostSubmitVerificationFailed;
/// let s = serde_json::to_string(&r).unwrap();
/// assert_eq!(s, r#""post_submit_verification_failed""#);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SaInvocationResult {
    /// On-chain submission succeeded; auth-digest verified.
    Success,
    /// Pre-submission gate refused (matched `SaError` variant carried
    /// in the parent's `wire_code` field).
    PreSubmissionRefused,
    /// On-chain `__check_auth` rejected (`auth_digest_mismatch` class).
    OnChainRejected,
    /// Transaction submitted and confirmed on-chain, but a required post-submit
    /// integrity check failed (e.g. expected OZ contract event absent from tx
    /// meta).
    ///
    /// Wire form: `"post_submit_verification_failed"`.
    PostSubmitVerificationFailed,
}

/// Audit-wire mirror of [`ActionKind`](crate::policy::v1::value::ActionKind).
///
/// Policy types derive no `Serialize`, so this enum fixes the names that
/// enter the hash-chained log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ValueActionKind {
    /// See [`ActionKind::Payment`](crate::policy::v1::value::ActionKind::Payment).
    Payment,
    /// See [`ActionKind::AccountCreation`](crate::policy::v1::value::ActionKind::AccountCreation).
    AccountCreation,
    /// See [`ActionKind::Claim`](crate::policy::v1::value::ActionKind::Claim).
    Claim,
    /// See [`ActionKind::Trustline`](crate::policy::v1::value::ActionKind::Trustline).
    Trustline,
    /// See [`ActionKind::DexTrade`](crate::policy::v1::value::ActionKind::DexTrade).
    DexTrade,
    /// See [`ActionKind::Lend`](crate::policy::v1::value::ActionKind::Lend).
    Lend,
    /// See [`ActionKind::LendWithdraw`](crate::policy::v1::value::ActionKind::LendWithdraw).
    LendWithdraw,
    /// See [`ActionKind::VaultDeposit`](crate::policy::v1::value::ActionKind::VaultDeposit).
    VaultDeposit,
    /// See [`ActionKind::VaultWithdraw`](crate::policy::v1::value::ActionKind::VaultWithdraw).
    VaultWithdraw,
    /// See [`ActionKind::X402Payment`](crate::policy::v1::value::ActionKind::X402Payment).
    X402Payment,
    /// See [`ActionKind::MppCharge`](crate::policy::v1::value::ActionKind::MppCharge).
    MppCharge,
    /// See [`ActionKind::ContractInvoke`](crate::policy::v1::value::ActionKind::ContractInvoke).
    ContractInvoke,
    /// See [`ActionKind::PathPaymentReceive`](crate::policy::v1::value::ActionKind::PathPaymentReceive).
    PathPaymentReceive,
}

impl From<crate::policy::v1::value::ActionKind> for ValueActionKind {
    fn from(kind: crate::policy::v1::value::ActionKind) -> Self {
        use crate::policy::v1::value::ActionKind;
        // No wildcard: a new `ActionKind` must not compile until its wire name is
        // chosen here, or its legs would be recorded under a wrong name.
        match kind {
            ActionKind::Payment => Self::Payment,
            ActionKind::AccountCreation => Self::AccountCreation,
            ActionKind::Claim => Self::Claim,
            ActionKind::Trustline => Self::Trustline,
            ActionKind::DexTrade => Self::DexTrade,
            ActionKind::Lend => Self::Lend,
            ActionKind::LendWithdraw => Self::LendWithdraw,
            ActionKind::VaultDeposit => Self::VaultDeposit,
            ActionKind::VaultWithdraw => Self::VaultWithdraw,
            ActionKind::X402Payment => Self::X402Payment,
            ActionKind::MppCharge => Self::MppCharge,
            ActionKind::ContractInvoke => Self::ContractInvoke,
            ActionKind::PathPaymentReceive => Self::PathPaymentReceive,
        }
    }
}

/// Audit evidence of the oracle entries compared before signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossCheckRecord {
    /// Oracle authority, bounded to `RECORDED_STR_MAX` characters by the witness.
    pub provider: String,
    /// Ledger reported by the checked answer.
    pub ledger: u32,
    /// SHA-256 inputs digest as 64 lowercase hexadecimal characters.
    pub inputs_digest: String,
    /// The distinct kinds of the compared entries, one element per kind.
    pub kinds: Vec<crate::cross_check::WitnessEntry>,
}

/// Maximum length, in characters, of a recorded string that can originate
/// outside the wallet.
///
/// The bound stops a hostile counterparty from filling the log with
/// oversized rows. An honest value fits: the longest asset, `CODE:ISSUER`,
/// has 69 characters.
pub const RECORDED_STR_MAX: usize = 128;

/// Truncates `s` to [`RECORDED_STR_MAX`] characters.
///
/// It bounds the size and does not sanitize the text. JSON escaping keeps the
/// row on one line.
pub fn bound_recorded_str(s: &str) -> String {
    if s.chars().count() <= RECORDED_STR_MAX {
        s.to_string()
    } else {
        s.chars().take(RECORDED_STR_MAX).collect()
    }
}

/// Maximum length of a reset reason in characters.
///
/// It is low enough that a reason of JSON-escaped control characters fits
/// [`MAX_ENTRY_BYTES`](super::entry::MAX_ENTRY_BYTES) beside the largest
/// owner authorization, the retained count and the entry tag.
pub const WINDOW_RESET_REASON_MAX: usize = 50;

/// Redacts a reset reason, then truncates it to [`WINDOW_RESET_REASON_MAX`]
/// characters.
///
/// The bound is shorter than a secret key, so a key cut by it would escape a
/// later redaction. When required, the owner signs the text the row holds, so a
/// caller applies this function before signing as well as before recording.
pub fn bound_window_reset_reason(reason: &str) -> String {
    super::entry::redact_free_text(reason)
        .chars()
        .take(WINDOW_RESET_REASON_MAX)
        .collect()
}

/// The pinned owner's authorization of a window-state reset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowResetAuthorization {
    /// The first-five-last-five redaction of the pinned owner's G-strkey.
    pub owner_redacted: RedactedStrkey,
    /// SHA-256 of the store bytes read, in lowercase hex; `None` when absent.
    pub store_sha256: Option<String>,
    /// The store's challenge in the signed statement, as 64 lowercase hex
    /// characters.
    pub challenge: String,
    /// Ed25519 signature over the reset digest, as 128 lowercase hex characters.
    pub signature: String,
}

/// Whether the store that a reset found could be authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviousState {
    /// The authenticated body matches the trusted generation.
    Verified,
    /// No store file exists.
    Missing,
    /// The file exists and its contents cannot be authenticated. The reset
    /// refuses such a store, so only a retained row can hold this value.
    Unverifiable,
}

/// The live accrual a window-state reset found, captured under the window
/// lock.
///
/// Total-budget buckets are not part of the counts or of `buckets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipedAccrualRecord {
    /// Whether the previous store could be authenticated.
    pub previous: PreviousState,
    /// Live records across the window buckets, including buckets the row omits.
    pub entry_count: usize,
    /// Up to eight live buckets in file order.
    pub buckets: Vec<WipedBucket>,
    /// Whether more live buckets exist than the row carries.
    pub truncated: bool,
    /// Trusted generation observed before recording.
    pub generation_before: Option<u64>,
    /// Generation assigned to the successor.
    pub generation_after: u64,
    /// Authorization records the successor keeps: their approval can still be
    /// presented, their submission is unresolved, or they back an operation or
    /// capacity that is not released. Absent from the row when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub retained_authorizations: u32,
}

const fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Live confirmed and pending accrual of one window bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipedBucket {
    /// Policy scope component of the bucket identity.
    pub scope_specificity: u8,
    /// Bucket identifier, bounded by the snapshot to 64 characters and 64
    /// serialized JSON bytes.
    pub bucket: String,
    /// Rolling window duration in seconds.
    pub window_secs: u64,
    /// Number of live confirmed records.
    pub confirmed_count: usize,
    /// Saturating sum of live confirmed amounts.
    #[serde(with = "i128_decimal_str")]
    pub confirmed_total: i128,
    /// Number of live pending records. A pending record is live until its
    /// exposure horizon passes, or indefinitely when it has none.
    pub pending_count: usize,
    /// Saturating sum of live pending amounts.
    #[serde(with = "i128_decimal_str")]
    pub pending_total: i128,
}

/// The contiguous evidence sequence numbers one
/// [`EventKind::OperationEvidence`] row adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSeqRange {
    /// The first added sequence number.
    pub first: u64,
    /// The last added sequence number, at least `first`.
    pub last: u64,
}

/// One evidence row an [`EventKind::OperationEvidence`] row adds: its
/// sequence number, its digest and the ledger its endpoint reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationEvidenceRow {
    /// The row's evidence sequence number.
    pub evidence_seq: u64,
    /// SHA-256 of the ordered pair of endpoint answers the row belongs to, as
    /// lowercase hexadecimal. The rows of both endpoints carry the same digest.
    pub digest: String,
    /// The ledger the endpoint reported for the observation.
    pub observed_ledger: u32,
    /// The endpoint and answer kind, when the writer records them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<EvidenceKind>,
}

/// The endpoint and answer kind of recovery evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// The primary endpoint's transaction answer.
    PrimaryOutcome,
    /// The oracle's transaction answer.
    OracleOutcome,
    /// The primary endpoint's ledger answer.
    PrimaryLedger,
    /// The oracle's ledger answer.
    OracleLedger,
    /// The primary endpoint's account answer.
    PrimaryAccount,
    /// The oracle's account answer.
    OracleAccount,
}

/// One leg of a value-moving action, in audit-wire form.
///
/// Build it from the `ValueEffects` that the policy gate sized, never from a
/// second derivation: the log must record what the policy judged. Both
/// constructors redact the destination first-5-last-5, so no complete
/// destination reaches the log. The asset is not redacted and can name an issuer
/// or a token contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueLegRecord {
    /// The kind of action this leg performs.
    pub action: ValueActionKind,
    /// Amount in stroops or raw token units, as a decimal string on the wire;
    /// `None` when the leg carries no resolvable amount.
    #[serde(
        with = "i128_decimal_str_opt",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub amount: Option<i128>,
    /// Asset identifier: `"native"`, `"CODE:ISSUER"` or a token contract.
    /// `None` when the leg carries no asset, such as a vault withdrawal in
    /// shares. Truncated to [`RECORDED_STR_MAX`] characters, because an x402
    /// counterparty can supply it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    /// Destination account or contract, redacted first-5-last-5; `None` when
    /// the leg has no destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_redacted: Option<String>,
    /// Lowercase hexadecimal SHA-256 of the complete payment destination's
    /// UTF-8 bytes.
    ///
    /// It tells two M addresses of one account apart without recording either.
    /// Only [`ValueLegRecord::from_payment_leg`] sets it. A row without it
    /// serializes without the field, which keeps its chain hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_sha256: Option<String>,
}

impl ValueLegRecord {
    /// Builds the audit form of a payment leg with its destination hash.
    ///
    /// The action, amount, and asset come from `leg` as in the [`From`]
    /// conversion. The redaction and the hash come from the complete
    /// canonical destination: a G account, an M address, or the C recipient
    /// of a contract payment.
    ///
    /// # Errors
    ///
    /// Returns `validation.address_invalid` when the leg has no destination
    /// or its destination is not a canonical G account, M address, or C
    /// contract.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::audit_log::ValueLegRecord;
    /// use stellar_agent_core::policy::v1::value::{ActionKind, ValueLeg};
    ///
    /// let destination = "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H";
    /// let leg = ValueLeg {
    ///     kind: ActionKind::Payment,
    ///     amount: Some(10),
    ///     asset: Some("native".to_owned()),
    ///     destination: Some(destination.to_owned()),
    /// };
    /// let record = ValueLegRecord::from_payment_leg(&leg)?;
    /// assert_eq!(record.destination_redacted.as_deref(), Some("GAAQC...QDZ7H"));
    /// assert_eq!(record.destination_sha256.map(|hash| hash.len()), Some(64));
    /// # Ok::<(), stellar_agent_core::WalletError>(())
    /// ```
    pub fn from_payment_leg(
        leg: &crate::policy::v1::value::ValueLeg,
    ) -> Result<ValueLegRecord, crate::error::WalletError> {
        use sha2::Digest as _;
        let destination = leg.destination.as_deref().ok_or_else(|| {
            crate::error::ValidationError::address_argument("payment destination")
        })?;
        let canonical = match crate::payment_accounts::PaymentAccount::parse(destination) {
            Ok(account) => account.canonical().to_owned(),
            Err(_) if crate::sac_payment::is_canonical_contract(destination) => {
                destination.to_owned()
            }
            Err(error) => return Err(error),
        };
        let canonical = canonical.as_str();
        Ok(Self {
            destination_sha256: Some(crate::hex::encode(&sha2::Sha256::digest(
                canonical.as_bytes(),
            ))),
            ..Self::from(leg)
        })
    }
}

impl From<&crate::policy::v1::value::ValueLeg> for ValueLegRecord {
    fn from(leg: &crate::policy::v1::value::ValueLeg) -> Self {
        Self {
            action: leg.kind.into(),
            amount: leg.amount,
            asset: leg.asset.as_deref().map(bound_recorded_str),
            destination_redacted: leg
                .destination
                .as_deref()
                .map(crate::observability::redact_strkey_first5_last5),
            destination_sha256: None,
        }
    }
}

/// The keyring slot an [`EventKind::KeyringKeyWritten`] row names.
///
/// It says which slot was written and never holds a key value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum KeyPurpose {
    /// The MCP signer's Ed25519 seed.
    McpSignerSeed,
    /// The policy owner's Ed25519 public key.
    OwnerPublicKey,
    /// The nonce HMAC key.
    NonceHmac,
    /// The attestation HMAC key.
    AttestationHmac,
    /// The audit key, which signs chain roots and derives the entry-tag key.
    AuditHashChainHmac,
    /// The counterparty-cache HMAC key.
    CounterpartyCacheHmac,
    /// The policy window-state HMAC key.
    PolicyWindowStateHmac,
    /// An RPC provider credential.
    RpcCredential,
}

impl std::fmt::Display for KeyPurpose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::McpSignerSeed => "mcp_signer_seed",
            Self::OwnerPublicKey => "owner_public_key",
            Self::NonceHmac => "nonce_hmac",
            Self::AttestationHmac => "attestation_hmac",
            Self::AuditHashChainHmac => "audit_hash_chain_hmac",
            Self::CounterpartyCacheHmac => "counterparty_cache_hmac",
            Self::PolicyWindowStateHmac => "policy_window_state_hmac",
            Self::RpcCredential => "rpc_credential",
        };
        f.write_str(s)
    }
}

/// What the WebAuthn ceremony of a protected consent proved, as an audit row
/// records it.
///
/// Every value is a digest, a public policy fact, or a bit read from the
/// signed authenticator data; the row carries no credential ID, public key,
/// assertion byte, session bearer or proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceAudit {
    /// `sha256:` and the lowercase hex SHA-256 of
    /// `b"stellar-agent-mainnet-approval-credential:v1" || lp(id) || key`.
    pub credential_fingerprint: String,
    /// The lowercase hex challenge, itself a SHA-256 digest of the consent.
    pub challenge_sha256_hex: String,
    /// The lowercase hex receipt digest the attestation binds: version 5 on
    /// an envelope-text record, version 6 on an intent-digest record.
    pub receipt_sha256_hex: String,
    /// The lowercase hex BLAKE3 digest of the signed policy.
    pub policy_digest_hex: String,
    /// The signed policy sequence.
    pub policy_sequence: i64,
    /// The relying-party ID: `localhost` on loopback, the signed origin's RP ID
    /// otherwise.
    pub rp_id: String,
    /// The origin the browser reported and the challenge bound.
    pub webauthn_origin: String,
    /// The UP bit of the signed authenticator data.
    pub user_present: bool,
    /// The UV bit of the signed authenticator data.
    pub user_verified: bool,
    /// The signature counter of the signed authenticator data, recorded as
    /// an observation only.
    pub sign_count: u32,
    /// When the assertion was verified, in Unix milliseconds.
    pub verified_at_unix_ms: u64,
}

/// The event an audit-log row records, tagged by `kind` on the wire.
///
/// # Schema rules
///
/// - Rows are hash-chained: a change to how an existing row serializes breaks
///   its hash. A field added to a variant is optional and carries
///   `#[serde(default, skip_serializing_if = ...)]`, so an older row reads
///   back and serializes to the same bytes.
/// - There is no `#[serde(other)]` fallback. A binary that predates a variant
///   fails with a parse error on a log that holds it.
/// - No variant has a field named `request_id` or `tool`. The variant is
///   flattened into [`AuditEntry`](super::entry::AuditEntry), which owns both
///   names, and a duplicate key makes the row unreadable.
/// - `audit verify` matches every variant without a wildcard, so a new
///   variant does not compile until the verifier handles it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum EventKind {
    /// A command recorded without an event kind of its own.
    ///
    /// `mpp state prune` writes it before it prunes, and `tx status` writes it
    /// for a recovery decision that commits no operation transition. An MCP tool
    /// call writes no such row by itself.
    ToolInvocation,

    /// An executable policy plugin was invoked.
    ///
    /// `audit verify` accepts this kind in every build, with or without plugin
    /// support.
    PluginInvoked {
        /// Name of the plugin subprocess that was invoked.
        plugin_name: String,
        /// Exit code returned by the plugin process.
        exit_code: i32,
        /// The plugin's policy decision.
        decision: PolicyDecision,
        /// Wall-clock duration of the plugin invocation in milliseconds.
        duration_ms: u64,
    },

    /// `mlock` failed while a wallet was unlocked, and
    /// `wallet.mlock_required = "warn"` let the unlock continue in unprotected
    /// memory.
    ///
    /// Only a command that holds an open audit writer when it resolves its signer
    /// writes the row. Every other command leaves the warning in its trace log.
    WalletMlockFailed {
        /// Profile name that experienced the failure.
        profile: String,
        /// Human-readable reason for the failure.
        reason: String,
        /// `errno` value from the failed `mlock` syscall, if available.
        errno: Option<i32>,
    },

    /// Smart-account raw invocation boundary event.
    ///
    /// Emitted at the on-chain auth boundary. Required fields are defined up
    /// front so older rows keep their serialized bytes; any additive optional
    /// field must default and skip serialization when absent.
    ///
    SaRawInvocation {
        /// Smart-account C-strkey, redacted first-5-last-5
        /// (`stellar_agent_core::observability::redact_strkey_first5_last5`).
        smart_account: String,
        /// `SaError::wire_code()` of the operation outcome (`"sa.ok"` for
        /// success). Stored as `String` (not `&'static str`) because the parent
        /// enum derives `Deserialize` and serde-roundtripping a borrowed string
        /// would require lifetime parameters that propagate through every
        /// consumer's match arm.
        wire_code: String,
        /// Optional correlation field carried on smart-account invocation rows.
        ///
        /// Smart-account managers write the `"sa_ok___"` placeholder when
        /// emitting `sa.ok`. Deployment operations and CLI `smart-account
        /// execute` pass `None`, omitting the field on the wire.
        #[serde(skip_serializing_if = "Option::is_none")]
        auth_digest_prefix: Option<String>,
        /// Length of the `context_rule_ids` vector at signing time. A divergence
        /// between this count and the on-chain rule-set count indicates a
        /// `simulation.divergence.context_rule_ids` failure.
        context_rule_ids_count: u32,
        /// Operation outcome (success vs. typed-error class). Allows
        /// `audit verify` to filter for failures across the SA boundary
        /// without parsing wire-code strings.
        result: SaInvocationResult,
    },

    /// Smart-account deployment event.
    ///
    /// Emitted by `deployment::deploy_smart_account` on every successful
    /// deployment. Includes both the deployer (G-strkey) and the deployed
    /// smart-account (C-strkey); both redacted per the audit-log redaction policy.
    ///
    /// # Schema additivity
    ///
    /// The `#[non_exhaustive]` posture on `EventKind` guarantees no existing
    /// match arm breaks when a new variant is added.
    SmartAccountDeployed {
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account: String,
        /// Deployer G-strkey, redacted first-5-last-5.
        deployer: String,
        /// Redacted form of the deployed WASM SHA-256: first-8-last-8 hex chars
        /// in the `"abcd1234...wxyz5678"` shape (19 chars total).
        ///
        /// Field name `wasm_hash_prefix` encodes first-8-last-8 hex, matching
        /// the `tx_hash_redacted` discipline.
        wasm_hash_prefix: String,
        /// Whether the WASM was uploaded by THIS transaction (`true`) or was
        /// already on-chain at pre-flight time.
        wasm_uploaded: bool,
        /// Transaction hash, redacted first-8-last-8.
        tx_hash_redacted: String,
        /// Network ledger sequence at confirmation.
        ledger: u32,
    },

    /// Smart-account context-rule installation event, version 1.
    ///
    /// Its pin lists hold the first eight bytes of each pinned hash. No
    /// production code writes this row: rule install writes
    /// [`EventKind::SaContextRuleCreatedV2`]. The reader reads it from
    /// existing logs; a selected version-1 record that holds a hash is
    /// incomplete and refuses signing. Its serialization is unchanged, so
    /// existing rows keep their chain digest.
    ///
    /// # Schema additivity
    ///
    /// `#[non_exhaustive]` preserves source compatibility for external-crate
    /// matches; in-crate `audit verify` matches every variant exhaustively.
    ///
    /// # Field redaction
    ///
    /// `smart_account` is the C-strkey form, redacted first-5-last-5.
    /// `rule_id`, `signers_count`, `policies_count`, and `valid_until` are
    /// non-sensitive: rule IDs are public on-chain identifiers, and
    /// signer/policy counts are signer-set composition metadata held only in
    /// the wallet operator's local audit log.
    ///
    SaContextRuleCreated {
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account: String,
        /// Public on-chain rule identifier.
        rule_id: u32,
        /// Stable label of the rule's `ContextRuleType` variant. Closed set:
        /// `"default"`, `"call_contract"`, `"create_contract"`. The variant
        /// payload (Address / WASM hash) is not carried by this row to keep
        /// the audit-log surface free of strkeys/hashes that the row's
        /// `smart_account` field already establishes.
        context_type: String,
        /// Number of signer entries the rule was installed with. Operator-
        /// facing forensic correlation field; non-sensitive per the audit-log
        /// access trust model.
        signers_count: u32,
        /// Number of policy entries the rule was installed with.
        policies_count: u32,
        /// Optional ledger sequence at which the rule expires. `None` means
        /// the rule is permanent (no `valid_until` set).
        #[serde(skip_serializing_if = "Option::is_none")]
        valid_until: Option<u32>,
        /// First eight bytes (16 lowercase hex characters) of each verifier
        /// wasm hash pinned at install time.
        ///
        /// Empty if the rule has no `External` signers. `#[serde(default)]`
        /// provides backward-compatibility with older log entries that predate
        /// this field (appropriate for extensions to an existing variant; new
        /// variants require all fields to be present).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pinned_verifier_wasm_hashes_first8: Vec<String>,
        /// First eight bytes (16 lowercase hex characters) of each policy wasm
        /// hash pinned at install time.
        ///
        /// Empty if the rule has no policies. Same `#[serde(default)]`
        /// rationale as `pinned_verifier_wasm_hashes_first8`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pinned_policy_wasm_hashes_first8: Vec<String>,
        /// `true` if `--accept-mutable-verifier` was set at install.
        ///
        /// `#[serde(default)]` for backward-compat: older entries without this
        /// field read as `false` (no override was present).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        mutable_override: bool,
        /// `true` if `--accept-unknown-verifier` was set at install.
        ///
        /// `#[serde(default)]` for backward-compat: older entries without this
        /// field read as `false`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unknown_override: bool,
        /// Executable-reference pins aligned by position with
        /// `pinned_verifier_wasm_hashes_first8`: `Some` for a verifier whose
        /// executable was a CAP-85 external reference at install time, whose
        /// first-8 entry then holds the resolved hash, and `None` for a Wasm
        /// or absent verifier.
        ///
        /// Written empty when no verifier is an external reference, and read
        /// as empty from rows without the field. A non-empty list has the
        /// length of the first-8 list; readers refuse any other length.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pinned_verifier_executable_refs: Vec<Option<ExecutableRefPinFirst8>>,
        /// Executable-reference pins aligned by position with
        /// `pinned_policy_wasm_hashes_first8`, with the same shape and
        /// defaulting rules as `pinned_verifier_executable_refs`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pinned_policy_executable_refs: Vec<Option<ExecutableRefPinFirst8>>,
    },

    /// Smart-account context-rule installation event, carrying the rule's
    /// pin record with full hashes.
    ///
    /// Emitted by `ContextRuleManager::install_rule` after a successful
    /// on-chain `add_context_rule` invocation. The signing-time drift check
    /// reads the rule's pin record from the newest pin row with the caller's
    /// `account_digest`, and only without such a row from one that has none.
    ///
    /// # Field redaction
    ///
    /// `smart_account` is the C-strkey form, redacted first-5-last-5. The
    /// pinned hashes are public on-chain code identifiers.
    ///
    /// # Required fields
    ///
    /// Every field except `valid_until` and `account_digest` is required on
    /// the wire, empty lists and `false` flags included: a row missing one
    /// fails deserialization.
    SaContextRuleCreatedV2 {
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account: String,
        /// Public on-chain rule identifier.
        rule_id: u32,
        /// Stable label of the rule's `ContextRuleType` variant: `"default"`,
        /// `"call_contract"` or `"create_contract"`.
        context_type: String,
        /// Number of signer entries the rule was installed with.
        signers_count: u32,
        /// Number of policy entries the rule was installed with.
        policies_count: u32,
        /// Optional ledger sequence at which the rule expires; absent for a
        /// permanent rule.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        valid_until: Option<u32>,
        /// Full hash of each pinned verifier, one entry per distinct
        /// verifier address; for an external reference, the hash its tag
        /// resolved to.
        pinned_verifier_wasm_hashes: Vec<WasmHashPin>,
        /// Full hash of each pinned policy, one entry per distinct policy
        /// address.
        pinned_policy_wasm_hashes: Vec<WasmHashPin>,
        /// `true` if `--accept-mutable-verifier` admitted a pinned contract.
        mutable_override: bool,
        /// `true` if `--accept-unknown-verifier` admitted a pinned contract.
        unknown_override: bool,
        /// Executable-reference pins aligned by position with
        /// `pinned_verifier_wasm_hashes`, `None` at a position pinned by its
        /// Wasm hash; empty when no pinned verifier is an external reference.
        /// Each pin's resolved hash equals the aligned hash; readers refuse
        /// any other length or hash.
        pinned_verifier_executable_refs: Vec<Option<ExecutableRefPin>>,
        /// Executable-reference pins aligned by position with
        /// `pinned_policy_wasm_hashes`, with the shape of
        /// `pinned_verifier_executable_refs`.
        pinned_policy_executable_refs: Vec<Option<ExecutableRefPin>>,
        /// The account digest (`signer_set::account_digest`) of the network
        /// passphrase and the full smart-account C-strkey, as 64 lowercase
        /// hex characters. The wallet always writes it, and readers match a row
        /// that has it on it alone. A row of an earlier release has none and
        /// is matched on `smart_account` and the entry's `chain_id`. It is a
        /// pin record only while the log holds no pin row of the rule with the
        /// caller's digest. The absent field is left out, so such a row keeps
        /// its bytes.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "super::signer_set::hex32::option"
        )]
        account_digest: Option<[u8; 32]>,
    },

    /// A pinned context rule's pin record, version 1, rewritten after a
    /// wallet mutation changed the rule's live verifier or policy set.
    ///
    /// Its pin lists hold the first eight bytes (16 lowercase hex characters)
    /// of each pinned hash. No production code writes this row: mutations write
    /// [`EventKind::SaContextRulePinsUpdatedV2`]. The reader selects this row
    /// only while the log holds no pin row of the rule with the caller's
    /// `account_digest`. A selected version-1 record holding any hash
    /// is incomplete and refuses signing. Its serialization is unchanged, and
    /// each row carries both first-8 lists, their aligned executable-reference
    /// lists, the override flags, and `reason`.
    ///
    /// # Field redaction
    ///
    /// `smart_account` is the C-strkey form, redacted first-5-last-5. The
    /// first-8-byte hashes are public on-chain identifiers.
    ///
    /// # Backward compatibility
    ///
    /// Every field except the two executable-reference lists is required: no
    /// older row of this kind exists, and a row missing one fails
    /// deserialization. The executable-reference lists follow the
    /// `SaContextRuleCreated` shape, written empty when no pinned contract is
    /// an external reference.
    SaContextRulePinsUpdated {
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account: String,
        /// Public on-chain rule identifier.
        rule_id: u32,
        /// First eight bytes (16 lowercase hex characters) of each pinned
        /// verifier hash, one entry per distinct verifier address.
        pinned_verifier_wasm_hashes_first8: Vec<String>,
        /// First eight bytes (16 lowercase hex characters) of each pinned
        /// policy hash.
        pinned_policy_wasm_hashes_first8: Vec<String>,
        /// `true` when any pin in the record was established under
        /// `--accept-mutable-verifier`.
        mutable_override: bool,
        /// `true` when any pin in the record was established under
        /// `--accept-unknown-verifier`.
        unknown_override: bool,
        /// Executable-reference pins aligned by position with
        /// `pinned_verifier_wasm_hashes_first8`, with the shape and defaulting
        /// rules of the `SaContextRuleCreated` field of the same name.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pinned_verifier_executable_refs: Vec<Option<ExecutableRefPinFirst8>>,
        /// Executable-reference pins aligned by position with
        /// `pinned_policy_wasm_hashes_first8`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pinned_policy_executable_refs: Vec<Option<ExecutableRefPinFirst8>>,
        /// The wallet mutation that wrote this record.
        reason: PinsUpdateReason,
    },

    /// A pinned context rule's pin record with full hashes, rewritten after
    /// a wallet mutation changed the rule's live verifier or policy set.
    ///
    /// Written by `smart-account migrate-verifier` after each confirmed
    /// removal of a pair, by `smart-account signers add` / `signers
    /// batch-add` after an External signer is added, by `smart-account
    /// rules add-policy` / `rules remove-policy` after a policy is attached
    /// or detached, and by `smart-account signers refresh`, only when the
    /// rule already has a complete pin record. The row carries the whole
    /// record: both hash lists, their aligned executable-reference lists, the
    /// override flags and the reason. The outer entry's `request_id`
    /// correlates it with the mutation's other rows.
    ///
    /// # Field redaction
    ///
    /// `smart_account` is the C-strkey form, redacted first-5-last-5. The
    /// pinned hashes are public on-chain code identifiers.
    ///
    /// # Required fields
    ///
    /// Every field except `account_digest` is required on the wire, empty
    /// lists and `false` flags included: a row missing one fails
    /// deserialization.
    SaContextRulePinsUpdatedV2 {
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account: String,
        /// Public on-chain rule identifier.
        rule_id: u32,
        /// Full hash of each pinned verifier, one entry per distinct
        /// verifier address.
        pinned_verifier_wasm_hashes: Vec<WasmHashPin>,
        /// Full hash of each pinned policy.
        pinned_policy_wasm_hashes: Vec<WasmHashPin>,
        /// `true` when any pin in the record was established under
        /// `--accept-mutable-verifier`.
        mutable_override: bool,
        /// `true` when any pin in the record was established under
        /// `--accept-unknown-verifier`.
        unknown_override: bool,
        /// Executable-reference pins aligned by position with
        /// `pinned_verifier_wasm_hashes`, with the shape of the
        /// `SaContextRuleCreatedV2` field of the same name.
        pinned_verifier_executable_refs: Vec<Option<ExecutableRefPin>>,
        /// Executable-reference pins aligned by position with
        /// `pinned_policy_wasm_hashes`.
        pinned_policy_executable_refs: Vec<Option<ExecutableRefPin>>,
        /// The wallet mutation that wrote this record.
        reason: PinsUpdateReason,
        /// The account digest (`signer_set::account_digest`) of the network
        /// passphrase and the full smart-account C-strkey, as 64 lowercase
        /// hex characters. Optional and matched as the
        /// `SaContextRuleCreatedV2` field of the same name.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "super::signer_set::hex32::option"
        )]
        account_digest: Option<[u8; 32]>,
    },

    /// Smart-account context-rule deletion event.
    ///
    /// Emitted by `ContextRuleManager::delete_rule` after a successful on-chain
    /// `delete_context_rule` invocation.
    ///
    /// A deletion with an account digest removes the rule's rows with that
    /// digest, and the rows without one that name the same redacted account
    /// and chain. A deletion without a digest removes only rows without one.
    SaContextRuleDeleted {
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account: String,
        /// Public on-chain rule identifier (non-sensitive).
        rule_id: u32,
        /// The account digest (`signer_set::account_digest`) of the network
        /// passphrase and the full smart-account C-strkey, as 64 lowercase
        /// hex characters. Optional as the
        /// `SaContextRuleCreatedV2` field of the same name.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "super::signer_set::hex32::option"
        )]
        account_digest: Option<[u8; 32]>,
    },

    /// Smart-account context-rule name-update event.
    ///
    /// Emitted by `ContextRuleManager::update_name` on each successful
    /// `update_context_rule_name` invocation, in addition to the
    /// `SaRawInvocation(sa.ok)` row that records the on-chain result.
    ///
    /// # Redaction
    ///
    /// `smart_account` is the C-strkey form redacted first-5-last-5.
    /// `new_name_redacted` carries the first 3 chars of the name followed by
    /// `len=N` (e.g. `"foo len=8"`) to prevent free-text rule names from
    /// leaking user-identifying content into the audit log.
    ///
    /// # Schema additivity
    ///
    /// `#[non_exhaustive]` preserves source compatibility for external-crate
    /// matches; in-crate `audit verify` matches every variant exhaustively.
    ///
    #[non_exhaustive]
    SaContextRuleNameUpdated {
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account: String,
        /// Public on-chain rule identifier (non-sensitive).
        rule_id: u32,
        /// New rule name, redacted to first-3-chars + `" len=N"`.
        ///
        /// The previous name is not recorded because the update flow never
        /// fetches it. The prior name is recoverable only from a preceding
        /// `SaContextRuleNameUpdated` row (redacted) or from on-chain history.
        new_name_redacted: String,
        /// Request-id for forensic correlation with the `SaRawInvocation` row.
        ///
        /// Named `audit_request_id` to avoid the serde-flatten collision with
        /// the outer `AuditEntry::request_id` field.
        audit_request_id: String,
    },

    /// Smart-account context-rule valid-until update event.
    ///
    /// Emitted by `ContextRuleManager::update_valid_until` on each successful
    /// `update_context_rule_valid_until` invocation, in addition to the
    /// `SaRawInvocation(sa.ok)` row.
    ///
    /// # Redaction
    ///
    /// `smart_account` is redacted first-5-last-5. `new_valid_until` is a
    /// ledger sequence (non-sensitive public value).
    ///
    /// # Schema additivity
    ///
    /// The `#[non_exhaustive]` posture on `EventKind` guarantees additive
    /// landing.
    ///
    #[non_exhaustive]
    SaContextRuleValidUntilUpdated {
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account: String,
        /// Public on-chain rule identifier (non-sensitive).
        rule_id: u32,
        /// New expiry ledger, `None` when expiry was cleared (permanent rule).
        ///
        /// The previous expiry is intentionally NOT recorded: the update flow
        /// never fetches it, and `None` would be indistinguishable from
        /// "was permanent".  The prior value is recoverable from the preceding
        /// rule-install or valid-until row or from chain history.
        new_valid_until: Option<u32>,
        /// Request-id for forensic correlation with the `SaRawInvocation` row.
        ///
        /// Named `audit_request_id` to avoid the serde-flatten collision with
        /// the outer `AuditEntry::request_id` field.
        audit_request_id: String,
    },

    /// A passkey registration was confirmed, or ended without a credential.
    ///
    /// The `registered` row precedes the registry write: when it cannot be
    /// written, nothing is registered. Every other row is best effort. A
    /// registration refused for a duplicate name, a missing challenge or a public
    /// key of the wrong length writes no row.
    ///
    /// The row holds no public-key bytes.
    PasskeyRegistered {
        /// Credential name the operator chose, recorded unredacted.
        credential_name: String,

        /// Credential ID as its first five and last five base64url characters
        /// around `...`; an ID shorter than ten characters is stored unchanged.
        ///
        /// When the registration ended before the browser returned a credential,
        /// it is the redacted form of a fixed placeholder, `<no-c...l-id>`.
        credential_id_redacted: String,

        /// RP ID of the registration, a public host name. It is recorded
        /// unredacted so that rows of one relying party can be correlated.
        rp_id: String,

        /// Registration outcome:
        ///
        /// - `"registered"`: the operator typed the code that the registration page
        ///   shows.
        /// - `"timeout"`: the polling deadline passed before completion.
        /// - `"user_canceled"`: the store entry has an unexpected kind. The status does
        ///   not establish who ended the registration.
        /// - `"entry_missing"`: the store holds no entry for the nonce; it expired
        ///   or was never persisted.
        /// - `"confirmation_mismatch"`: the typed code is not the page's code for
        ///   the recorded credential; nothing was registered.
        /// - `"confirmation_expired"`: the deadline passed before a code was typed
        ///   or confirmed; nothing was registered.
        /// - `"confirmation_canceled"`: the prompt ended without a code; nothing was
        ///   registered.
        /// - `"registry_write_failed"`: the `registered` row was written and the
        ///   registry write failed; the credential is not in the registry.
        status: String,
    },

    /// A passkey signing request ended, with a signature or without one.
    ///
    /// `CredentialsManager::sign_with_passkey_rule` writes one row for each
    /// request that passes its entry checks, on success and on every refusal
    /// after them. A request that those checks refuse leaves no row: a mainnet
    /// authorization, or an entry whose signing digest cannot be computed. The
    /// write is best effort; a failure is logged and the outcome stands.
    ///
    /// The row holds no signature bytes.
    PasskeyAssertion {
        /// Credential name the caller passed, recorded unredacted.
        credential_name: String,

        /// Credential ID as its first five and last five base64url characters
        /// around `...`; an ID shorter than ten characters is stored unchanged.
        /// Empty when the request ended before the credential was found.
        credential_id_redacted: String,

        /// RP ID of the credential, a public host name recorded unredacted. Empty
        /// when the request ended before the credential was found.
        rp_id: String,

        /// Target smart account, redacted first-5-last-5. A row without the field
        /// reads back as an empty string.
        #[serde(default)]
        smart_account_redacted: RedactedStrkey,

        /// SHA-256 auth digest, redacted to the first five and last five characters
        /// of its hexadecimal form. It correlates the rows of one signing request.
        auth_digest_redacted: String,

        /// When the request passed its entry checks, before the ceremony opens, in
        /// Unix milliseconds.
        signed_at_unix_ms: u64,

        /// `"success"`, or `"failure:<reason_class>"` from a fixed set, never raw
        /// error text.
        ///
        /// These classes end the request before the ceremony, so no browser window
        /// opens:
        ///
        /// - `"failure:invalid_rule_ids"`: the request names no context rule.
        /// - `"failure:verifier_diversification_required"`: the pinned verifiers
        ///   of a rule belong to fewer than two parties, and the caller did not set
        ///   `accept_single_verifier`.
        /// - `"failure:verifier_status_refused"`: the pinned verifier is revoked or
        ///   retired. No drift row is written.
        /// - `"failure:verifier_hash_drift"`: the live verifier executable does not match its
        ///   pin: the hash, the executable kind or the external reference differs, or
        ///   there is no code. An `SaVerifierHashDrift` row with the same `request_id` is
        ///   written best effort.
        /// - `"failure:policy_hash_drift"`: the live policy executable does not match its
        ///   pin: the hash, the executable kind or the external reference differs, or
        ///   there is no code. An `SaPolicyHashDrift` row with the same `request_id` is
        ///   written best effort.
        /// - `"failure:drift_check_unavailable"`: the pin check could not decide, for
        ///   example on an RPC error, a failed audit-log read or a pin record of
        ///   eight-byte prefixes. No drift row is written.
        /// - `"failure:signer_set_diverged"`: the on-chain signer set differs from
        ///   the recorded baseline, or the comparison could not be made: the
        ///   baseline is missing, the two RPC endpoints disagree, the account is not
        ///   a contract address, or a rule lock or the deadline was missed.
        /// - `"failure:audit_writer_poisoned"`: the row that records an
        ///   `accept_single_verifier` override cannot be written, because the
        ///   writer's mutex is poisoned.
        /// - `"failure:credential_not_found"`: the registry holds no credential of
        ///   that name.
        ///
        /// These classes end the ceremony:
        ///
        /// - `"failure:timeout"`: the polling deadline passed.
        /// - `"failure:user_canceled"`: the store entry has an unexpected kind. The class
        ///   does not establish who ended the ceremony.
        /// - `"failure:entry_missing"`: the store holds no entry for the nonce.
        /// - `"failure:signer_error"`: the assertion was refused.
        ///
        /// `"failure:other"` covers every other error, before or during the
        /// ceremony.
        result: String,
    },

    /// Retained version-1 record of a signer added to a context rule.
    ///
    /// Current signer additions write [`EventKind::SaSignerAddedV2`]. The
    /// reader still reads this retained version-1 variant from existing logs,
    /// using `resulting_signer_pubkeys` for baseline reconstruction.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` carries first-5-last-5 of the C-strkey.
    /// `resulting_signer_pubkeys_first8` carries info-level redacted pubkey
    /// summaries; `resulting_signer_pubkeys` carries the version-1 signer set
    /// for reconstruction (written only to the local audit log, never to a
    /// network endpoint).
    ///
    /// # Schema additivity
    ///
    /// `#[non_exhaustive]` preserves source compatibility for external-crate
    /// matches; in-crate `audit verify` matches every variant exhaustively.
    ///
    SaSignerAdded {
        /// Context rule ID this signer was added to (non-sensitive on-chain ID).
        rule_id: u32,
        /// On-chain signer ID assigned by the smart-account contract.
        signer_id: u32,
        /// Signer count in the rule after the operation.
        resulting_signer_count: u32,
        /// Threshold of the rule after the operation.
        resulting_threshold: u32,
        /// Signer IDs in the rule after the operation (parallel to pubkeys).
        resulting_signer_ids: Vec<u32>,
        /// Full public-key envelopes for baseline reconstruction.
        ///
        /// The post-state vector carries the new entry at the index corresponding
        /// to the assigned `signer_id`.
        resulting_signer_pubkeys: Vec<SignerPubkey>,
        /// Info-level redacted first-8-hex summaries of resulting pubkeys.
        resulting_signer_pubkeys_first8: Vec<String>,
        /// Smart-account C-strkey, redacted first-5-last-5.
        ///
        /// Per-invocation request correlation ID is carried by the top-level
        /// `AuditEntry::request_id` field (common to all event kinds).
        smart_account_redacted: RedactedStrkey,
    },

    /// Retained version-1 record of a signer removed from a context rule.
    ///
    /// Current signer removals write [`EventKind::SaSignerRemovedV2`]. The
    /// reader still reads this retained version-1 variant from existing logs.
    ///
    /// # Redaction
    ///
    /// See `SaSignerAdded` redaction notes; the same discipline applies.
    ///
    SaSignerRemoved {
        /// Context rule ID the signer was removed from.
        rule_id: u32,
        /// On-chain signer ID that was removed.
        signer_id: u32,
        /// Signer count after the removal.
        resulting_signer_count: u32,
        /// Threshold after the removal.
        resulting_threshold: u32,
        /// Signer IDs after the removal.
        resulting_signer_ids: Vec<u32>,
        /// Full public-key envelopes for baseline reconstruction.
        resulting_signer_pubkeys: Vec<SignerPubkey>,
        /// Info-level redacted first-8-hex summaries.
        resulting_signer_pubkeys_first8: Vec<String>,
        /// Smart-account C-strkey, redacted first-5-last-5.
        ///
        /// Per-invocation request correlation ID is carried by the top-level
        /// `AuditEntry::request_id` field (common to all event kinds).
        smart_account_redacted: RedactedStrkey,
    },

    /// Retained version-1 record of a context-rule threshold change.
    ///
    /// Current threshold updates write [`EventKind::SaThresholdChangedV2`]. The
    /// reader still reads this retained version-1 variant from existing logs.
    ///
    /// # Redaction
    ///
    /// See `SaSignerAdded` redaction notes; the same discipline applies.
    ///
    SaThresholdChanged {
        /// Context rule ID whose threshold was changed.
        rule_id: u32,
        /// Threshold before the change.
        old_threshold: u32,
        /// Threshold requested by the caller.
        new_threshold: u32,
        /// Resulting threshold (equals `new_threshold`; symmetric naming for
        /// consistency with `SaSignerAdded.resulting_threshold`).
        resulting_threshold: u32,
        /// Resulting signer count (unchanged by this operation).
        resulting_signer_count: u32,
        /// Resulting signer IDs (unchanged by this operation).
        resulting_signer_ids: Vec<u32>,
        /// Full public-key envelopes for baseline reconstruction.
        resulting_signer_pubkeys: Vec<SignerPubkey>,
        /// Info-level redacted first-8-hex summaries.
        resulting_signer_pubkeys_first8: Vec<String>,
        /// Smart-account C-strkey, redacted first-5-last-5.
        ///
        /// Per-invocation request correlation ID is carried by the top-level
        /// `AuditEntry::request_id` field (common to all event kinds).
        smart_account_redacted: RedactedStrkey,
    },

    /// A signer-set divergence was detected.
    ///
    /// Written by the signers manager when the on-chain signer set does not
    /// match the audit-log state it was compared with. The comparison runs
    /// before a signer mutation, a rule write verb or a passkey signature,
    /// and in `signers refresh`. A row is also written when the state
    /// confirmed after a signer mutation is not the intended change.
    ///
    /// # Versions
    ///
    /// Both sides of one row are in the same snapshot version.
    /// `snapshot_version` is absent for a version-1 comparison and `2` for a
    /// version-2 comparison. A threshold is absent when that side observed
    /// no simple-threshold policy, which only a version-2 snapshot records.
    /// A row with both thresholds present and no `snapshot_version`
    /// re-serializes byte-identically to the version-1 row shape.
    ///
    /// # Digest fields
    ///
    /// `expected_signer_set_digest` and `observed_signer_set_digest` carry
    /// first-8-last-8 hex representations of the domain-tagged SHA-256 of the
    /// respective signer sets, computed by
    /// `signer_set::compute_signer_set_digest` for version 1 and
    /// `signer_set::compute_signer_set_digest_v2` for version 2, or
    /// `compute_error` for a set whose digest cannot be computed. The 19-char
    /// format matches the `wasm_hash_prefix` / `tx_hash_redacted` discipline.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` first-5-last-5. Signer counts and thresholds are
    /// non-sensitive (public on-chain state). The full signer sets are NOT
    /// logged in this variant (use the baseline row for reconstruction).
    ///
    SaSignerSetDiverged {
        /// Context rule ID where divergence was detected.
        rule_id: u32,
        /// Smart-account C-strkey, redacted first-5-last-5.
        ///
        /// Per-invocation request correlation ID is carried by the top-level
        /// `AuditEntry::request_id` field (common to all event kinds).
        smart_account_redacted: RedactedStrkey,
        /// Signer count from the audit-log baseline.
        expected_signer_count: u32,
        /// Signer count observed on-chain.
        observed_signer_count: u32,
        /// Threshold of the expected set; absent when that set records no
        /// simple-threshold policy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_threshold: Option<u32>,
        /// Threshold observed on-chain; absent when no simple-threshold
        /// policy was observed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_threshold: Option<u32>,
        /// First-8-last-8 hex of the domain-tagged SHA-256 of the expected
        /// signer set.
        expected_signer_set_digest: String,
        /// First-8-last-8 hex of the domain-tagged SHA-256 of the observed
        /// signer set.
        observed_signer_set_digest: String,
        /// Snapshot version of both sides: absent for version 1, `2` for
        /// version 2.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot_version: Option<u8>,
    },

    /// The version-1 signer-set baseline of a context rule.
    ///
    /// No production code writes this row: the signer-set baseline is
    /// recorded as `SaSignerSetBaselinedV2`, and the repository gate
    /// `check-no-direct-sasignersetbaselined-emit.sh` refuses any call of the
    /// version-1 constructor. The reader reads the row from existing logs.
    ///
    /// # TOCTOU anchor (`prev_chain_tip_hash`)
    ///
    /// `prev_chain_tip_hash` MUST be sourced from
    /// `AuditWriter::current_chain_tip()` inside the same write critical section,
    /// never re-read from disk after lock release, to prevent replay attacks.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` first-5-last-5. Full signer pubkeys are stored
    /// for reconstruction (`observed_signer_pubkeys`); info-level display uses
    /// `observed_signer_pubkeys_first8`.
    ///
    SaSignerSetBaselined {
        /// Context rule ID being baselined.
        rule_id: u32,
        /// Signer count at observation time.
        observed_signer_count: u32,
        /// Threshold at observation time.
        observed_threshold: u32,
        /// Signer IDs at observation time (parallel to pubkeys).
        observed_signer_ids: Vec<u32>,
        /// Full public-key envelopes for reconstruction.
        ///
        /// Stored locally in the audit log for baseline reconstruction by
        /// `AuditReader::find_latest_signer_set_view`.
        observed_signer_pubkeys: Vec<SignerPubkey>,
        /// Info-level redacted first-8-hex summaries.
        observed_signer_pubkeys_first8: Vec<String>,
        /// Ledger sequence number at which the on-chain state was read.
        ///
        /// Binds the baseline to a specific ledger slot for forensic correlation.
        observed_at_ledger_seq: u32,
        /// Unix timestamp (milliseconds) when the observation was made.
        observed_at_unix_ms: u64,
        /// Reason this baseline was recorded.
        baseline_reason: BaselineReason,
        /// SHA-256 of the most-recently-written audit entry at time of emission.
        ///
        /// Sourced from `AuditWriter::current_chain_tip()` inside the write
        /// critical section. Binds the baseline to a specific chain-tip so a
        /// replay attack cannot re-order a stale baseline ahead of newer
        /// signer-set mutations.
        prev_chain_tip_hash: [u8; 32],
        /// Smart-account C-strkey, redacted first-5-last-5.
        ///
        /// Per-invocation request correlation ID is carried by the top-level
        /// `AuditEntry::request_id` field (common to all event kinds).
        ///
        /// No `#[serde(default)]` here: this variant has no legacy entries that
        /// predate it. Allowing default deserialisation would let malformed wire
        /// input (missing field) silently produce `smart_account_redacted = ""`
        /// so audit queries with `smart_account_redacted=""` would match all
        /// entries, a silent data-integrity hole.
        smart_account_redacted: RedactedStrkey,
    },

    /// A version-2 signer-set baseline was recorded for a context rule.
    ///
    /// Records the rule's full signer identities and its simple-threshold
    /// observation (`null` when the rule has none) as observed at
    /// `observed_at_ledger_seq`. Written only through
    /// `SignersManager::emit_baseline`, from `SignersManager::list_signers`,
    /// `SignersManager::refresh_signer_baseline` and
    /// `SignersManager::baseline_confirmed_install`; the repository gate
    /// `check-no-direct-sasignersetbaselined-emit.sh` enforces that invariant.
    /// Read by `AuditReader::find_latest_signer_set_view`, which keys this row
    /// on `(rule_id, account_digest)`.
    ///
    /// # TOCTOU anchor (`prev_chain_tip_hash`)
    ///
    /// `prev_chain_tip_hash` MUST be sourced from
    /// `AuditWriter::current_chain_tip()` inside the same write critical
    /// section. Build the row in the `build` closure of
    /// [`AuditWriter::write_built`](crate::audit_log::writer::AuditWriter::write_built),
    /// which drains the outbox and completes any rotation before the tip is
    /// read.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` is first-5-last-5 and serves display and
    /// filtering. The snapshot carries full identities for comparison and is
    /// written only to the local audit log, never to a network endpoint.
    ///
    SaSignerSetBaselinedV2 {
        /// Context rule ID being baselined.
        rule_id: u32,
        /// The observed signer set and threshold observation.
        snapshot: super::signer_set::SignerSetSnapshotV2,
        /// Ledger sequence at which the on-chain state was read.
        observed_at_ledger_seq: u32,
        /// Unix timestamp (milliseconds) when the observation was made.
        observed_at_unix_ms: u64,
        /// Reason this baseline was recorded.
        baseline_reason: BaselineReason,
        /// SHA-256 of the most recently written audit entry at emission time,
        /// as 64 lowercase hex characters.
        ///
        /// Binds the baseline to a chain tip so a stale baseline cannot be
        /// replayed ahead of newer signer-set rows.
        #[serde(with = "super::signer_set::hex32")]
        prev_chain_tip_hash: [u8; 32],
        /// The account digest (`signer_set::account_digest`) of the network
        /// passphrase and the full smart-account C-strkey, as 64 lowercase
        /// hex characters; the reader's account key for this row.
        #[serde(with = "super::signer_set::hex32")]
        account_digest: [u8; 32],
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
    },

    /// A signer was added to a context rule; version-2 state row.
    ///
    /// Records the rule's full signer set after the change. Read by
    /// `AuditReader::find_latest_signer_set_view`, which keys this row on
    /// `(rule_id, account_digest)`.
    ///
    /// # Redaction
    ///
    /// See `SaSignerSetBaselinedV2`; the same discipline applies.
    ///
    SaSignerAddedV2 {
        /// Context rule ID the signer was added to.
        rule_id: u32,
        /// Signer ID the smart-account contract assigned.
        signer_id: u32,
        /// The signer set and threshold observation after the change.
        snapshot: super::signer_set::SignerSetSnapshotV2,
        /// The account digest, as 64 lowercase hex characters.
        #[serde(with = "super::signer_set::hex32")]
        account_digest: [u8; 32],
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
    },

    /// A signer was removed from a context rule; version-2 state row.
    ///
    /// Records the rule's full signer set after the change. Read by
    /// `AuditReader::find_latest_signer_set_view`, which keys this row on
    /// `(rule_id, account_digest)`.
    ///
    /// # Redaction
    ///
    /// See `SaSignerSetBaselinedV2`; the same discipline applies.
    ///
    SaSignerRemovedV2 {
        /// Context rule ID the signer was removed from.
        rule_id: u32,
        /// Signer ID that was removed.
        signer_id: u32,
        /// The signer set and threshold observation after the change.
        snapshot: super::signer_set::SignerSetSnapshotV2,
        /// The account digest, as 64 lowercase hex characters.
        #[serde(with = "super::signer_set::hex32")]
        account_digest: [u8; 32],
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
    },

    /// A context rule's threshold observation changed; version-2 state row.
    ///
    /// Records the threshold observation before the change and the rule's
    /// full signer set after it; the resulting threshold is
    /// `snapshot.threshold`. Either side may be `null`, which records that no
    /// simple-threshold policy was observed. Read by
    /// `AuditReader::find_latest_signer_set_view`, which keys this row on
    /// `(rule_id, account_digest)`.
    ///
    /// # Redaction
    ///
    /// See `SaSignerSetBaselinedV2`; the same discipline applies.
    ///
    SaThresholdChangedV2 {
        /// Context rule ID whose threshold observation changed.
        rule_id: u32,
        /// The threshold observation before the change.
        ///
        /// Required on the wire: `null` records that no simple-threshold
        /// policy was observed, and a row without the key is refused.
        #[serde(deserialize_with = "super::signer_set::hex32::required_threshold")]
        previous_threshold: Option<super::signer_set::ThresholdObservation>,
        /// The signer set and threshold observation after the change.
        snapshot: super::signer_set::SignerSetSnapshotV2,
        /// The account digest, as 64 lowercase hex characters.
        #[serde(with = "super::signer_set::hex32")]
        account_digest: [u8; 32],
        /// Smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
    },

    /// Verifier wasm-hash drift was detected during a signing path re-fetch.
    ///
    /// Emitted by `VerifiersManager::verify_pinned_verifier_against_chain` when the
    /// live two-RPC wasm-hash re-fetch disagrees with the hash pinned at rule-install
    /// time.  The signing operation is aborted before any signature bytes are
    /// produced.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` and `deploy_address_redacted` are first-5-last-5
    /// C-strkeys. `pinned_hash_first8` and `observed_hash_first8` are the first
    /// eight bytes (16 lowercase hex characters) of the respective 32-byte wasm
    /// hashes, or `"none"` when the contract carries no wasm hash.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// `AuditEntry::request_id` field (common to all event kinds).
    ///
    /// # Backward compatibility
    ///
    /// `observed_executable` is the only field with a default: rows without it
    /// read as `None`. Every other field carries no `#[serde(default)]`, so a
    /// row missing one fails to deserialize instead of silently producing an
    /// empty string. The `#[non_exhaustive]` attribute on `EventKind` preserves
    /// source compatibility for external-crate matches when new variants land.
    ///
    SaVerifierHashDrift {
        /// Context-rule identifier for which drift was detected (non-sensitive on-chain ID).
        rule_id: u32,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// Redacted deploy address of the drifted verifier contract, first-5-last-5 C-strkey.
        deploy_address_redacted: RedactedStrkey,
        /// First eight bytes (16 lowercase hex characters) of the wasm hash
        /// pinned at rule-install time.
        pinned_hash_first8: String,
        /// First eight bytes (16 lowercase hex characters) of the effective
        /// hash observed via two-RPC re-fetch: the wasm hash or the hash an
        /// external reference resolved to; `"none"` for no wasm code or an
        /// unresolved reference, which have no hash.
        observed_hash_first8: String,
        /// Bounded summary of the observed executable: `wasm`, `no code`, or
        /// `external reference owner <redacted> tag "<bounded>" resolved
        /// <full hash or unset>`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_executable: Option<String>,
    },

    /// Policy wasm-hash drift was detected during a signing path re-fetch.
    ///
    /// Parallel to [`EventKind::SaVerifierHashDrift`] for the threshold-policy
    /// contract path.  Emitted by
    /// `VerifiersManager::verify_pinned_policy_against_chain` when the live
    /// two-RPC wasm-hash re-fetch disagrees with the hash pinned at rule-install
    /// time.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` and `deploy_address_redacted` are first-5-last-5
    /// C-strkeys. `pinned_hash_first8` and `observed_hash_first8` are the first
    /// eight bytes (16 lowercase hex characters) of the respective 32-byte wasm
    /// hashes, or `"none"` when the contract carries no wasm hash.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// `AuditEntry::request_id` field (common to all event kinds).
    ///
    /// # Backward compatibility
    ///
    /// `observed_executable` is the only field with a default: rows without it
    /// read as `None`. Tampered or malformed wire input missing any other
    /// field must fail deserialization, not silently default.
    ///
    SaPolicyHashDrift {
        /// Context-rule identifier for which drift was detected.
        rule_id: u32,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// Redacted deploy address of the drifted policy contract, first-5-last-5 C-strkey.
        deploy_address_redacted: RedactedStrkey,
        /// First eight bytes (16 lowercase hex characters) of the pinned wasm
        /// hash.
        pinned_hash_first8: String,
        /// First eight bytes (16 lowercase hex characters) of the observed
        /// effective hash, or `"none"`, with the same meaning as on
        /// [`EventKind::SaVerifierHashDrift`].
        observed_hash_first8: String,
        /// Bounded summary of the observed executable, in the form described
        /// on [`EventKind::SaVerifierHashDrift`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_executable: Option<String>,
    },

    /// A mutable-contract override was acknowledged.
    ///
    /// Written when a rule install or a verifier or policy add admits a
    /// referenced contract that has a non-zero `Admin` or `Owner` storage key
    /// or an owner-managed external-reference executable, because the
    /// operator passed `--accept-mutable-verifier`.  The audit row records the
    /// acknowledgement with an ISO-8601 timestamp so the forensic trail is
    /// complete.
    ///
    /// # Fields
    ///
    /// - `contract_kind`: typed closed set identifying verifier vs policy
    ///   contract.
    /// - `override_acknowledged_at`: ISO-8601 UTC timestamp (RFC 3339 format)
    ///   of when the CLI flag was processed.
    /// - `executable_owner_redacted` / `executable_tag`: the owner and tag of
    ///   an external-reference executable; absent for an admin or owner key.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` and `contract_address_redacted` are
    /// first-5-last-5 C-strkey.  The `contract_kind` and timestamp are not secret.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// `AuditEntry::request_id` field (common to all event kinds).
    ///
    /// The row carries the rule id and the operation's `request_id`, and is
    /// written after the rule install or the verifier or policy add confirms,
    /// before the row that records the rule's pins. A refused operation
    /// writes none.
    ///
    /// # Backward compatibility
    ///
    /// `rule_id`, `executable_owner_redacted` and `executable_tag` default to
    /// `None`, so rows without them keep deserialising. Every other field
    /// carries no `#[serde(default)]`: tampered or malformed wire input
    /// missing one MUST fail deserialisation, not silently default.
    ///
    SaMutableContractOverride {
        /// Context-rule identifier to which the overridden contract belongs;
        /// absent on rows written by earlier wallet versions.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<u32>,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// Redacted address of the mutable contract, first-5-last-5 C-strkey.
        contract_address_redacted: RedactedStrkey,
        /// Which contract kind triggered the override.
        ///
        /// Typed closed set; serialises as `"verifier"` or `"policy"`.
        /// Named `contract_kind` (not `kind`) to avoid colliding with the serde
        /// `#[serde(tag = "kind")]` internal-tag field on `EventKind`.
        contract_kind: ContractKind,
        /// ISO-8601 UTC timestamp (RFC 3339) of when the override was acknowledged.
        override_acknowledged_at: String,
        /// Owner of the contract's external-reference executable, redacted
        /// first-5-last-5; `None` when the override covers an admin or owner
        /// storage key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executable_owner_redacted: Option<RedactedStrkey>,
        /// Tag of the contract's external-reference executable, rendered
        /// through [`crate::observability::untrusted_display_bounded`]; `None`
        /// when the override covers an admin or owner storage key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executable_tag: Option<String>,
    },

    /// An unknown-wasm-hash override was acknowledged.
    ///
    /// Written when a rule install or a verifier or policy add admits a
    /// referenced contract whose wasm hash is NOT in the compile-time
    /// allowlist (`VERIFIER_ALLOWLIST` / `THRESHOLD_POLICY_WASM_HASHES`),
    /// because the operator passed `--accept-unknown-verifier` (fail closed by
    /// default with opt-in).  The audit row records the acknowledgement and the
    /// `observed_hash_first8` for forensic correlation.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` and `contract_address_redacted` are
    /// first-5-last-5 C-strkeys. `observed_hash_first8` carries the first eight
    /// bytes (16 lowercase hex characters) of the unrecognized wasm hash (not
    /// secret; it is an on-chain identifier).
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// `AuditEntry::request_id` field (common to all event kinds).
    ///
    /// The row carries the rule id and the operation's `request_id`, and is
    /// written after the rule install or the verifier or policy add confirms,
    /// before the row that records the rule's pins. A refused operation
    /// writes none.
    ///
    /// # Backward compatibility
    ///
    /// `rule_id` defaults to `None`, so rows without it keep deserialising.
    /// Every other field carries no `#[serde(default)]`: tampered or malformed
    /// wire input missing one MUST fail deserialisation, not silently default.
    ///
    SaUnknownContractOverride {
        /// Context-rule identifier to which the overridden contract belongs;
        /// absent on rows written by earlier wallet versions.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<u32>,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// Redacted address of the contract with the unknown wasm hash,
        /// first-5-last-5 C-strkey.
        contract_address_redacted: RedactedStrkey,
        /// Which contract kind triggered the override.
        ///
        /// Typed closed set; serialises as `"verifier"` or `"policy"`.
        /// Named `contract_kind` (not `kind`) to avoid colliding with the serde
        /// `#[serde(tag = "kind")]` internal-tag field on `EventKind`.
        contract_kind: ContractKind,
        /// ISO-8601 UTC timestamp (RFC 3339) of when the override was acknowledged.
        override_acknowledged_at: String,
        /// First eight bytes (16 lowercase hex characters) of the unrecognized
        /// wasm hash for forensic correlation.
        ///
        /// Not secret; it is an on-chain identifier (the hash is public on the
        /// ledger).  Included to allow operators to identify the exact contract
        /// binary that was accepted under the unknown-wasm override.
        observed_hash_first8: String,
    },

    /// The last entry of a rotated file, which names the file's archive.
    ///
    /// The writer appends it before it renames the file. `audit verify` compares
    /// `next_file_name` with the name of the file it reads and reports a mismatch
    /// as `RotationGap`, so an archive moved to another timestamp is detected.
    AuditRotationHandoff {
        /// Base name of the archive that holds this entry, for example
        /// `default.jsonl.20260429T123456789`; not the name of the next file.
        ///
        /// The name is `<stem>.` and a rotation timestamp at second
        /// (`YYYYMMDDTHHMMSS`) or millisecond (`YYYYMMDDTHHMMSSmmm`) precision. A
        /// millisecond name can end in a `-<digits>` collision suffix.
        next_file_name: String,
        /// Whether entry tags are in force when this handoff is written; every
        /// later file then carries them.
        ///
        /// Absent when false, which keeps the serialized form of rows without the
        /// field. The flag is part of the hashed body, so removing it breaks the
        /// chain.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        entry_tags: bool,
    },

    /// Verifier wasm hash on a context rule was migrated from one hash to
    /// another via `smart-account migrate-verifier`.
    ///
    /// Emitted per affected rule after on-chain submission of the migration
    /// transaction. The per-rule emission allows operator triage to enumerate
    /// exactly which rules were rewritten in a multi-rule migration batch.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` is first-5-last-5 C-strkey. `from_hash_first8`
    /// and `to_hash_first8` are the first eight bytes (16 lowercase hex
    /// characters) of the respective 32-byte wasm hashes, or `"none"`.
    /// `tx_hash_redacted` is first-8-last-8 of the Stellar transaction hash,
    /// matching the `wasm_hash_prefix` / `tx_hash_redacted` discipline.
    ///
    /// # Backward compatibility
    ///
    /// No `#[serde(default)]` on fields; this variant has no legacy entries that
    /// predate it. Tampered or malformed wire input (missing field) must fail
    /// deserialization, not silently default.
    SaVerifierMigrated {
        /// Context-rule identifier that was migrated (non-sensitive on-chain ID).
        rule_id: u32,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// First eight bytes (16 lowercase hex characters) of the
        /// pre-migration verifier wasm hash, or `"none"`.
        from_hash_first8: String,
        /// First eight bytes (16 lowercase hex characters) of the
        /// post-migration verifier wasm hash, or `"none"`.
        to_hash_first8: String,
        /// Stellar transaction hash of the migration submission.
        ///
        /// Redacted first-8-last-8 (matching `tx_hash_redacted`
        /// discipline for `SmartAccountDeployed`).
        tx_hash_redacted: String,
    },

    /// Caller explicitly accepted single-verifier signing on a high-value
    /// account through the `accept_single_verifier` opt-in of
    /// `sign_with_passkey_rule`.
    ///
    /// Emitted when the diversification enforce-default trigger would have fired
    /// (`SaError::VerifierDiversificationRequired`) but the caller sets the
    /// `accept_single_verifier` opt-in.  The audit row is the forensic record:
    /// the caller's explicit acknowledgement of reduced diversification is
    /// persisted regardless of the signing outcome.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` is first-5-last-5 C-strkey.
    /// `verifier_hash_first8` is the first eight bytes (16 lowercase hex
    /// characters) of the single verifier wasm hash, or `""` when none is
    /// available. `observed_value_threshold_stroops` is `-1`, the value the
    /// guard sets when it does not know the threshold (not secret).
    ///
    /// # Backward compatibility
    ///
    /// No `#[serde(default)]` on fields; this variant has no legacy entries that
    /// predate it. Tampered or malformed wire input must fail deserialization.
    SaVerifierDiversificationOverride {
        /// Context-rule identifier for which the opt-in was acknowledged.
        rule_id: u32,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// First eight bytes (16 lowercase hex characters) of the single
        /// verifier wasm hash the rule references, or `""` when unavailable.
        verifier_hash_first8: String,
        /// Observed per-transaction value threshold of the rule (stroops);
        /// `-1` when the guard does not know it. The guard sets this to `-1`.
        observed_value_threshold_stroops: i64,
        /// ISO-8601 UTC timestamp (RFC 3339) when the operator opt-in was
        /// acknowledged.
        override_acknowledged_at: String,
    },

    /// Startup-advisory emitted when a context rule references a revoked or
    /// retired verifier wasm hash.
    ///
    /// Emitted by `run_startup_advisory` per affected rule. Provides a durable
    /// audit-log record of advisory emissions independent of stderr capture,
    /// allowing operators to query the log for historical advisories.
    ///
    /// `run_startup_advisory` emits this row using the local audit-log path
    /// only; no network call is involved.
    ///
    /// # Redaction
    ///
    /// `smart_account_redacted` is first-5-last-5 C-strkey.
    /// `revoked_hash_first8` is the first eight bytes (16 lowercase hex
    /// characters) of the advisory hash (not secret, on-chain identifier).
    /// `advised_status` is a typed closed set.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// [`AuditEntry::request_id`](super::entry::AuditEntry::request_id) field
    /// (common to all event kinds).
    ///
    /// # Backward compatibility
    ///
    /// No `#[serde(default)]` on fields; this variant has no legacy entries that
    /// predate it. Tampered or malformed wire input must fail deserialization.
    SaVerifierAllowlistAdvisory {
        /// Context-rule identifier referencing the revoked or retired verifier.
        rule_id: u32,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// First eight bytes (16 lowercase hex characters) of the revoked or
        /// retired verifier wasm hash.
        revoked_hash_first8: String,
        /// Closed-set classification of the offending allowlist status.
        ///
        /// Typed closed set: `Revoked` or `Retired`.  Serialises as
        /// `"revoked"` or `"retired"` via `#[serde(rename_all = "snake_case")]`.
        advised_status: VerifierAdvisoryKind,
    },

    /// A policy was added to a context rule via `smart-account rules add-policy`.
    ///
    /// Emitted by `ContextRuleManager::add_policy` after a successful on-chain
    /// `add_policy(context_rule_id, policy, install_param) -> u32` invocation.
    ///
    /// # Field redaction
    ///
    /// `smart_account_redacted` is the C-strkey redacted first-5-last-5.
    /// `policy_address_redacted` is the policy contract C-strkey redacted
    /// first-5-last-5.  `transaction_hash_redacted` is first-8-last-8 of the
    /// Stellar transaction hash.
    ///
    /// `rule_id` and `policy_id` are public on-chain identifiers.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// [`AuditEntry::request_id`](super::entry::AuditEntry::request_id) field.
    ///
    /// # Schema additivity
    ///
    /// `#[non_exhaustive]` preserves source compatibility for external-crate
    /// matches; in-crate `audit verify` matches every variant exhaustively.
    SaPolicyAdded {
        /// On-chain context rule ID the policy was added to (non-sensitive).
        rule_id: u32,
        /// On-chain policy ID assigned by the smart-account registry.
        ///
        /// Returned by `add_policy` as its `u32` return value.
        policy_id: u32,
        /// Policy contract C-strkey, redacted first-5-last-5.
        policy_address_redacted: RedactedStrkey,
        /// Stellar transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
    },

    /// A policy was removed from a context rule via `smart-account rules remove-policy`.
    ///
    /// Emitted by `ContextRuleManager::remove_policy` after a successful
    /// on-chain `remove_policy(context_rule_id, policy_id)` invocation.
    ///
    /// # Field redaction
    ///
    /// `smart_account_redacted` is the C-strkey redacted first-5-last-5.
    /// `transaction_hash_redacted` is first-8-last-8 of the Stellar transaction
    /// hash.
    ///
    /// `rule_id` and `policy_id` are on-chain public identifiers.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// [`AuditEntry::request_id`](super::entry::AuditEntry::request_id) field.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaPolicyRemoved {
        /// On-chain context rule ID the policy was removed from (non-sensitive).
        rule_id: u32,
        /// On-chain policy ID that was removed.
        policy_id: u32,
        /// Stellar transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
    },

    /// A spending-limit policy's `spending_limit` value was retuned via
    /// `smart-account rules set-spending-limit`.
    ///
    /// Emitted by `SignersManager::set_spending_limit` after a successful
    /// on-chain `set_spending_limit(spending_limit, context_rule, smart_account)`
    /// invocation. Carries both old and new limit values for forensic
    /// correlation; `period_ledgers` is included because the OZ contract does
    /// not allow retuning it (immutable post-install; retuning the period
    /// requires remove-policy + add-policy, which resets rolling spend
    /// history) and its presence here confirms which policy configuration was
    /// retuned.
    ///
    /// # Field redaction
    ///
    /// `smart_account_redacted` is the C-strkey redacted first-5-last-5.
    /// `policy_address_redacted` is the spending-limit-policy contract
    /// C-strkey redacted first-5-last-5. `transaction_hash_redacted` is
    /// first-8-last-8 of the Stellar transaction hash.
    ///
    /// `rule_id`, `old_limit`, `new_limit`, and `period_ledgers` are public
    /// on-chain values.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// [`AuditEntry::request_id`](super::entry::AuditEntry::request_id) field.
    /// This variant intentionally has NO field named `request_id`: `EventKind`
    /// is flattened into `AuditEntry` via `#[serde(flatten)]`, so a same-named
    /// variant field would collide with the top-level field on deserialize.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaSpendingLimitRetuned {
        /// On-chain context rule ID whose spending-limit policy was retuned
        /// (non-sensitive).
        rule_id: u32,
        /// Spending limit before the change, in stroops.
        ///
        /// Wire-encoded as a decimal string (`i128_decimal_str`); see that
        /// module's rustdoc for why a bare `i128` cannot appear on this
        /// internally-tagged enum.
        #[serde(with = "i128_decimal_str")]
        old_limit: i128,
        /// Spending limit requested by the caller, in stroops.
        ///
        /// Wire-encoded as a decimal string; see `old_limit`.
        #[serde(with = "i128_decimal_str")]
        new_limit: i128,
        /// The policy's rolling-window period in ledgers (unchanged by this
        /// operation; OZ `set_spending_limit` mutates only the limit).
        period_ledgers: u32,
        /// Spending-limit-policy contract C-strkey, redacted first-5-last-5.
        policy_address_redacted: RedactedStrkey,
        /// Stellar transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
    },

    /// A weighted-threshold policy's `threshold` value was changed via
    /// `smart-account signers set-weighted-threshold`.
    ///
    /// Emitted by `SignersManager::set_weighted_threshold` after a
    /// successful on-chain `set_threshold(threshold, context_rule,
    /// smart_account)` invocation on the weighted-threshold-policy contract.
    /// Carries both old and new threshold values for forensic correlation;
    /// `old_threshold` is sourced from a pre-read `get_threshold` view call
    /// made before submission.
    ///
    /// # Field redaction
    ///
    /// `smart_account_redacted` is the C-strkey redacted first-5-last-5.
    /// `policy_address_redacted` is the weighted-threshold-policy contract
    /// C-strkey redacted first-5-last-5. `transaction_hash_redacted` is
    /// first-8-last-8 of the Stellar transaction hash.
    ///
    /// `rule_id`, `old_threshold`, and `new_threshold` are public on-chain values.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// [`AuditEntry::request_id`](super::entry::AuditEntry::request_id) field.
    /// This variant intentionally has NO field named `request_id`.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaWeightedThresholdChanged {
        /// On-chain context rule ID whose weighted-threshold policy was changed.
        rule_id: u32,
        /// Threshold before the change (from the pre-read `get_threshold` view).
        old_threshold: u32,
        /// Threshold requested by the caller.
        new_threshold: u32,
        /// Weighted-threshold-policy contract C-strkey, redacted first-5-last-5.
        policy_address_redacted: RedactedStrkey,
        /// Stellar transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
    },

    /// A signer's weight in a weighted-threshold policy was changed via
    /// `smart-account signers set-signer-weight`.
    ///
    /// Emitted by `SignersManager::set_signer_weight` after a successful
    /// on-chain `set_signer_weight(signer, weight, context_rule,
    /// smart_account)` invocation. `old_weight` is sourced from a pre-read
    /// `get_signer_weights` view call made before submission (`0` if the
    /// signer was absent from the map, matching the OZ "no weight configured
    /// contributes zero" semantics).
    ///
    /// # Field redaction
    ///
    /// `signer_identity_redacted` is a redacted, kind-labelled identity string
    /// (`"delegated:<first5>...<last5>"` or `"external:<first5>...<last5>"` of
    /// the verifier address), never the raw G-strkey or key material.
    /// `policy_address_redacted` and `smart_account_redacted` are C-strkeys
    /// redacted first-5-last-5. `transaction_hash_redacted` is
    /// first-8-last-8 of the Stellar transaction hash.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// [`AuditEntry::request_id`](super::entry::AuditEntry::request_id) field.
    /// This variant intentionally has NO field named `request_id`.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaSignerWeightChanged {
        /// On-chain context rule ID whose weighted-threshold policy was changed.
        rule_id: u32,
        /// Redacted, kind-labelled identity of the signer whose weight changed.
        signer_identity_redacted: String,
        /// Weight before the change (from the pre-read `get_signer_weights` view).
        old_weight: u32,
        /// Weight requested by the caller.
        new_weight: u32,
        /// Weighted-threshold-policy contract C-strkey, redacted first-5-last-5.
        policy_address_redacted: RedactedStrkey,
        /// Stellar transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
    },

    /// A multicall bundle was successfully submitted and confirmed on-chain.
    ///
    /// Emitted by `multicall::submit_multicall_bundle` after a successful
    /// `submit_signed_invoke` + on-chain confirmation cycle.
    ///
    /// Per-inner execution rows are emitted as separate
    /// [`EventKind::SaMulticallInnerExecuted`] rows, one per inner invocation,
    /// immediately following this parent row.
    ///
    /// # Field redaction
    ///
    /// - `smart_account_redacted`, C-strkey, first-5-last-5.
    /// - `bundle_tx_hash_redacted`, transaction hash, first-8-last-8.
    ///
    /// `rule_id` and `inner_count` are non-sensitive on-chain identifiers.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaMulticallBundleSubmitted {
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// On-chain context rule ID under which the multicall was authorised.
        rule_id: u32,
        /// Transaction hash of the confirmed bundle, redacted first-8-last-8.
        bundle_tx_hash_redacted: String,
        /// Number of inner invocations in the bundle.
        inner_count: u32,
    },

    /// A single inner invocation within a confirmed multicall bundle was executed.
    ///
    /// Emitted once per inner invocation, immediately after
    /// [`EventKind::SaMulticallBundleSubmitted`], in bundle order (inner_index
    /// 0, 1, ..., N-1).
    ///
    /// # Field redaction
    ///
    /// - `bundle_tx_hash_redacted`, first-8-last-8 of the transaction hash.
    /// - `target_contract_redacted`, C-strkey of the target contract, first-5-last-5.
    /// - `return_scval_b64_prefix`, first 32 chars of the base64-encoded return
    ///   `ScVal` (truncated to avoid log bloat; `None` when return is `Void`).
    ///
    /// `inner_index`, `fn_name` are non-sensitive identifiers.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`.
    SaMulticallInnerExecuted {
        /// Transaction hash of the parent bundle, redacted first-8-last-8.
        bundle_tx_hash_redacted: String,
        /// Zero-based index of this inner within the bundle.
        inner_index: u32,
        /// C-strkey of the target contract, redacted first-5-last-5.
        target_contract_redacted: RedactedStrkey,
        /// Soroban function name that was called.
        fn_name: String,
        /// First 32 base64 chars of the `ScVal` return value, or `None` for `Void`.
        return_scval_b64_prefix: Option<String>,
    },

    /// A multicall bundle was denied before or during submission.
    ///
    /// Emitted by `multicall::submit_multicall_bundle` when the bundle is
    /// refused at any phase: `build` validation, `policy_gate` denial,
    /// `rpc_divergence` trust-anchor failure, `simulate` error, `sign` error,
    /// `submit` error, or `post_submit_verification` mismatch.
    ///
    /// `denied_inner_index` is `Some(N)` when the denial was triggered by a
    /// specific inner invocation (e.g. policy per-inner deny); `None` for
    /// aggregate/whole-bundle denials.
    ///
    /// # Field redaction
    ///
    /// - `smart_account_redacted`, C-strkey, first-5-last-5.
    /// - `bundle_tx_hash_redacted`, transaction hash, first-8-last-8, `None`
    ///   when the bundle was denied before submission.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`.
    SaMulticallBundleDenied {
        /// Target smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// On-chain context rule ID under which the multicall was attempted.
        rule_id: u32,
        /// Number of inner invocations in the attempted bundle.
        inner_count: u32,
        /// Zero-based index of the inner invocation that triggered the denial, if any.
        denied_inner_index: Option<u32>,
        /// Observed inner count if the post-submit count mismatch triggered the denial.
        observed_inner_count: Option<u32>,
        /// Denial wire code (e.g. `"multicall.bundle_empty"`,
        /// `"multicall.sa.deployment_failed"`).
        deny_wire_code: String,
        /// Phase from the closed 7-value set at which the bundle was denied.
        ///
        /// One of: `"build"`, `"policy_gate"`, `"rpc_divergence"`, `"simulate"`,
        /// `"sign"`, `"submit"`, `"post_submit_verification"`.
        refusal_phase: String,
        /// Transaction hash of the submission attempt if denial occurred post-submit,
        /// redacted first-8-last-8. `None` for pre-submission denials.
        bundle_tx_hash_redacted: Option<String>,
    },

    /// A multicall router was successfully registered in the local registry.
    ///
    /// Emitted by `smart-account register-multicall` on success, after
    /// `MulticallRegistry::register` writes the entry to disk.
    ///
    /// # Field redaction
    ///
    /// - `address_redacted`, C-strkey of the registered router, first-5-last-5.
    ///
    /// `network_safename` and `wasm_sha256` are non-sensitive configuration identifiers.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaMulticallRegistered {
        /// Network safename (TOML section key; e.g. `"test-sdf-network---september-2015"`).
        network_safename: String,
        /// Registered multicall router C-strkey, redacted first-5-last-5.
        address_redacted: RedactedStrkey,
        /// SHA-256 of the vendored multicall WASM, as 64-char lowercase hex.
        wasm_sha256: String,
    },

    /// A multicall router registration was refused due to a WASM SHA-256 mismatch.
    ///
    /// Emitted by `smart-account register-multicall` when the supplied `--wasm-sha256`
    /// does not equal `MULTICALL_WASM_SHA256`, or when an existing entry has a
    /// different SHA (re-register drift guard).
    ///
    /// # Field redaction
    ///
    /// - `address_redacted`, C-strkey of the refused router, first-5-last-5.
    ///
    /// `attempted_wasm_sha256`, `existing_wasm_sha256`, and `refusal_reason` are
    /// non-sensitive configuration identifiers.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaMulticallRegistrationRefused {
        /// Network safename (TOML section key).
        network_safename: String,
        /// Refused router C-strkey, redacted first-5-last-5.
        address_redacted: RedactedStrkey,
        /// The `wasm_sha256` value the caller attempted to register (64-char hex).
        attempted_wasm_sha256: String,
        /// The `wasm_sha256` value in the existing registry entry, if any.
        existing_wasm_sha256: Option<String>,
        /// Short human-readable refusal reason (e.g. `"sha256_mismatch"`,
        /// `"cli_sha256_check_failed"`).
        refusal_reason: String,
    },

    /// A multicall router was successfully unregistered from the local registry.
    ///
    /// Emitted by `smart-account unregister-multicall` (normal path, not `--force`)
    /// on success, after `MulticallRegistry::unregister` removes the entry.
    ///
    /// # Field redaction
    ///
    /// - `prior_address_redacted`, C-strkey of the removed router, first-5-last-5.
    ///
    /// `network_safename` and `prior_wasm_sha256` are non-sensitive configuration identifiers.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaMulticallUnregistered {
        /// Network safename (TOML section key).
        network_safename: String,
        /// Prior router C-strkey, redacted first-5-last-5.
        prior_address_redacted: RedactedStrkey,
        /// Prior WASM SHA-256 (64-char lowercase hex).
        prior_wasm_sha256: String,
    },

    /// A multicall router was forcibly removed from the local registry via
    /// `smart-account unregister-multicall --force`.
    ///
    /// This is the corruption-recovery path. The raw string values from the TOML
    /// file are included without validation; they may be invalid strkeys or hex
    /// strings. Each raw field is truncated at the last UTF-8 character boundary
    /// at or below 64 bytes if longer; if the full entry still exceeds
    /// `MAX_ENTRY_BYTES` after truncation, sentinel `"<oversized>"` placeholders
    /// replace the raw fields.
    ///
    /// # Audit-row emission discipline
    ///
    /// The audit row is emitted BEFORE any file mutation. If emission fails, the
    /// file is NOT mutated: the row says "tried"; the registry retains the entry;
    /// the operator retries after resolving the emission failure.
    ///
    /// # Field truncation
    ///
    /// - `prior_address_raw`, truncated at the last UTF-8 character boundary at
    ///   or below 64 bytes; `prior_address_raw_truncated = true` when the raw
    ///   value was longer.
    /// - `prior_wasm_sha256_raw`, truncated at the last UTF-8 character boundary
    ///   at or below 64 bytes; `prior_wasm_sha256_raw_truncated = true`.
    /// - `load_warnings`, capped at 32 entries; `load_warnings_truncated = true` when more.
    ///   Each warning string is already capped at 256 bytes by `MulticallRegistry::load`.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaMulticallUnregisteredForce {
        /// Network safename (TOML section key).
        network_safename: String,
        /// Raw address string from TOML (possibly invalid strkey); truncated at
        /// the last UTF-8 character boundary at or below 64 bytes.
        prior_address_raw: String,
        /// `true` when `prior_address_raw` was longer than 64 bytes and was truncated.
        prior_address_raw_truncated: bool,
        /// Raw wasm_sha256 string from TOML (possibly invalid hex); truncated at
        /// the last UTF-8 character boundary at or below 64 bytes.
        prior_wasm_sha256_raw: String,
        /// `true` when `prior_wasm_sha256_raw` was longer than 64 bytes and was truncated.
        prior_wasm_sha256_raw_truncated: bool,
        /// Load warnings accumulated during `MulticallRegistry::load` for this network;
        /// capped at 32 entries.
        load_warnings: Vec<String>,
        /// `true` when more than 32 load warnings were present and the list was capped.
        load_warnings_truncated: bool,
    },

    /// A timelock operation was successfully scheduled on-chain.
    ///
    /// Emitted by `stellar_agent_smart_account::timelock::schedule_upgrade` after
    /// the `Timelock::schedule` transaction is confirmed. The `operation_id_full_hex`
    /// field (64 hex chars) is the canonical cross-reference for `cancel` and
    /// `execute` audit rows; `operation_id_redacted` (first-8-last-8 hex) is
    /// the forensic-log form.
    SaTimelockScheduled {
        /// Redacted operation identifier (first-8-last-8 hex, 19 chars).
        operation_id_redacted: String,
        /// Full 64-character lowercase hex operation identifier.
        ///
        /// Used in `cancel` and `execute` audit rows for cross-referencing.
        /// Operation IDs are public on-chain; no PII is present.
        operation_id_full_hex: String,
        /// Redacted timelock contract address (first-5-last-5 C-strkey).
        timelock_contract_redacted: crate::observability::RedactedStrkey,
        /// Redacted target contract address for the scheduled operation.
        target_redacted: crate::observability::RedactedStrkey,
        /// Name of the function on the target contract that will be called on execute.
        function: String,
        /// Minimum ledger delay before the operation can be executed.
        delay_ledgers: u32,
        /// Redacted G-strkey of the proposer who signed the `schedule` call.
        proposer_redacted: crate::observability::RedactedStrkey,
        /// Redacted transaction hash (first-8-last-8 hex, 19 chars).
        schedule_tx_hash_redacted: String,
        /// Per-request correlation identifier from the originating `schedule_upgrade` call.
        audit_request_id: String,
    },

    /// A pending timelock operation was cancelled.
    ///
    /// Emitted by `stellar_agent_smart_account::timelock::cancel` after the
    /// `Timelock::cancel` transaction is confirmed.
    SaTimelockCancelled {
        /// Redacted operation identifier (first-8-last-8 hex, 19 chars).
        operation_id_redacted: String,
        /// Full 64-character lowercase hex operation identifier.
        ///
        /// Allows `find_pending_timelock_operations` to match by exact
        /// `operation_id_full_hex` rather than the 64-bit collision surface of the
        /// redacted first-8-last-8 form. Operation IDs are public on-chain; no PII
        /// is present.
        operation_id_full_hex: String,
        /// Redacted timelock contract address (first-5-last-5 C-strkey).
        timelock_contract_redacted: crate::observability::RedactedStrkey,
        /// Redacted G-strkey of the canceller who signed the `cancel` call.
        canceller_redacted: crate::observability::RedactedStrkey,
        /// Redacted transaction hash (first-8-last-8 hex, 19 chars).
        cancel_tx_hash_redacted: String,
        /// Per-request correlation identifier from the originating `cancel` call.
        audit_request_id: String,
    },

    /// A ready timelock operation was executed.
    ///
    /// Emitted by `stellar_agent_smart_account::timelock::execute` after the
    /// `Timelock::execute` transaction is confirmed.
    SaTimelockExecuted {
        /// Redacted operation identifier (first-8-last-8 hex, 19 chars).
        operation_id_redacted: String,
        /// Full 64-character lowercase hex operation identifier.
        ///
        /// Allows `find_pending_timelock_operations` to match by exact
        /// `operation_id_full_hex` rather than the 64-bit collision surface of the
        /// redacted first-8-last-8 form. Operation IDs are public on-chain; no PII
        /// is present.
        operation_id_full_hex: String,
        /// Redacted timelock contract address (first-5-last-5 C-strkey).
        timelock_contract_redacted: crate::observability::RedactedStrkey,
        /// Redacted G-strkey of the executor who signed the `execute` call.
        ///
        /// `None` when open-execution mode is used (no configured EXECUTOR_ROLE).
        executor_redacted: Option<crate::observability::RedactedStrkey>,
        /// Redacted transaction hash (first-8-last-8 hex, 19 chars).
        execute_tx_hash_redacted: String,
        /// Per-request correlation identifier from the originating `execute` call.
        audit_request_id: String,
    },

    /// A `cross_confirm_event` call returned `Divergence` on a timelock path.
    ///
    /// Emitted immediately before the divergence error is propagated on the
    /// `schedule`, `cancel`, or `execute` paths so that an on-chain op that
    /// landed (but whose event was not confirmed on both RPCs) leaves a forensic
    /// trail in the audit log.
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; existing match-with-wildcard arms compile.
    ///
    /// # Field redaction
    ///
    /// `smart_account_redacted`: C-strkey first-5-last-5.
    /// `operation_id_redacted`: first-8-last-8 hex.
    /// `tx_hash_redacted`: first-8-last-8 hex.
    SaTimelockDivergencePostSubmit {
        /// Redacted C-strkey of the smart account (first-5-last-5).
        smart_account_redacted: crate::observability::RedactedStrkey,
        /// Redacted timelock operation id (first-8-last-8 hex, 19 chars).
        operation_id_redacted: String,
        /// Redacted transaction hash (first-8-last-8 hex, 19 chars).
        tx_hash_redacted: String,
        /// Which timelock path produced the divergence: `"schedule"`, `"cancel"`,
        /// or `"execute"`.
        path: String,
        /// Whether the event was present on the primary RPC.
        primary_present: bool,
        /// Whether the event was present on the secondary RPC.
        secondary_present: bool,
        /// Per-request correlation identifier.
        ///
        /// Named `audit_request_id` to avoid the serde-flatten collision with
        /// the outer `AuditEntry::request_id` field (same serde-flatten convention
        /// used by all SaTimelock* variants).
        audit_request_id: String,
    },

    /// An External-Ed25519-signed `CallContract` invocation was submitted via
    /// `smart-account execute`.
    ///
    /// Emitted after a successful `submit_signed_invoke` call whose signing
    /// path used an External-Ed25519 rule signer (
    /// `stellar_agent_smart_account::submit::Ed25519RuleSigner`) rather than
    /// the wallet-key `Signer::Delegated` path used by the admin-mutator
    /// verbs. Distinct from [`EventKind::SaRawInvocation`] (the generic
    /// invocation-boundary row emitted alongside this one): this variant
    /// carries the execute-specific call shape for forensic replay.
    ///
    /// # Field redaction
    ///
    /// - `smart_account_redacted`, the authorising smart-account C-strkey,
    ///   first-5-last-5.
    /// - `rule_signer_pubkey_first8`, first 8 hex characters of the rule
    ///   signer's raw Ed25519 public key. Never the full key or the seed.
    /// - `transaction_hash_redacted`, first-8-last-8 of the confirmed
    ///   Stellar transaction hash.
    ///
    /// `target_contract`, `function`, `arg_count`, `auth_rule_ids`, and
    /// `verifier_address` are non-sensitive on-chain identifiers already
    /// visible in the CLI's own success envelope.
    ///
    /// Per-invocation request correlation ID is carried by the top-level
    /// [`AuditEntry::request_id`](super::entry::AuditEntry::request_id)
    /// field. This variant intentionally has NO field named `request_id`
    /// (see the serde-flatten collision documented on the module).
    ///
    /// # Schema additivity
    ///
    /// Additive under `#[non_exhaustive]`; hash-chain integrity preserved.
    SaExternalExecuteSubmitted {
        /// Authorising smart-account C-strkey, redacted first-5-last-5.
        smart_account_redacted: RedactedStrkey,
        /// External target contract C-strkey (non-sensitive on-chain identifier).
        target_contract: String,
        /// Contract function invoked.
        function: String,
        /// Number of `ScVal` arguments passed to the invocation.
        arg_count: u32,
        /// Context rule IDs that authorised the call.
        auth_rule_ids: Vec<u32>,
        /// First 8 hex characters of the rule signer's raw Ed25519 public key.
        rule_signer_pubkey_first8: String,
        /// Ed25519-verifier contract C-strkey used to authenticate the signer.
        verifier_address: String,
        /// Confirmed Stellar transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
    },

    /// The channel accounts of a pool exist on chain and its configuration is
    /// saved.
    ///
    /// `pool init` writes the row after it persists the pool configuration, at
    /// most once for each initialization. A resumed initialization writes it too
    /// when it finds every channel on chain.
    ChannelPoolInitialised {
        /// Funder account, the transaction source and sponsor, redacted
        /// first-5-last-5.
        funder_redacted: String,
        /// Number of channels in the pool initialization.
        channel_count: usize,
        /// Transaction hash, redacted first-8-last-8, or `"unrecorded"` when a
        /// resumed initialization has no hash on record.
        tx_hash_redacted: String,
        /// The confirmation ledger, or the ledger at which a resumed
        /// initialization observed the channels.
        ledger: u32,
    },

    /// A pool channel was allocated to an in-flight submission.
    ///
    /// The allocator writes the row, best effort, when its caller supplies an
    /// audit writer.
    ChannelAcquired {
        /// Channel account, redacted first-5-last-5.
        channel_redacted: String,
        /// BIP-44 derivation index of the channel.
        index: u32,
    },

    /// A pool channel returned to the free pool.
    ///
    /// It is written under the rule of [`Self::ChannelAcquired`].
    ChannelReleased {
        /// Channel account, redacted first-5-last-5.
        channel_redacted: String,
        /// BIP-44 derivation index of the channel.
        index: u32,
        /// Why the channel was released: `"success"`, `"tx_bad_seq"` or `"failed"`.
        outcome: String,
    },

    /// The auth entries of an envelope differ from the entries that were signed.
    ///
    /// No production code writes this row. The smart-account submit path reports
    /// a mismatch as `SaError::AuthMismatch`, which its callers record in an
    /// [`EventKind::SaRawInvocation`] row.
    ///
    /// The row holds no entry bytes and no signature bytes.
    SubmissionAuthMismatch {
        /// Smart account, redacted first-5-last-5; empty for a submission without
        /// one.
        smart_account: String,
        /// Number of auth entries at signing time.
        expected_count: u32,
        /// Number of auth entries in the envelope about to be submitted.
        actual_count: u32,
        /// The [`AuthMismatchReason::label`](crate::error::AuthMismatchReason::label)
        /// of the mismatch.
        reason: String,
    },

    /// The operator approved a pending approval.
    ///
    /// The row precedes the consent: when it cannot be written or queued in the
    /// audit outbox, the approval is refused and nothing is persisted. A consent
    /// that then fails to persist leaves a row for an approval that did not take
    /// effect.
    ///
    /// A remote approval on a standard profile writes
    /// [`EventKind::ApprovalAttestedRemote`]. A protected consent writes this kind
    /// from every surface, also from a signed origin, with `mainnet_presence` set.
    ApprovalAttested {
        /// `ApprovalKind::kind_name()` of the entry, such as `"PaymentSimulated"`.
        approval_kind: String,
        /// MCP tool this approval gates, such as `"stellar_pay_commit"`, or
        /// `toolset:<name>:<capability>` for a toolset gate.
        gated_tool: String,
        /// Hexadecimal SHA-256 digest the row names: of the envelope for a
        /// payment, claim or trustline, of the proposal for a rule proposal, and
        /// of the prepared artifact for an MPP charge. For an x402 payment it is
        /// the subject from [`crate::approval::subject::x402_kind_subject`].
        /// Absent for `ToolsetFirstInvokeGate` and `TrustlineClawbackOptIn`.
        #[serde(skip_serializing_if = "Option::is_none")]
        envelope_sha256_hex: Option<String>,
        /// First eight characters of the approval nonce.
        nonce_prefix: String,
        /// Surface that recorded the consent: `"cli"`, `"serve"`,
        /// `"serve-remote"` or `"cli-mainnet-confirm"`.
        origin: String,
        /// The verified WebAuthn ceremony of a protected consent, on mainnet or
        /// testnet; absent for every other approval.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mainnet_presence: Option<PresenceAudit>,
    },

    /// The operator rejected a pending approval.
    ///
    /// The row precedes the rejection: when it cannot be written or queued in
    /// the audit outbox, the entry stays pending. When the store then fails, the
    /// row stays and the entry can still be pending.
    ///
    /// A rejection that a passkey authorized writes
    /// [`EventKind::ApprovalRejectedRemote`].
    ApprovalRejected {
        /// `ApprovalKind::kind_name()` of the rejected entry.
        approval_kind: String,
        /// First eight characters of the approval nonce.
        nonce_prefix: String,
        /// Surface that recorded the rejection: `"serve"`. Retained logs can
        /// also hold `"serve-remote"`.
        origin: String,
    },

    /// The operator revoked a durable approval.
    ///
    /// The row follows the committed revocation. When it cannot be written or
    /// queued in the audit outbox, the approval stays revoked, the failure is
    /// reported, and a retry does not write the row.
    ApprovalRevoked {
        /// The durable approval's kind.
        approval_kind: String,
        /// First eight characters of the approval nonce.
        nonce_prefix: String,
        /// The deciding surface: `cli`, `serve`, or `serve-remote`.
        origin: String,
        /// The signed-origin credential's pseudonym; local rows omit it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operator_credential_id_redacted: Option<String>,
    },

    /// A remote operator approved a pending approval with a passkey.
    ///
    /// A remote approval must record which operator credential attested, so this kind
    /// requires the pseudonym. The order and the failure rule are those of
    /// [`EventKind::ApprovalAttested`].
    ApprovalAttestedRemote {
        /// `ApprovalKind::kind_name()` of the attested entry.
        approval_kind: String,
        /// MCP tool this approval gates; see
        /// [`ApprovalAttested`](Self::ApprovalAttested).
        gated_tool: String,
        /// The digest the row names, with the values and the absence rule of
        /// [`ApprovalAttested`](Self::ApprovalAttested).
        #[serde(skip_serializing_if = "Option::is_none")]
        envelope_sha256_hex: Option<String>,
        /// First eight characters of the approval nonce.
        nonce_prefix: String,
        /// First 8 hexadecimal characters of `SHA-256(credential_id_b64url)`.
        ///
        /// The pseudonym is one-way, and one credential always gives the same
        /// value. It therefore links the actions of one operator without recording
        /// the credential ID; it is not anonymous.
        operator_credential_id_redacted: String,
    },

    /// A pending approval was rejected with a passkey.
    ///
    /// The passkey is an operator credential of a standard profile's remote
    /// listener, or an approval credential of the signed policy at its signed
    /// origin.
    ///
    /// It keeps the order and the failure rule of
    /// [`EventKind::ApprovalRejected`].
    ApprovalRejectedRemote {
        /// `ApprovalKind::kind_name()` of the rejected entry.
        approval_kind: String,
        /// First eight characters of the approval nonce.
        nonce_prefix: String,
        /// Pseudonym of the credential that rejected, as in
        /// [`ApprovalAttestedRemote`](Self::ApprovalAttestedRemote).
        operator_credential_id_redacted: String,
    },

    /// Records a reported on-chain confirmation.
    ///
    /// The wallet writes no such row; readers accept it in retained logs. A
    /// reported success is recorded on the receipt of an ordinary testnet
    /// exposure alone, and the pending row stands.
    ///
    /// A row for a sized action has `legs` and no `opaque_reason`. A row for an
    /// action the policy could not size has an `opaque_reason` and empty
    /// `legs`, and the outer `envelope_hash` identifies what was submitted. A
    /// row with empty `legs` and no `opaque_reason` records an allow from an
    /// engine that sizes no value.
    ValueActionSubmitted {
        /// The oracle comparison, when one was required.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        witness: Option<CrossCheckRecord>,
        /// The whole approval nonce, when one was required; see
        /// [`ValueActionPending`](Self::ValueActionPending).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_nonce: Option<String>,
        /// The value legs the policy gate sized; empty for an opaque submission
        /// and for an engine that sizes no value.
        legs: Vec<ValueLegRecord>,
        /// Why the policy could not size the submission; never present together
        /// with nonempty `legs`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        opaque_reason: Option<String>,
        /// Transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
        /// Ledger the transaction was confirmed in.
        ledger: u32,
    },

    /// A signed value-moving transaction was recorded before it was sent.
    ///
    /// The row precedes `sendTransaction`, so the log holds the intent whatever
    /// happens to the send. Where the profile has an audit writer, a failed
    /// write refuses the send.
    ///
    /// No endpoint answer closes the row: the row of a sent submission stands.
    ///
    /// After a successful pending append, the recorder tries to add a closing
    /// [`Self::ValueActionFailed`] row for an attempt that ends before the send.
    /// It leaves the pending row open after the bytes were exposed, for a
    /// duplicate of a submission the spending window holds, and when a submission
    /// with an attached operation reports `NotSent` or its receipt mark fails
    /// after consumption.
    ValueActionPending {
        /// The oracle comparison, when one was required.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        witness: Option<CrossCheckRecord>,
        /// The whole approval nonce presented for this submission, when one was
        /// required.
        ///
        /// The protected-payment check compares the whole nonce with the parked
        /// approval nonce. A protected payment has spent it before the row.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_nonce: Option<String>,
        /// The value legs the policy gate sized. Empty when the engine sizes no
        /// value, and for a pool initialization or a contract call without value.
        legs: Vec<ValueLegRecord>,
        /// Transaction hash computed locally from the envelope, redacted
        /// first-8-last-8.
        transaction_hash_redacted: String,
        /// The account whose sequence the transaction consumes, redacted
        /// first-5-last-5.
        source_redacted: String,
        /// The sequence number the transaction consumes.
        sequence: i64,
        /// BLAKE3 digest of the verified policy that decided the submission, as 64
        /// lowercase hexadecimal characters. Absent when the row records no policy
        /// provenance.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy_digest: Option<String>,
        /// Zero-based position of the deciding rule in the policy document. Absent
        /// when the row records no policy provenance.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_index: Option<u32>,
    },

    /// A recorded value-moving submission that never left the wallet.
    ///
    /// It closes the [`Self::ValueActionPending`] row of a submission the
    /// recorder refused before the send, or of a pool attempt that was never
    /// transmitted. No endpoint answer writes it: a refused send, a reported
    /// failure and a missing transaction keep the pending row and the
    /// reservation.
    ///
    /// The row does not prove that the spending reservation was released,
    /// because that cleanup is best effort. An unlinked window entry outside
    /// the total budget that is left standing counts through its accounting
    /// horizon, or until an operator clears it when it is untimed.
    ValueActionFailed {
        /// The whole approval nonce, when one was required; see
        /// [`ValueActionPending`](Self::ValueActionPending).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_nonce: Option<String>,
        /// The value legs the policy gate sized.
        legs: Vec<ValueLegRecord>,
        /// Transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
        /// Wire code of the refusal, such as `"submission.not_transmitted"`.
        code: String,
    },

    /// An accounting decision ended a reservation's accounting horizon.
    ///
    /// The row records accounting expiry, never transaction failure: the chain
    /// outcome stays unknown. The spending window commits the expiry together
    /// with the obligation to write this row, and the verified retained history
    /// holds at most one row per `decision_id`.
    ///
    /// The outer `envelope_hash` carries the reservation identifier.
    SubmissionAccountingExpired {
        /// Lowercase hexadecimal SHA-256 over the chain, passphrase hash,
        /// reservation, committing generation and disposition.
        decision_id: String,
        /// The spending-window generation that committed the expiry.
        generation: u64,
        /// Transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
        /// The checked local expiry time, in Unix milliseconds.
        observed_at_ms: u64,
        /// The latest accounting horizon affected, in Unix milliseconds.
        accounting_until_ms: u64,
        /// Always `"submission.accounting_expired"`.
        code: String,
        /// Always `"unknown"`.
        chain_outcome: String,
    },

    /// An operation took a state step or established its exposure.
    ///
    /// The operation store appends the row before it commits the step, so a step
    /// whose commit failed leaves a row. `commit_id` permits a comparison with the
    /// retained transition, which `audit verify` does not make.
    OperationTransition {
        /// The operation identifier: 16 bytes as lowercase hexadecimal.
        operation_id: String,
        /// The attempt the step belongs to, starting at 1; absent for a
        /// step before the first attempt.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt_index: Option<u32>,
        /// The state the operation left; absent for its creation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_state: Option<String>,
        /// The state the operation entered, or `"expose"` for the commit
        /// that establishes an attempt's exposure.
        step: String,
        /// The commit identifier: 16 random bytes as lowercase hexadecimal.
        commit_id: String,
        /// SHA-256 of the ordered endpoint answers behind a recovery decision, as
        /// lowercase hexadecimal. The step that retries a submission carries the
        /// digest of the decision that permits it. Absent for every other step.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence_digest: Option<String>,
        /// The primary endpoint's deciding ledger, present with
        /// `evidence_digest`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        primary_ledger: Option<u32>,
        /// The oracle's deciding ledger, present with `evidence_digest`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        witness_ledger: Option<u32>,
        /// The receipt release code the decision projects, such as
        /// `accounting.released_on_evidence` for non-inclusion.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        release_code: Option<String>,
    },

    /// An operation recorded recovery evidence or a sequence release.
    ///
    /// The operation store appends one row, before it commits, for each commit
    /// that adds evidence or records a release. The row carries digests and
    /// ledger numbers, never an endpoint URL or a secret.
    OperationEvidence {
        /// The operation identifier: 16 bytes as lowercase hexadecimal.
        operation_id: String,
        /// The attempt the evidence belongs to, starting at 1.
        attempt_index: u32,
        /// The evidence sequence numbers the commit adds; `null` for a release
        /// without new evidence.
        evidence_seqs: Option<EvidenceSeqRange>,
        /// The digest and observed ledger of each added row, in sequence
        /// order.
        rows: Vec<OperationEvidenceRow>,
        /// Whether the commit records a sequence release: the attempt's first, or
        /// a matched release that replaces an unmatched one.
        sequence_released: bool,
        /// The primary endpoint's release ledger, with a release.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        primary_ledger: Option<u32>,
        /// The witness endpoint's release ledger, with a release.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        witness_ledger: Option<u32>,
        /// The release's minimum close time in Unix milliseconds, with a release.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_close_time_ms: Option<u64>,
        /// The commit identifier: 16 random bytes as lowercase hexadecimal.
        commit_id: String,
    },

    /// The operator acknowledged the clear of a submission receipt.
    ///
    /// `tx receipt clear --acknowledge` writes the row after it reconciles the
    /// submission and before it changes the window capacity and the receipt. Either
    /// change can still fail, and a rerun writes no second row. The row is not a
    /// settlement and establishes no chain outcome. A cleared receipt owes no
    /// `value_action_*` row.
    SubmissionReceiptCleared {
        /// Transaction hash, redacted first-8-last-8.
        transaction_hash_redacted: String,
        /// The receipt status the clear replaces: `"pending"` or `"ambiguous"`,
        /// without a hold also `"failed"`, and under an untimed hold also `"success"`,
        /// `"failed"` or `"reorged"`.
        cleared_from: String,
        /// Whether the clear is to stop a counted window entry from counting: an
        /// unlinked untimed entry outside the total budget. The row precedes the window
        /// change, so the value is the intended effect until that change succeeds.
        ///
        /// False for a bounded hold, for a hold of bound signed-intent bookkeeping
        /// or total-budget rows alone, for a hold that accounting expiry ended
        /// during the clear, and without a held reservation.
        reservation_released: bool,
        /// Whether the operator acknowledged that untimed bytes can still apply
        /// after their spend stops counting. Absent when false.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unbounded_exposure: bool,
        /// Wire code of what the clear rests on; absent when nothing was observed
        /// and in older rows.
        ///
        /// An accounting expiry gives `"submission.accounting_expired"`. Under an
        /// untimed hold whose receipt keeps its recorded outcome, it is the endpoint's
        /// current answer: `"submission.reported_success"` or
        /// `"submission.retention_expired"`. Older rows can hold another accounting
        /// disposition, `"submission.sequence_consumed"` or
        /// `"submission.time_bound_passed"`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence: Option<String>,
    },

    /// An x402 payment authorization was signed and is about to leave the wallet.
    ///
    /// The row is durable before the signed authorization first leaves the
    /// wallet, in the RPC re-simulation; a failed write withholds the
    /// authorization. The host settles the payment, so the wallet records no
    /// submission. After a later failure on the same request, the wallet tries to
    /// add an [`EventKind::X402AuthorizationWithheld`] row with the same
    /// `request_id`.
    ///
    /// The row holds no signature and no token.
    X402PaymentAuthorized {
        /// The oracle comparison, when one was required.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        witness: Option<CrossCheckRecord>,
        /// The last ledger at which the signed authorization is valid on chain.
        /// Absent in rows that do not record it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature_expiration_ledger: Option<u32>,
        /// The value legs the policy gate sized. The destination is the redacted
        /// `pay_to` recipient, and the asset is the token contract.
        legs: Vec<ValueLegRecord>,
        /// x402 CAIP-2 network, such as `"stellar:testnet"`. The facilitator
        /// supplies it, so it is truncated to [`RECORDED_STR_MAX`] characters.
        network: String,
        /// x402 payment scheme, such as `"exact"`. The facilitator supplies it, so
        /// it is truncated to [`RECORDED_STR_MAX`] characters.
        scheme: String,
        /// BLAKE3 digest of the verified policy that decided the authorization, as
        /// 64 lowercase hexadecimal characters. Absent when the row records no
        /// policy provenance.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy_digest: Option<String>,
        /// The signed sequence of that policy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy_sequence: Option<i64>,
        /// Zero-based position of the deciding rule in the policy document.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_index: Option<u32>,
        /// The evaluation instant in Unix milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evaluated_at_ms: Option<u64>,
    },

    /// An x402 payment ended after its `x402_payment_authorized` row without a
    /// payment signature for the caller.
    ///
    /// The outer `request_id` pairs the two rows. The row is best effort; a
    /// failed write is logged.
    ///
    /// The signed authorization can have reached the configured RPC, unless
    /// `failure_stage` names a failure before the signed re-simulation:
    ///
    /// - `anchor_unavailable`: the tip anchor could not be written after the
    ///   authorized row, so the authorization never left the wallet. The
    ///   admitted spend stays admitted.
    /// - `resimulation`: the signed re-simulation failed in transport, or its
    ///   answer was an error or held no usable result or resource data.
    /// - `response_processing`: the wallet could not build the payload from the
    ///   RPC response. The stage also covers a failure to consume the intent or
    ///   record the exposure, before the signed request leaves the wallet.
    /// - `encoding`: the payload could not be encoded as the
    ///   `PAYMENT-SIGNATURE` header value.
    /// - `payload_release`: the send-by check or the consumption of the child
    ///   authorization failed.
    /// - `terminal_approval`: the child authorization was consumed, and the
    ///   pending approval could not be tombstoned.
    /// - `release_record`: the wallet could not confirm the release write. The
    ///   authorization, any approval and the debit stay spent.
    X402AuthorizationWithheld {
        /// x402 CAIP-2 network, truncated to [`RECORDED_STR_MAX`] characters.
        network: String,
        /// x402 payment scheme, truncated to [`RECORDED_STR_MAX`] characters.
        scheme: String,
        /// The stage that failed, from the list above.
        failure_stage: String,
    },

    /// A payload was signed and returned to the caller without submission.
    ///
    /// The caller broadcasts it, so the wallet never observes a submission. The
    /// row is best effort: it follows the signature, and a failed write is
    /// logged and does not withhold the result. It never holds the signature or
    /// the payload.
    OpaquePayloadSigned {
        /// SHA-256 of the signed payload in hexadecimal, redacted first-8-last-8.
        ///
        /// The digest covers the XDR string the caller supplied. For a signed
        /// message it is the SEP-53 message digest.
        payload_sha256_redacted: String,
        /// Address of the signing key, redacted first-5-last-5.
        signer_redacted: RedactedStrkey,
        /// Evaluated value legs in signed operation order.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        legs: Vec<ValueLegRecord>,
    },

    /// A sponsored MPP charge credential is about to be delivered.
    ///
    /// The row precedes the delivery, and a failed write withholds the
    /// credential. A failure to save the final state after the row also withholds
    /// it, and the wallet then tries to add an
    /// [`EventKind::MppAuthorizationWithheld`] row.
    MppChargeAuthorized {
        /// SHA-256 of the authorization ID, in hexadecimal.
        authorization_id_hash: String,
        /// The authorization fingerprint, in hexadecimal.
        fingerprint_hash: String,
        /// Exact value legs used for policy evaluation and accounting.
        legs: Vec<ValueLegRecord>,
        /// CAIP-2 Stellar network identifier.
        network: String,
        /// Payer account, redacted first-5-last-5.
        payer_redacted: RedactedStrkey,
        /// Always `"sponsored_pull"`.
        sponsorship_mode: String,
        /// Whether a dedicated approval attestation was present.
        approval_present: bool,
    },

    /// A claimed MPP charge ended without a delivered credential.
    ///
    /// The policy refused the charge, or another step failed; `failure_stage` names
    /// it. The failure can precede key access: `key_access_began` tells the cases
    /// apart. The row is best effort; a failed write is logged.
    MppAuthorizationWithheld {
        /// SHA-256 of the authorization ID, in hexadecimal.
        authorization_id_hash: String,
        /// The authorization fingerprint, in hexadecimal.
        fingerprint_hash: String,
        /// The gate or commit stage that failed, from a fixed set of labels.
        failure_stage: String,
        /// Whether access to the signing key can have begun.
        key_access_began: bool,
        /// Whether the policy budget counts as consumed.
        policy_budget_consumed: bool,
    },

    /// A trusted host reported an MPP receipt without establishing ledger proof.
    MppReceiptObserved {
        /// SHA-256 of the authorization ID, in hexadecimal.
        authorization_id_hash: String,
        /// SHA-256 of the canonical receipt, in hexadecimal.
        receipt_digest: String,
        /// Transaction reference, redacted first-8-last-8.
        transaction_reference_redacted: String,
        /// Transport the receipt came from: `"http"` or `"mcp"`.
        source_transport: String,
        /// The status the host claims, `"success"`; a receipt with another status
        /// is refused.
        claimed_status: String,
    },

    /// Ledger reconciliation established an MPP transaction outcome.
    MppSettlementReconciled {
        /// SHA-256 of the authorization ID, in hexadecimal.
        authorization_id_hash: String,
        /// Transaction reference, redacted first-8-last-8.
        transaction_reference_redacted: String,
        /// Ledger that holds the transaction.
        ledger: u32,
        /// Verified outcome (`"settled"` or `"failed"`).
        verified_outcome: String,
    },

    /// Long-lived key material was written to the platform keyring.
    ///
    /// The row names the slot and never holds a key value, a seed or a derived
    /// secret. It follows the keyring write and is best effort, so a written key
    /// can lack its row.
    KeyringKeyWritten {
        /// Which key slot was written.
        key_purpose: KeyPurpose,
        /// Keyring service name the key was written under.
        keyring_service: String,
        /// Keyring entry name the key was written under.
        keyring_entry: String,
        /// Account of the signer or owner key, redacted first-5-last-5. Absent for
        /// HMAC keys and RPC credentials, which have no public address.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_address: Option<RedactedStrkey>,
    },

    /// The enrolled signer's identity record was written beside its seed.
    ///
    /// `profile enroll-signer` writes the row after an enrollment and after
    /// `--repair-identity`. `profile bind-signer` writes it with the owner
    /// binding. It never holds the seed or other key material.
    SignerIdentityEnrolled {
        /// Keyring service the identity record was written under.
        keyring_service: String,
        /// Keyring entry the identity record was written under.
        keyring_entry: String,
        /// Redacted first-5-last-5 strkey of the enrolled public key.
        public_address: RedactedStrkey,
        /// The enrolled role, `agent`.
        role: String,
    },

    /// The spending-window store of a profile is about to be reset.
    ///
    /// `profile reset-window-state` writes the row before it changes the store,
    /// under the audit writer and the window lock. A reset that fails after the
    /// row leaves a row for a reset that did not take effect.
    PolicyWindowStateReset {
        /// The profile whose window-state store was reset.
        profile: String,
        /// The operator's reason, redacted, then truncated to
        /// [`WINDOW_RESET_REASON_MAX`] characters.
        reason: String,
        /// The accrual the reset found; absent in older rows.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wiped: Option<WipedAccrualRecord>,
        /// The pinned owner's signature over this reset, when supplied.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_authorization: Option<WindowResetAuthorization>,
    },

    /// A protected profile is about to be enabled on this installation.
    ///
    /// The profile can be on mainnet or testnet. The row precedes the writes of the
    /// installation nonce and the policy, so a failure after it leaves a row for an
    /// enablement that did not take effect.
    MainnetEnablementMinted {
        /// The profile the ceremony enables.
        profile: String,
        /// The RPC endpoint host the rewritten policy carries. A rotation of a
        /// bound table keeps its signed host, which can differ from the host of
        /// the profile's RPC URL.
        ///
        /// Empty when the policy field is absent or not a string, because
        /// earlier builds cannot read `null` here.
        endpoint_host: String,
        /// SHA-256 of the installation nonce, in lowercase hex.
        installation_nonce_sha256: String,
        /// Whether the ceremony replaces an existing nonce.
        rotated: bool,
    },

    /// Verified MPP history was selected as the baseline for generation
    /// anchoring. The row precedes the anchor write.
    MppStateAdopted {
        /// Profile whose authorization history is adopted.
        profile: String,
        /// Generation assigned to the verified snapshot.
        generation: u64,
    },

    /// The operator requested a reset of a profile's MPP state.
    ///
    /// The row is written under the store lock, before the state changes.
    MppStateReset {
        /// Profile whose MPP state is reset.
        profile: String,
        /// The committed generation the reset found; `null` when the counter is
        /// absent or cannot be parsed. It is set even when the history is carried.
        discarded_generation: Option<u64>,
        /// Generation of the authenticated snapshot the reset carries; absent
        /// when no snapshot authenticates and the reset discards the history.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        carried_generation: Option<u64>,
        /// Whether the committed counter proves the carried snapshot older than
        /// the last committed one; absent when false.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stale_carry: bool,
        /// The operator's reason, redacted, then truncated to [`RECORDED_STR_MAX`]
        /// characters.
        reason: String,
    },

    /// `profile halt` set the profile's halt marker.
    ///
    /// The row follows the marker, because a stop never waits on the audit log:
    /// the halt takes effect whether or not the row can be written.
    ProfileHalted {
        /// The halted profile.
        profile: String,
        /// The `halted_at` timestamp written into the marker.
        halted_at: String,
        /// The operator's reason, when one was given, redacted, then truncated to
        /// [`RECORDED_STR_MAX`] characters.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },

    /// `profile resume` was run for the profile.
    ///
    /// The halt marker decides the state, not this row. On a halted profile the
    /// row precedes the removal of the marker, and a resume whose row cannot be
    /// written or queued refuses and leaves the halt in place. A resume that
    /// fails after the row leaves the profile halted with this row. On a profile
    /// that is not halted the row is best effort.
    ProfileResumed {
        /// The profile being resumed.
        profile: String,
        /// Whether a halt marker existed when the resume ran.
        was_halted: bool,
    },

    /// The tip anchor in the keyring was set to a tip the writer did not append.
    ///
    /// [`TipAnchorReason`] names the occasions. The anchor advances of ordinary
    /// appends write no row.
    ///
    /// The row carries no digest, because the entry before it already fixes the
    /// tip hash in the chain.
    AuditTipAnchored {
        /// Why the anchor was established.
        reason: TipAnchorReason,
        /// Number of entries in the active file when the anchor was adopted
        /// or repaired, before the first row of that adoption or repair.
        /// Every row of one repair carries the same count.
        entry_count: u64,
        /// The superseded anchor as `<entry count>:<end offset>`, which shows how
        /// far the anchor moved. For a binding change it is the anchor of the log
        /// path that the previous binding named. `None` when no anchor existed or
        /// the previous binding was unreadable.
        previous_anchor: Option<String>,
        /// The re-anchor counter of the current path after a repair; `None` for an
        /// adoption, which does not change the counter.
        reanchor_count: Option<u64>,
    },
    /// The operator records the carrier identities and starts a new outbox
    /// generation with `audit bind-carriers`.
    AuditCarriersBound {
        /// The outbox generation the binding starts.
        generation: u64,
        /// The outbox generation the binding retires.
        previous_generation: u64,
        /// Committed operator rows carried into the new generation.
        carried_rows: u64,
        /// File name proposed for the retired outbox; a name collision can select
        /// another. `None` when the log had no outbox file.
        retired_file: Option<String>,
    },
    /// The operator acknowledged lost or changed rows of the audit outbox, or a
    /// change to a retired one.
    ///
    /// The row precedes the removal of the decided approvals from the approval
    /// inbox and the revocation of the toolset grants. A run that stops after
    /// the row is repeated and writes another one, so the counts of several
    /// rows can include one permission twice.
    AuditOutboxLossAcknowledged {
        /// Number of rows the outbox should hold; see
        /// [`OutboxLoss`](super::outbox::OutboxLoss) for where the number comes from.
        expected_rows: u64,
        /// Number of rows found; see [`OutboxLoss`](super::outbox::OutboxLoss).
        found_rows: u64,
        /// The operator's reason, redacted, then truncated to [`RECORDED_STR_MAX`]
        /// characters.
        reason: String,
        /// Decided approvals to be removed from the approval inbox after this
        /// row.
        revoked_approvals: usize,
        /// Toolset grants to be revoked after this row.
        revoked_grants: usize,
    },
    /// The audit log's entry-tag boundary: from this row on, every entry
    /// carries a keyed entry tag.
    ///
    /// An acquisition appends the row when its writer holds both the audit key
    /// and a tip-anchor store, is not opened for repair, and finds no boundary. A
    /// failed append is logged. A later eligible acquisition retries if the
    /// boundary is absent.
    ///
    /// Its tag covers every entry before it, through its chain hash. Every keyed
    /// writer and the keyed `audit verify` then require a valid tag on every
    /// later entry, except where an `audit_entries_quarantined` row or an
    /// open-repair `audit_entry_tags_rekeyed` row covers prior entries with
    /// warnings.
    AuditEntryTagsStarted {
        /// Entry count of the stored anchor the acquisition found, or zero
        /// when it adopted the log.
        anchored_count: u64,
        /// Entries past that anchor the acquisition took in without tags:
        /// the tail it absorbed, the file a completed rotation left, or the
        /// whole adopted file.
        absorbed_count: u64,
    },
    /// Entry tags start again under the writer's current key from this row on.
    ///
    /// The row's tag covers every entry before it, through its chain hash.
    /// `audit verify` requires every later entry to carry a tag under that key,
    /// with the exceptions that [`EventKind::AuditEntryTagsStarted`] names.
    AuditEntryTagsRekeyed {
        /// Why the tags start again.
        cause: EntryTagsRekeyCause,
    },
    /// The operator acknowledged the entries directly before this row in its
    /// file, which carry no valid entry tag, and kept them as quarantined.
    ///
    /// Written by `audit reanchor --acknowledge-unauthenticated-tail`. Readers
    /// skip the quarantined entries, and `audit verify` accepts them under
    /// this row's valid tag.
    AuditEntriesQuarantined {
        /// Number of entries directly before this row in its file that it
        /// covers.
        quarantined_count: u64,
    },
}

/// Number of [`EventKind`] variants; update it in the change that adds one.
///
/// The verifier's tag-coverage test compares it with its list of wire-tag
/// fixtures, so a new fixture or a new count alone fails the test. The test also
/// refuses two fixtures with one wire tag, and a serialized `kind` that differs
/// from the fixture's label. A variant added with neither a fixture nor a new
/// count passes, and then no test pins its wire tag.
pub const EVENT_KIND_VARIANT_COUNT: usize = 85;

/// Why an [`EventKind::AuditTipAnchored`] row was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TipAnchorReason {
    /// An audit log with no anchor was taken under anchor protection at its
    /// current tip, after its chain verified. No operator action is involved.
    Adopted,
    /// An operator ran `audit reanchor --acknowledge-rollback`, moving the
    /// anchor to the current tip of a file the check had refused.
    RollbackAcknowledged,
    /// An operator ran `audit reanchor --acknowledge-binding-change`, accepting
    /// a profile whose audit log path or audit key differs from the binding
    /// recorded in the keyring.
    BindingChanged,
}

/// Why an [`EventKind::AuditEntryTagsRekeyed`] row was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EntryTagsRekeyCause {
    /// `profile rotate-audit-key` switched the writer to the new audit key.
    Rotation,
    /// A keyed open found entries after the newest valid keyed start whose tags
    /// are missing or do not verify under the current key. A key rotation that
    /// stopped before it wrote its row leaves such entries.
    OpenRepair,
}

impl std::fmt::Display for TipAnchorReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Adopted => "adopted",
            Self::RollbackAcknowledged => "rollback_acknowledged",
            Self::BindingChanged => "binding_changed",
        };
        f.write_str(s)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test-only")]
    use super::*;

    /// A transition row without a recovery decision keeps its stored bytes,
    /// and the decision fields serialize after `commit_id` and round-trip.
    #[test]
    fn transition_row_fields_are_additive() {
        use sha2::{Digest, Sha256};
        let old = br#"{"kind":"operation_transition","operation_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","attempt_index":1,"from_state":"authorized","step":"sending","commit_id":"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"}"#;
        let kind: EventKind = serde_json::from_slice(old).unwrap();
        let EventKind::OperationTransition {
            evidence_digest,
            primary_ledger,
            witness_ledger,
            release_code,
            ..
        } = &kind
        else {
            panic!("an operation transition row: {kind:?}");
        };
        assert_eq!(
            (
                evidence_digest,
                primary_ledger,
                witness_ledger,
                release_code
            ),
            (&None, &None, &None, &None)
        );
        let encoded = serde_json::to_vec(&kind).unwrap();
        assert_eq!(encoded, old);
        assert_eq!(Sha256::digest(&encoded), Sha256::digest(old));

        let decided = crate::audit_log::AuditEntry::new_operation_transition(
            "pay",
            "stellar:pubnet",
            "0a".repeat(16),
            Some(1),
            Some("sent_outcome_unknown".to_owned()),
            "not_included",
            "0c".repeat(16),
            "request-1",
        )
        .with_recovery_decision(
            "0d".repeat(32),
            (120, 121),
            Some("accounting.released_on_evidence"),
        );
        assert_eq!(decided.request_id, "request-1");
        let json = serde_json::to_string(&decided.event_kind).unwrap();
        let tail = format!(
            r#""commit_id":"{}","evidence_digest":"{}","primary_ledger":120,"witness_ledger":121,"release_code":"accounting.released_on_evidence"}}"#,
            "0c".repeat(16),
            "0d".repeat(32)
        );
        assert!(json.ends_with(&tail), "{json}");
        assert!(!json.contains("request"), "{json}");
        assert!(!json.contains("http"), "{json}");
        let back: EventKind = serde_json::from_str(&json).unwrap();
        assert_eq!(back, decided.event_kind);

        let untouched = crate::audit_log::AuditEntry::new_operation_evidence(
            "pay",
            "stellar:pubnet",
            "0a".repeat(16),
            1,
            Vec::new(),
            None,
            "0c".repeat(16),
            "request-1",
        );
        let before = serde_json::to_vec(&untouched.event_kind).unwrap();
        let after = untouched.with_recovery_decision("0d".repeat(32), (1, 2), None);
        assert_eq!(serde_json::to_vec(&after.event_kind).unwrap(), before);
    }

    #[test]
    fn evidence_row_kind_is_optional_and_old_rows_keep_their_bytes() {
        use sha2::{Digest, Sha256};
        let bytes = br#"{"evidence_seq":1,"digest":"abcd","observed_ledger":42}"#;
        let row: OperationEvidenceRow = serde_json::from_slice(bytes).unwrap();
        assert_eq!(row.kind, None);
        let encoded = serde_json::to_vec(&row).unwrap();
        assert_eq!(encoded, bytes);
        assert_eq!(Sha256::digest(&encoded), Sha256::digest(bytes));
        let row = OperationEvidenceRow {
            kind: Some(EvidenceKind::PrimaryLedger),
            ..row
        };
        assert_eq!(
            serde_json::to_value(&row).unwrap()["kind"],
            "primary_ledger"
        );
        assert_eq!(
            serde_json::from_slice::<OperationEvidenceRow>(&serde_json::to_vec(&row).unwrap())
                .unwrap(),
            row
        );
    }

    /// A stored decimal that fails its parse is named by the rule alone.
    #[test]
    fn invalid_decimals_stay_out_of_the_error() {
        let value = serde_json::Value::String("credmarker7".to_owned());
        assert_eq!(
            i128_decimal_str::deserialize(value.clone())
                .unwrap_err()
                .to_string(),
            "invalid decimal i128"
        );
        assert_eq!(
            i128_decimal_str_opt::deserialize(value)
                .unwrap_err()
                .to_string(),
            "invalid decimal i128"
        );
    }

    // ── TipAnchorReason ──────────────────────────────────────────────────────

    #[test]
    fn tip_anchor_reason_round_trips() {
        for reason in [
            TipAnchorReason::Adopted,
            TipAnchorReason::RollbackAcknowledged,
            TipAnchorReason::BindingChanged,
        ] {
            let json = serde_json::to_string(&reason).unwrap();
            assert_eq!(json, format!("\"{reason}\""));
            let back: TipAnchorReason = serde_json::from_str(&json).unwrap();
            assert_eq!(back, reason);
        }
    }

    /// Wire-tag fixture: the binding-change reason serializes as
    /// `binding_changed`, inside an `audit_tip_anchored` row.
    #[test]
    fn tip_anchor_reason_binding_changed_wire_tag() {
        assert_eq!(
            serde_json::to_value(TipAnchorReason::BindingChanged).unwrap(),
            serde_json::json!("binding_changed")
        );
        let kind = EventKind::AuditTipAnchored {
            reason: TipAnchorReason::BindingChanged,
            entry_count: 3,
            previous_anchor: Some("7:1024".to_owned()),
            reanchor_count: Some(2),
        };
        let value = serde_json::to_value(&kind).unwrap();
        assert_eq!(value["kind"], "audit_tip_anchored");
        assert_eq!(value["reason"], "binding_changed");
        assert_eq!(value["previous_anchor"], "7:1024");
        let back: EventKind = serde_json::from_value(value).unwrap();
        assert_eq!(back, kind);
    }

    #[test]
    fn policy_decision_allow_serialises() {
        let d = PolicyDecision::Allow;
        assert_eq!(serde_json::to_string(&d).unwrap(), r#""allow""#);
    }

    #[test]
    fn policy_decision_deny_serialises() {
        let d = PolicyDecision::Deny("per_tx_cap_exceeded".to_owned());
        let s = serde_json::to_string(&d).unwrap();
        assert!(s.contains("deny"), "deny must appear: {s}");
    }

    #[test]
    fn policy_decision_require_approval_serialises() {
        let d = PolicyDecision::RequireApproval;
        assert_eq!(serde_json::to_string(&d).unwrap(), r#""require_approval""#);
    }

    #[test]
    fn policy_decision_display() {
        assert_eq!(format!("{}", PolicyDecision::Allow), "allow");
        assert_eq!(
            format!("{}", PolicyDecision::Deny("x".to_owned())),
            "deny:x"
        );
        assert_eq!(
            format!("{}", PolicyDecision::RequireApproval),
            "require_approval"
        );
    }

    #[test]
    fn event_kind_tool_invocation_round_trip() {
        let ev = EventKind::ToolInvocation;
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
    }

    #[test]
    fn event_kind_plugin_invoked_round_trip() {
        let ev = EventKind::PluginInvoked {
            plugin_name: "my-plugin".to_owned(),
            exit_code: 0,
            decision: PolicyDecision::Allow,
            duration_ms: 42,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
    }

    #[test]
    fn event_kind_mlock_failed_round_trip() {
        let ev = EventKind::WalletMlockFailed {
            profile: "default".to_owned(),
            reason: "ENOMEM".to_owned(),
            errno: Some(12),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
    }

    #[test]
    fn event_kind_rotation_handoff_round_trip() {
        let ev = EventKind::AuditRotationHandoff {
            next_file_name: "default.jsonl.20260428T123456".to_owned(),
            entry_tags: false,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
    }

    /// Asserts that `next_file_name` in a handoff entry is an archive basename,
    /// not the new active file name.  The value must match the pattern used by
    /// `writer::compact_timestamp()`, `<stem>.<YYYYMMDDTHHMMSS[mmm]>`.
    ///
    /// Pins the semantic contract: `next_file_name` is the archive basename of
    /// THIS file, NOT the next active log file.
    #[test]
    fn rotation_handoff_next_file_name_is_archive_basename() {
        use crate::audit_log::writer::is_rotated_sibling;
        let archive_name = "default.jsonl.20260429T123456789";
        let ev = EventKind::AuditRotationHandoff {
            next_file_name: archive_name.to_owned(),
            entry_tags: false,
        };
        assert!(
            is_rotated_sibling("default.jsonl", archive_name),
            "next_file_name must match rotated-sibling pattern: {archive_name}"
        );
        let s = serde_json::to_string(&ev).unwrap();
        assert!(
            s.contains("next_file_name"),
            "serialised handoff must contain 'next_file_name': {s}"
        );
        assert!(
            s.contains(archive_name),
            "serialised handoff must preserve the archive basename: {s}"
        );
        let back: EventKind = serde_json::from_str(&s).unwrap();
        if let EventKind::AuditRotationHandoff {
            next_file_name: ref n,
            ..
        } = back
        {
            assert_eq!(
                n, archive_name,
                "deserialised next_file_name must equal archive_name"
            );
        } else {
            unreachable!("expected AuditRotationHandoff, got: {back:?}");
        }
    }

    #[test]
    fn sa_invocation_result_success_serialises() {
        let r = SaInvocationResult::Success;
        assert_eq!(serde_json::to_string(&r).unwrap(), r#""success""#);
    }

    #[test]
    fn sa_invocation_result_pre_submission_refused_serialises() {
        let r = SaInvocationResult::PreSubmissionRefused;
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#""pre_submission_refused""#
        );
    }

    #[test]
    fn sa_invocation_result_on_chain_rejected_serialises() {
        let r = SaInvocationResult::OnChainRejected;
        assert_eq!(serde_json::to_string(&r).unwrap(), r#""on_chain_rejected""#);
    }

    /// `PostSubmitVerificationFailed` serialises to
    /// `"post_submit_verification_failed"` and round-trips correctly.
    #[test]
    fn sa_invocation_result_post_submit_verification_failed_serialises() {
        let r = SaInvocationResult::PostSubmitVerificationFailed;
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(s, r#""post_submit_verification_failed""#);
        let back: SaInvocationResult = serde_json::from_str(&s).unwrap();
        assert_eq!(back, SaInvocationResult::PostSubmitVerificationFailed);
    }

    /// Round-trip with `auth_digest_prefix: Some(...)`.
    #[test]
    fn event_kind_sa_raw_invocation_round_trip_with_some_auth_digest_prefix() {
        let ev = EventKind::SaRawInvocation {
            smart_account: "CAAAA...ZZZZZ".to_owned(),
            wire_code: "sa.ok".to_owned(),
            auth_digest_prefix: Some("aabb1122ccdd3344".to_owned()),
            context_rule_ids_count: 3,
            result: SaInvocationResult::Success,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        // Field MUST appear in wire form when Some.
        assert!(
            s.contains("auth_digest_prefix"),
            "auth_digest_prefix field must be present when Some: {s}"
        );
        assert!(
            s.contains("aabb1122ccdd3344"),
            "auth_digest_prefix value must appear: {s}"
        );
    }

    /// Round-trip with `auth_digest_prefix: None`, the deployment-op shape.
    ///
    /// With `#[serde(skip_serializing_if = "Option::is_none")]` the field is
    /// omitted from the wire form; deserialisation MUST recover `None`.
    #[test]
    fn event_kind_sa_raw_invocation_round_trip_with_none_auth_digest_prefix() {
        let ev = EventKind::SaRawInvocation {
            smart_account: "CAAAA...ZZZZZ".to_owned(),
            wire_code: "sa.deployment_failed".to_owned(),
            auth_digest_prefix: None,
            context_rule_ids_count: 0,
            result: SaInvocationResult::PreSubmissionRefused,
        };
        let s = serde_json::to_string(&ev).unwrap();
        // The field MUST be absent (not "null") in the wire form.
        assert!(
            !s.contains("auth_digest_prefix"),
            "auth_digest_prefix field must be absent when None (skip_serializing_if): {s}"
        );
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
    }

    #[test]
    fn event_kind_sa_raw_invocation_serialised_fields_present() {
        let ev = EventKind::SaRawInvocation {
            smart_account: "CTEST1...TEST2".to_owned(),
            wire_code: "sa.threshold_unreachable".to_owned(),
            auth_digest_prefix: Some("deadbeef12345678".to_owned()),
            context_rule_ids_count: 2,
            result: SaInvocationResult::PreSubmissionRefused,
        };
        let s = serde_json::to_string(&ev).unwrap();
        assert!(s.contains("smart_account"), "smart_account field: {s}");
        assert!(s.contains("wire_code"), "wire_code field: {s}");
        assert!(
            s.contains("auth_digest_prefix"),
            "auth_digest_prefix field: {s}"
        );
        assert!(
            s.contains("context_rule_ids_count"),
            "context_rule_ids_count field: {s}"
        );
        assert!(s.contains("result"), "result field: {s}");
        assert!(
            s.contains("sa.threshold_unreachable"),
            "wire_code value: {s}"
        );
        assert!(s.contains("pre_submission_refused"), "result value: {s}");
    }

    /// Round-trip for the `SmartAccountDeployed` variant.
    #[test]
    fn event_kind_smart_account_deployed_round_trip() {
        let ev = EventKind::SmartAccountDeployed {
            smart_account: "CDABC...XYZ12".to_owned(),
            deployer: "GAQAA...5ABVQ".to_owned(),
            wasm_hash_prefix: "06186e93...a56cb239".to_owned(),
            wasm_uploaded: true,
            tx_hash_redacted: "deadbeef...cafebabe".to_owned(),
            ledger: 42_000,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(s.contains("smart_account"), "smart_account field: {s}");
        assert!(s.contains("deployer"), "deployer field: {s}");
        assert!(
            s.contains("wasm_hash_prefix"),
            "wasm_hash_prefix field: {s}"
        );
        assert!(s.contains("wasm_uploaded"), "wasm_uploaded field: {s}");
        assert!(
            s.contains("tx_hash_redacted"),
            "tx_hash_redacted field: {s}"
        );
        assert!(s.contains("ledger"), "ledger field: {s}");
        assert!(
            s.contains("smart_account_deployed"),
            "kind discriminant must be snake_case: {s}"
        );
    }

    /// Round-trip for `SaContextRuleCreated` with `valid_until: Some(...)`.
    #[test]
    fn event_kind_sa_context_rule_created_round_trip_with_valid_until() {
        let ev = EventKind::SaContextRuleCreated {
            smart_account: "CDABC...XYZ12".to_owned(),
            rule_id: 42,
            context_type: "default".to_owned(),
            signers_count: 3,
            policies_count: 1,
            valid_until: Some(123_456),
            pinned_verifier_wasm_hashes_first8: vec![],
            pinned_policy_wasm_hashes_first8: vec![],
            mutable_override: false,
            unknown_override: false,
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(s.contains("smart_account"), "smart_account field: {s}");
        assert!(s.contains("rule_id"), "rule_id field: {s}");
        assert!(s.contains("context_type"), "context_type field: {s}");
        assert!(s.contains("signers_count"), "signers_count field: {s}");
        assert!(s.contains("policies_count"), "policies_count field: {s}");
        assert!(s.contains("valid_until"), "valid_until field: {s}");
        assert!(
            s.contains("sa_context_rule_created"),
            "kind discriminant must be snake_case: {s}"
        );
        // New pin fields MUST be absent when empty/false (skip_serializing_if).
        assert!(
            !s.contains("pinned_verifier_wasm_hashes_first8"),
            "empty verifier pin field must be skipped: {s}"
        );
        assert!(
            !s.contains("mutable_override"),
            "false mutable_override must be skipped: {s}"
        );
    }

    /// Round-trip with `valid_until: None`; the rule is permanent.
    #[test]
    fn event_kind_sa_context_rule_created_round_trip_with_none_valid_until() {
        let ev = EventKind::SaContextRuleCreated {
            smart_account: "CDABC...XYZ12".to_owned(),
            rule_id: 7,
            context_type: "call_contract".to_owned(),
            signers_count: 1,
            policies_count: 0,
            valid_until: None,
            pinned_verifier_wasm_hashes_first8: vec![],
            pinned_policy_wasm_hashes_first8: vec![],
            mutable_override: false,
            unknown_override: false,
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
        };
        let s = serde_json::to_string(&ev).unwrap();
        // valid_until field MUST be absent (skip_serializing_if).
        assert!(
            !s.contains("valid_until"),
            "valid_until field must be absent when None: {s}"
        );
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
    }

    /// Backward-compat: a `SaContextRuleCreated` entry without pin fields
    /// deserialises correctly with `#[serde(default)]` filling in empty/false.
    #[test]
    fn event_kind_sa_context_rule_created_backward_compat_missing_pin_fields() {
        // Simulate a legacy JSON entry without the pin fields.
        let legacy_json = r#"{"kind":"sa_context_rule_created","smart_account":"CDABC...XYZ12","rule_id":1,"context_type":"default","signers_count":2,"policies_count":1,"valid_until":99999}"#;
        let back: EventKind = serde_json::from_str(legacy_json).unwrap();
        match back {
            EventKind::SaContextRuleCreated {
                rule_id,
                pinned_verifier_wasm_hashes_first8,
                pinned_policy_wasm_hashes_first8,
                mutable_override,
                unknown_override,
                ..
            } => {
                assert_eq!(rule_id, 1, "rule_id must round-trip");
                assert!(
                    pinned_verifier_wasm_hashes_first8.is_empty(),
                    "missing pin field must default to empty"
                );
                assert!(
                    pinned_policy_wasm_hashes_first8.is_empty(),
                    "missing policy pin field must default to empty"
                );
                assert!(
                    !mutable_override,
                    "missing mutable_override must default to false"
                );
                assert!(
                    !unknown_override,
                    "missing unknown_override must default to false"
                );
            }
            other => panic!("expected SaContextRuleCreated, got {other:?}"),
        }
    }

    /// Round-trip: `SaContextRuleCreated` with non-empty pin fields.
    #[test]
    fn event_kind_sa_context_rule_created_round_trip_with_pin_fields() {
        let ev = EventKind::SaContextRuleCreated {
            smart_account: "CDABC...XYZ12".to_owned(),
            rule_id: 5,
            context_type: "default".to_owned(),
            signers_count: 1,
            policies_count: 1,
            valid_until: None,
            pinned_verifier_wasm_hashes_first8: vec!["aabbccdd".to_owned()],
            pinned_policy_wasm_hashes_first8: vec!["11223344".to_owned()],
            mutable_override: false,
            unknown_override: true,
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("pinned_verifier_wasm_hashes_first8"),
            "non-empty verifier pin field must be serialised: {s}"
        );
        assert!(
            s.contains("pinned_policy_wasm_hashes_first8"),
            "non-empty policy pin field must be serialised: {s}"
        );
        // unknown_override = true MUST be serialised.
        assert!(
            s.contains("unknown_override"),
            "true unknown_override must be serialised: {s}"
        );
        // mutable_override = false MUST be skipped.
        assert!(
            !s.contains("mutable_override"),
            "false mutable_override must be skipped: {s}"
        );
    }

    fn executable_ref_pin_fixture(tag: &[u8], resolved: [u8; 32]) -> ExecutableRefPinFirst8 {
        use stellar_xdr::{ContractId, Hash, ScAddress, ScString};
        ExecutableRefPinFirst8::new(
            &ScAddress::Contract(ContractId(Hash([0u8; 32]))),
            &ScString(tag.to_vec().try_into().unwrap()),
            &resolved,
        )
        .unwrap()
    }

    fn full_executable_ref_pin_fixture(tag: &[u8], resolved: [u8; 32]) -> ExecutableRefPin {
        use stellar_xdr::{ContractId, Hash, ScAddress, ScString};
        ExecutableRefPin::new(
            &ScAddress::Contract(ContractId(Hash([0u8; 32]))),
            &ScString(tag.to_vec().try_into().unwrap()),
            &resolved,
        )
        .unwrap()
    }

    /// The pinned hash of the pin-width tests and a hash sharing its first
    /// eight bytes that differs in every later byte.
    fn pinned_and_twin() -> ([u8; 32], [u8; 32]) {
        let pinned = [0x42u8; 32];
        let mut twin = pinned;
        twin[8..].fill(0x43);
        (pinned, twin)
    }

    /// `ExecutableRefPin::new` renders the redacted owner and the bounded tag,
    /// records the full SHA-256 of the tag key XDR and the full resolved
    /// hash, is stable for a fixed owner and tag, and differs for a different
    /// tag.
    #[test]
    fn executable_ref_pin_new_is_stable_and_tag_sensitive() {
        use sha2::{Digest as _, Sha256};
        use stellar_xdr::{ContractId, Hash, Limits, ScAddress, ScString, WriteXdr};

        let owner = ScAddress::Contract(ContractId(Hash([0u8; 32])));
        let tag = ScString("v1\u{202e}".as_bytes().to_vec().try_into().unwrap());
        let pin = ExecutableRefPin::new(&owner, &tag, &[0xabu8; 32]).unwrap();
        let again = ExecutableRefPin::new(&owner, &tag, &[0xabu8; 32]).unwrap();
        assert_eq!(
            pin, again,
            "the pin is a pure function of owner, tag and hash"
        );

        let key_xdr = crate::sc_address::executable_tag_ledger_key(&owner, &tag)
            .to_xdr(Limits::none())
            .unwrap();
        let expected_key: String = Sha256::digest(key_xdr)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(pin.ref_key_hex, expected_key);
        assert_eq!(pin.ref_key_hex.len(), 64);
        assert_eq!(pin.resolved_hash, WasmHashPin::new([0xabu8; 32]));
        assert_eq!(pin.owner_redacted.as_str(), "CAAAA...ABSC4");
        assert_eq!(
            pin.tag, "v1\\u{202e}",
            "the tag renders escaped and bounded"
        );
        assert!(pin.is_well_formed());

        let other_tag = ScString(b"v2".to_vec().try_into().unwrap());
        let other = ExecutableRefPin::new(&owner, &other_tag, &[0xabu8; 32]).unwrap();
        assert_ne!(other.ref_key_hex, pin.ref_key_hex);

        let first8 = ExecutableRefPinFirst8::new(&owner, &tag, &[0xabu8; 32]).unwrap();
        assert_eq!(first8.ref_key_hex, pin.ref_key_hex);
        assert_eq!(first8.resolved_hash_first8, "abababababababab");
        assert!(first8.is_well_formed());
    }

    /// The full pin and the reference-pin constructor keep every byte: a
    /// change at byte 8 or at byte 31 changes the pin, its wire form and its
    /// round trip.
    #[test]
    fn wasm_hash_pin_and_reference_pin_keep_all_32_bytes() {
        assert_eq!(crate::hex::SHA256_HEX_LEN, 64);
        let (pinned, twin) = pinned_and_twin();
        let mut last = pinned;
        last[31] = 0x00;
        for other in [twin, last] {
            assert_ne!(WasmHashPin::new(pinned), WasmHashPin::new(other));
            assert!(!WasmHashPin::new(pinned).matches(&other));
            assert_ne!(
                WasmHashPin::new(pinned).to_hex(),
                WasmHashPin::new(other).to_hex()
            );
            let pin = full_executable_ref_pin_fixture(b"v1", pinned);
            let other_pin = full_executable_ref_pin_fixture(b"v1", other);
            assert_ne!(pin, other_pin, "the reference pin keeps the full hash");
            assert_eq!(other_pin.resolved_hash.as_bytes(), &other);
            let wire = serde_json::to_string(&other_pin).unwrap();
            let back: ExecutableRefPin = serde_json::from_str(&wire).unwrap();
            assert_eq!(back.resolved_hash.as_bytes(), &other);
        }
        assert_eq!(
            WasmHashPin::new(pinned).first8_display(),
            WasmHashPin::new(twin).first8_display(),
            "the labeled display projection cannot tell the twins apart"
        );
        let hex = WasmHashPin::new(twin).to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(WasmHashPin::parse(&hex).unwrap().as_bytes(), &twin);
        assert_eq!(
            serde_json::to_string(&WasmHashPin::new(twin)).unwrap(),
            format!("\"{hex}\"")
        );
        assert_eq!(WasmHashPin::try_from(&twin[..]).unwrap().as_bytes(), &twin);
        assert_eq!(
            WasmHashPin::try_from(&twin[..8]),
            Err(WasmHashPinParseError::InvalidLength { actual: 16 })
        );
    }

    /// The wire form is exactly 64 lowercase hex characters: 16, 63 and 65
    /// characters, a non-hex character and an uppercase digit are refused,
    /// by `parse` and by deserialization.
    #[test]
    fn wasm_hash_pin_parse_refuses_every_other_form() {
        let good = "42".repeat(32);
        assert!(WasmHashPin::parse(&good).is_ok());
        for (text, expected) in [
            (
                "4242424242424242".to_owned(),
                WasmHashPinParseError::InvalidLength { actual: 16 },
            ),
            (
                good[..63].to_owned(),
                WasmHashPinParseError::InvalidLength { actual: 63 },
            ),
            (
                format!("{good}4"),
                WasmHashPinParseError::InvalidLength { actual: 65 },
            ),
            (
                format!("{}g{}", &good[..10], &good[11..]),
                WasmHashPinParseError::InvalidChar { offset: 10 },
            ),
            (
                format!("{}A{}", &good[..3], &good[4..]),
                WasmHashPinParseError::InvalidChar { offset: 3 },
            ),
        ] {
            assert_eq!(WasmHashPin::parse(&text), Err(expected.clone()), "{text}");
            let quoted = format!("\"{text}\"");
            assert!(
                serde_json::from_str::<WasmHashPin>(&quoted).is_err(),
                "deserialization refuses {text}"
            );
        }
    }

    /// A pin whose fields do not have the constructor's shape is not
    /// well-formed.
    #[test]
    fn executable_ref_pin_is_well_formed_rejects_other_shapes() {
        let pin = executable_ref_pin_fixture(b"v1", [0x11u8; 32]);
        assert!(pin.is_well_formed());

        let mut short_key = pin.clone();
        short_key.ref_key_hex.truncate(62);
        assert!(!short_key.is_well_formed());

        let mut upper_first8 = pin.clone();
        upper_first8.resolved_hash_first8 = "ABABABABABABABAB".to_owned();
        assert!(!upper_first8.is_well_formed());

        let mut long_tag = pin.clone();
        long_tag.tag = "t".repeat(crate::observability::UNTRUSTED_DISPLAY_MAX_BYTES + 1);
        assert!(!long_tag.is_well_formed());

        let mut long_owner = pin;
        long_owner.owner_redacted = RedactedStrkey::from_already_redacted("G".repeat(56));
        assert!(!long_owner.is_well_formed());

        let full = full_executable_ref_pin_fixture(b"v1", [0x11u8; 32]);
        assert!(full.is_well_formed());
        let mut full_short_key = full.clone();
        full_short_key.ref_key_hex.truncate(62);
        assert!(!full_short_key.is_well_formed());
        let mut full_upper_key = full.clone();
        full_upper_key.ref_key_hex = full_upper_key.ref_key_hex.to_uppercase();
        assert!(!full_upper_key.is_well_formed());
        let mut full_long_tag = full;
        full_long_tag.tag = "t".repeat(crate::observability::UNTRUSTED_DISPLAY_MAX_BYTES + 1);
        assert!(!full_long_tag.is_well_formed());
    }

    /// A full reference pin whose resolved hash is a 16-character prefix
    /// does not deserialize.
    #[test]
    fn executable_ref_pin_with_a_prefix_resolved_hash_does_not_deserialize() {
        let pin = full_executable_ref_pin_fixture(b"v1", [0x11u8; 32]);
        let mut value = serde_json::to_value(&pin).unwrap();
        value["resolved_hash"] = serde_json::Value::String("1111111111111111".to_owned());
        assert!(serde_json::from_value::<ExecutableRefPin>(value).is_err());
    }

    fn created_v2_fixture() -> EventKind {
        let (pinned, twin) = pinned_and_twin();
        EventKind::SaContextRuleCreatedV2 {
            smart_account: "CDABC...XYZ12".to_owned(),
            rule_id: 6,
            context_type: "default".to_owned(),
            signers_count: 2,
            policies_count: 1,
            valid_until: None,
            pinned_verifier_wasm_hashes: vec![WasmHashPin::new(pinned)],
            pinned_policy_wasm_hashes: vec![WasmHashPin::new(twin)],
            mutable_override: false,
            unknown_override: false,
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![Some(full_executable_ref_pin_fixture(
                b"policy", twin,
            ))],
            account_digest: None,
        }
    }

    fn pins_updated_v2_fixture() -> EventKind {
        let (pinned, _) = pinned_and_twin();
        EventKind::SaContextRulePinsUpdatedV2 {
            smart_account: "CDABC...XYZ12".to_owned(),
            rule_id: 6,
            pinned_verifier_wasm_hashes: vec![WasmHashPin::new(pinned)],
            pinned_policy_wasm_hashes: vec![],
            mutable_override: false,
            unknown_override: false,
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
            reason: PinsUpdateReason::SignerAdded,
            account_digest: None,
        }
    }

    /// The version-2 pin rows round-trip byte for byte under their own
    /// kinds, carry 64-character hashes, and serialize every pin field, empty
    /// lists and `false` flags included.
    #[test]
    fn version_2_pin_rows_round_trip_with_full_hashes() {
        let (pinned, twin) = pinned_and_twin();
        let created = assert_round_trips_byte_identically(&created_v2_fixture());
        assert!(
            created.contains("\"kind\":\"sa_context_rule_created_v2\""),
            "{created}"
        );
        assert!(
            created.contains(&WasmHashPin::new(pinned).to_hex()),
            "{created}"
        );
        assert!(
            created.contains(&WasmHashPin::new(twin).to_hex()),
            "{created}"
        );
        assert!(!created.contains("first8"), "{created}");
        for field in [
            "\"pinned_verifier_executable_refs\":[]",
            "\"mutable_override\":false",
            "\"unknown_override\":false",
        ] {
            assert!(created.contains(field), "{field} is serialized: {created}");
        }
        assert!(!created.contains("valid_until"), "{created}");

        let updated = assert_round_trips_byte_identically(&pins_updated_v2_fixture());
        assert!(
            updated.contains("\"kind\":\"sa_context_rule_pins_updated_v2\""),
            "{updated}"
        );
        assert!(
            updated.contains("\"pinned_policy_wasm_hashes\":[]"),
            "{updated}"
        );
        assert!(updated.contains("\"reason\":\"signer_added\""), "{updated}");
    }

    /// The account digest of the three context-rule rows is a missing key when
    /// absent and 64 lowercase hex characters when present; every other
    /// spelling fails deserialization, so each row has one stored form.
    #[test]
    fn context_rule_rows_store_the_account_digest_in_one_form() {
        let deleted = EventKind::SaContextRuleDeleted {
            smart_account: "CDABC...XYZ12".to_owned(),
            rule_id: 6,
            account_digest: None,
        };
        for mut ev in [created_v2_fixture(), pins_updated_v2_fixture(), deleted] {
            let absent = assert_round_trips_byte_identically(&ev);
            assert!(!absent.contains("account_digest"), "{absent}");

            let (EventKind::SaContextRuleCreatedV2 { account_digest, .. }
            | EventKind::SaContextRulePinsUpdatedV2 { account_digest, .. }
            | EventKind::SaContextRuleDeleted { account_digest, .. }) = &mut ev
            else {
                unreachable!("the three rows carry the field");
            };
            *account_digest = Some([0xab; 32]);
            let present = assert_round_trips_byte_identically(&ev);
            assert!(
                present.contains(&format!("\"account_digest\":\"{}\"", "ab".repeat(32))),
                "{present}"
            );

            for refused in [
                serde_json::Value::Null,
                "AB".repeat(32).into(),
                "ab".repeat(31).into(),
            ] {
                let mut value = serde_json::to_value(&ev).unwrap();
                value["account_digest"] = refused.clone();
                assert!(
                    serde_json::from_value::<EventKind>(value).is_err(),
                    "a row holding {refused} must fail deserialization"
                );
            }
        }
    }

    /// A version-2 pin row without one of its required fields, or holding a
    /// 16-character or uppercase hash, fails deserialization.
    #[test]
    fn version_2_pin_rows_refuse_missing_fields_and_prefix_hashes() {
        for (ev, fields) in [
            (
                created_v2_fixture(),
                &[
                    "smart_account",
                    "rule_id",
                    "context_type",
                    "signers_count",
                    "policies_count",
                    "pinned_verifier_wasm_hashes",
                    "pinned_policy_wasm_hashes",
                    "mutable_override",
                    "unknown_override",
                    "pinned_verifier_executable_refs",
                    "pinned_policy_executable_refs",
                ][..],
            ),
            (
                pins_updated_v2_fixture(),
                &[
                    "smart_account",
                    "rule_id",
                    "pinned_verifier_wasm_hashes",
                    "pinned_policy_wasm_hashes",
                    "mutable_override",
                    "unknown_override",
                    "pinned_verifier_executable_refs",
                    "pinned_policy_executable_refs",
                    "reason",
                ][..],
            ),
        ] {
            for field in fields {
                assert!(
                    serde_json::from_str::<EventKind>(&json_without(&ev, field)).is_err(),
                    "a row without `{field}` must fail deserialization"
                );
            }
            for replacement in ["4242424242424242".to_owned(), "AB".repeat(32)] {
                let mut value = serde_json::to_value(&ev).unwrap();
                value["pinned_verifier_wasm_hashes"] =
                    serde_json::Value::Array(vec![serde_json::Value::String(replacement.clone())]);
                assert!(
                    serde_json::from_value::<EventKind>(value).is_err(),
                    "a row holding {replacement} must fail deserialization"
                );
            }
        }
    }

    /// Round-trip: `SaContextRuleCreated` with executable-reference pins
    /// aligned with the first-8 lists.
    #[test]
    fn event_kind_sa_context_rule_created_round_trip_with_executable_refs() {
        let verifier_pin = executable_ref_pin_fixture(b"verifier", [0xaau8; 32]);
        let policy_pin = executable_ref_pin_fixture(b"policy", [0xbbu8; 32]);
        let ev = EventKind::SaContextRuleCreated {
            smart_account: "CDABC...XYZ12".to_owned(),
            rule_id: 6,
            context_type: "default".to_owned(),
            signers_count: 2,
            policies_count: 1,
            valid_until: None,
            pinned_verifier_wasm_hashes_first8: vec![
                "1111111111111111".to_owned(),
                "aaaaaaaaaaaaaaaa".to_owned(),
            ],
            pinned_policy_wasm_hashes_first8: vec!["bbbbbbbbbbbbbbbb".to_owned()],
            mutable_override: true,
            unknown_override: false,
            pinned_verifier_executable_refs: vec![None, Some(verifier_pin)],
            pinned_policy_executable_refs: vec![Some(policy_pin)],
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("\"pinned_verifier_executable_refs\":[null,{"),
            "{s}"
        );
        assert!(s.contains("pinned_policy_executable_refs"), "{s}");
    }

    /// Round-trip: `SaContextRulePinsUpdated` with every reason, aligned
    /// executable-reference pins and the override flags.
    #[test]
    fn event_kind_sa_context_rule_pins_updated_round_trip() {
        let verifier_pin = executable_ref_pin_fixture(b"verifier", [0xaau8; 32]);
        for reason in [
            PinsUpdateReason::SignerAdded,
            PinsUpdateReason::VerifierMigrated,
            PinsUpdateReason::PolicyAdded,
            PinsUpdateReason::PolicyRemoved,
            PinsUpdateReason::BaselineRefreshed,
        ] {
            let ev = EventKind::SaContextRulePinsUpdated {
                smart_account: "CDABC...XYZ12".to_owned(),
                rule_id: 6,
                pinned_verifier_wasm_hashes_first8: vec![
                    "1111111111111111".to_owned(),
                    "aaaaaaaaaaaaaaaa".to_owned(),
                ],
                pinned_policy_wasm_hashes_first8: vec!["bbbbbbbbbbbbbbbb".to_owned()],
                mutable_override: true,
                unknown_override: false,
                pinned_verifier_executable_refs: vec![None, Some(verifier_pin.clone())],
                pinned_policy_executable_refs: vec![],
                reason,
            };
            let s = serde_json::to_string(&ev).unwrap();
            let back: EventKind = serde_json::from_str(&s).unwrap();
            assert_eq!(ev, back);
            assert!(
                s.contains("\"kind\":\"sa_context_rule_pins_updated\""),
                "{s}"
            );
            assert!(s.contains(&format!("\"reason\":\"{reason}\"")), "{s}");
            assert!(
                !s.contains("pinned_policy_executable_refs"),
                "an empty reference list is skipped: {s}"
            );
        }
        assert_eq!(PinsUpdateReason::SignerAdded.to_string(), "signer_added");
        assert_eq!(
            PinsUpdateReason::VerifierMigrated.to_string(),
            "verifier_migrated"
        );
        assert_eq!(PinsUpdateReason::PolicyAdded.to_string(), "policy_added");
        assert_eq!(
            PinsUpdateReason::PolicyRemoved.to_string(),
            "policy_removed"
        );
        assert_eq!(
            PinsUpdateReason::BaselineRefreshed.to_string(),
            "baseline_refreshed"
        );
    }

    /// `SaContextRulePinsUpdated` with a missing required field or an unknown
    /// reason fails to deserialise; the executable-reference lists default
    /// to empty.
    #[test]
    fn event_kind_sa_context_rule_pins_updated_missing_fields_fail() {
        let complete = r#"{"kind":"sa_context_rule_pins_updated","smart_account":"CDABC...XYZ12","rule_id":1,"pinned_verifier_wasm_hashes_first8":["aabbccdd00112233"],"pinned_policy_wasm_hashes_first8":[],"mutable_override":false,"unknown_override":false,"reason":"signer_added"}"#;
        let back: EventKind = serde_json::from_str(complete).unwrap();
        let EventKind::SaContextRulePinsUpdated {
            pinned_verifier_executable_refs,
            pinned_policy_executable_refs,
            reason,
            ..
        } = &back
        else {
            panic!("expected SaContextRulePinsUpdated, got {back:?}");
        };
        assert!(pinned_verifier_executable_refs.is_empty());
        assert!(pinned_policy_executable_refs.is_empty());
        assert_eq!(*reason, PinsUpdateReason::SignerAdded);

        for field in [
            "smart_account",
            "rule_id",
            "pinned_verifier_wasm_hashes_first8",
            "pinned_policy_wasm_hashes_first8",
            "mutable_override",
            "unknown_override",
            "reason",
        ] {
            let result: Result<EventKind, _> = serde_json::from_str(&json_without(&back, field));
            assert!(
                result.is_err(),
                "a row without `{field}` must fail deserialisation"
            );
        }

        let unknown_reason = complete.replace("signer_added", "rule_renamed");
        assert!(serde_json::from_str::<EventKind>(&unknown_reason).is_err());
    }

    /// Missing-field: rows without the executable-reference lists read them as
    /// empty, and empty lists are not serialised.
    #[test]
    fn event_kind_sa_context_rule_created_missing_executable_refs_default_empty() {
        let legacy_json = r#"{"kind":"sa_context_rule_created","smart_account":"CDABC...XYZ12","rule_id":1,"context_type":"default","signers_count":1,"policies_count":1,"pinned_verifier_wasm_hashes_first8":["aabbccdd00112233"],"pinned_policy_wasm_hashes_first8":["1122334455667788"]}"#;
        let back: EventKind = serde_json::from_str(legacy_json).unwrap();
        let EventKind::SaContextRuleCreated {
            pinned_verifier_executable_refs,
            pinned_policy_executable_refs,
            ..
        } = &back
        else {
            panic!("expected SaContextRuleCreated, got {back:?}");
        };
        assert!(pinned_verifier_executable_refs.is_empty());
        assert!(pinned_policy_executable_refs.is_empty());
        let s = serde_json::to_string(&back).unwrap();
        assert!(
            !s.contains("executable_refs"),
            "empty lists are skipped: {s}"
        );
    }

    /// Round-trip for `SaSignerAdded`.
    #[test]
    fn event_kind_sa_signer_added_round_trip() {
        let ev = EventKind::SaSignerAdded {
            rule_id: 1,
            signer_id: 0,
            resulting_signer_count: 1,
            resulting_threshold: 1,
            resulting_signer_ids: vec![0],
            resulting_signer_pubkeys: vec![SignerPubkey::Ed25519 {
                pubkey: [0xabu8; 32],
            }],
            resulting_signer_pubkeys_first8: vec!["abababab".to_owned()],
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...12345"),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("sa_signer_added"),
            "kind discriminant must be sa_signer_added: {s}"
        );
        assert!(s.contains("rule_id"), "rule_id field: {s}");
        assert!(s.contains("signer_id"), "signer_id field: {s}");
        assert!(
            s.contains("resulting_signer_count"),
            "resulting_signer_count: {s}"
        );
    }

    /// Round-trip for `SaSignerRemoved`.
    #[test]
    fn event_kind_sa_signer_removed_round_trip() {
        use crate::audit_log::signer_set::SignerPubkey;
        let ev = EventKind::SaSignerRemoved {
            rule_id: 2,
            signer_id: 1,
            resulting_signer_count: 1,
            resulting_threshold: 1,
            resulting_signer_ids: vec![0],
            resulting_signer_pubkeys: vec![SignerPubkey::Ed25519 {
                pubkey: [0x01u8; 32],
            }],
            resulting_signer_pubkeys_first8: vec!["01010101".to_owned()],
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...67890"),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(s.contains("sa_signer_removed"), "kind discriminant: {s}");
    }

    /// Round-trip for `SaThresholdChanged`.
    #[test]
    fn event_kind_sa_threshold_changed_round_trip() {
        use crate::audit_log::signer_set::SignerPubkey;
        let ev = EventKind::SaThresholdChanged {
            rule_id: 3,
            old_threshold: 1,
            new_threshold: 2,
            resulting_threshold: 2,
            resulting_signer_count: 2,
            resulting_signer_ids: vec![0, 1],
            resulting_signer_pubkeys: vec![
                SignerPubkey::Ed25519 { pubkey: [0u8; 32] },
                SignerPubkey::Ed25519 { pubkey: [1u8; 32] },
            ],
            resulting_signer_pubkeys_first8: vec!["00000000".to_owned(), "01010101".to_owned()],
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...11111"),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(s.contains("sa_threshold_changed"), "kind discriminant: {s}");
        assert!(s.contains("old_threshold"), "old_threshold field: {s}");
        assert!(s.contains("new_threshold"), "new_threshold field: {s}");
    }

    /// Round-trip for `SaSignerSetDiverged`.
    #[test]
    fn event_kind_sa_signer_set_diverged_round_trip() {
        let ev = EventKind::SaSignerSetDiverged {
            rule_id: 1,
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...22222"),
            expected_signer_count: 3,
            observed_signer_count: 2,
            expected_threshold: Some(3),
            observed_threshold: Some(3),
            expected_signer_set_digest: "abcdef12...90abcdef".to_owned(),
            observed_signer_set_digest: "12345678...fedcba90".to_owned(),
            snapshot_version: None,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("sa_signer_set_diverged"),
            "kind discriminant: {s}"
        );
        assert!(
            s.contains("expected_signer_count"),
            "expected_signer_count: {s}"
        );
        assert!(
            s.contains("observed_signer_count"),
            "observed_signer_count: {s}"
        );
    }

    /// Round-trip for `SaSignerSetBaselined`.
    #[test]
    fn event_kind_sa_signer_set_baselined_round_trip() {
        use crate::audit_log::signer_set::{BaselineReason, SignerPubkey};
        let ev = EventKind::SaSignerSetBaselined {
            rule_id: 1,
            observed_signer_count: 2,
            observed_threshold: 2,
            observed_signer_ids: vec![0, 1],
            observed_signer_pubkeys: vec![
                SignerPubkey::Ed25519 { pubkey: [0u8; 32] },
                SignerPubkey::WebAuthn {
                    credential_id_first16: [0xccu8; 16],
                },
            ],
            observed_signer_pubkeys_first8: vec!["00000000".to_owned(), "cccccccc".to_owned()],
            observed_at_ledger_seq: 1_234_567,
            observed_at_unix_ms: 1_700_000_000_123,
            baseline_reason: BaselineReason::ExplicitRefresh,
            prev_chain_tip_hash: [0xddu8; 32],
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...33333"),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("sa_signer_set_baselined"),
            "kind discriminant: {s}"
        );
        assert!(
            s.contains("observed_at_ledger_seq"),
            "observed_at_ledger_seq: {s}"
        );
        assert!(s.contains("baseline_reason"), "baseline_reason: {s}");
        assert!(
            s.contains("prev_chain_tip_hash"),
            "prev_chain_tip_hash: {s}"
        );
    }

    /// `SaSignerSetBaselined` with absent `smart_account_redacted` must fail
    /// deserialisation: the field is required (no `#[serde(default)]`), so a
    /// missing field is always a schema violation.
    #[test]
    fn event_kind_sa_signer_set_baselined_missing_smart_account_fails_deserialise() {
        use crate::audit_log::signer_set::{BaselineReason, SignerPubkey};
        let ev = EventKind::SaSignerSetBaselined {
            rule_id: 1,
            observed_signer_count: 1,
            observed_threshold: 1,
            observed_signer_ids: vec![0],
            observed_signer_pubkeys: vec![SignerPubkey::Ed25519 { pubkey: [0u8; 32] }],
            observed_signer_pubkeys_first8: vec!["00000000".to_owned()],
            observed_at_ledger_seq: 1,
            observed_at_unix_ms: 1,
            baseline_reason: BaselineReason::FirstObservation,
            prev_chain_tip_hash: [0u8; 32],
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...12345"),
        };
        let s_without = json_without(&ev, "smart_account_redacted");
        let result: Result<EventKind, _> = serde_json::from_str(&s_without);
        assert!(
            result.is_err(),
            "deserialising SaSignerSetBaselined without smart_account_redacted must fail; \
             got: {result:?}"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("smart_account_redacted"),
            "error message must name the missing field; got: {err_msg}"
        );
    }

    fn v2_snapshot_for_schema_tests() -> crate::audit_log::signer_set::SignerSetSnapshotV2 {
        use crate::audit_log::signer_set::{
            SignerEntryV2, SignerIdentityV2, SignerSetSnapshotV2, ThresholdObservation,
        };
        SignerSetSnapshotV2 {
            signers: vec![
                SignerEntryV2 {
                    id: 0,
                    identity: SignerIdentityV2::Ed25519 { pubkey: [0x11; 32] },
                },
                SignerEntryV2 {
                    id: 4,
                    identity: SignerIdentityV2::External {
                        verifier: [0x22; 32],
                        key_data_sha256: [0x33; 32],
                        key_data_len: 65,
                    },
                },
            ],
            threshold: Some(ThresholdObservation {
                policy: [0x44; 32],
                threshold: 2,
            }),
        }
    }

    /// Serializes `ev`, deserializes it back, and asserts equality and a
    /// byte-identical second serialization.
    fn assert_round_trips_byte_identically(ev: &EventKind) -> String {
        let s = serde_json::to_string(ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(&back, ev);
        assert_eq!(serde_json::to_string(&back).unwrap(), s);
        s
    }

    /// Removes `field` from the serialized object of `ev`.
    fn json_without(ev: &EventKind, field: &str) -> String {
        let mut obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&serde_json::to_string(ev).unwrap()).unwrap();
        assert!(obj.remove(field).is_some(), "{field} is on the row");
        serde_json::to_string(&obj).unwrap()
    }

    fn baselined_v2_for_schema_tests() -> EventKind {
        use crate::audit_log::signer_set::BaselineReason;
        EventKind::SaSignerSetBaselinedV2 {
            rule_id: 5,
            snapshot: v2_snapshot_for_schema_tests(),
            observed_at_ledger_seq: 99,
            observed_at_unix_ms: 1_700_000_000_123,
            baseline_reason: BaselineReason::ConfirmedInstall,
            prev_chain_tip_hash: [0xdd; 32],
            account_digest: [0xee; 32],
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...33333"),
        }
    }

    /// Round-trip for `SaSignerSetBaselinedV2`; its 32-byte fields are hex.
    #[test]
    fn event_kind_sa_signer_set_baselined_v2_round_trip() {
        let s = assert_round_trips_byte_identically(&baselined_v2_for_schema_tests());
        assert!(
            s.starts_with(r#"{"kind":"sa_signer_set_baselined_v2","#),
            "{s}"
        );
        assert!(
            s.contains(&format!(r#""prev_chain_tip_hash":"{}""#, "dd".repeat(32))),
            "{s}"
        );
        assert!(
            s.contains(&format!(r#""account_digest":"{}""#, "ee".repeat(32))),
            "{s}"
        );
        assert!(
            s.contains(r#""baseline_reason":"confirmed_install""#),
            "{s}"
        );
    }

    /// Round-trip for `SaSignerAddedV2`.
    #[test]
    fn event_kind_sa_signer_added_v2_round_trip() {
        let s = assert_round_trips_byte_identically(&EventKind::SaSignerAddedV2 {
            rule_id: 5,
            signer_id: 4,
            snapshot: v2_snapshot_for_schema_tests(),
            account_digest: [0xee; 32],
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...33333"),
        });
        assert!(s.starts_with(r#"{"kind":"sa_signer_added_v2","#), "{s}");
    }

    /// Round-trip for `SaSignerRemovedV2`.
    #[test]
    fn event_kind_sa_signer_removed_v2_round_trip() {
        let s = assert_round_trips_byte_identically(&EventKind::SaSignerRemovedV2 {
            rule_id: 5,
            signer_id: 2,
            snapshot: v2_snapshot_for_schema_tests(),
            account_digest: [0xee; 32],
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...33333"),
        });
        assert!(s.starts_with(r#"{"kind":"sa_signer_removed_v2","#), "{s}");
    }

    /// Round-trip for `SaThresholdChangedV2` with an absent and a present
    /// previous observation.
    #[test]
    fn event_kind_sa_threshold_changed_v2_round_trip() {
        use crate::audit_log::signer_set::ThresholdObservation;
        for previous_threshold in [
            None,
            Some(ThresholdObservation {
                policy: [0x44; 32],
                threshold: 1,
            }),
        ] {
            let absent = previous_threshold.is_none();
            let s = assert_round_trips_byte_identically(&EventKind::SaThresholdChangedV2 {
                rule_id: 5,
                previous_threshold,
                snapshot: v2_snapshot_for_schema_tests(),
                account_digest: [0xee; 32],
                smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...33333"),
            });
            assert!(
                s.starts_with(r#"{"kind":"sa_threshold_changed_v2","#),
                "{s}"
            );
            assert_eq!(s.contains(r#""previous_threshold":null"#), absent, "{s}");
        }
    }

    /// Removes eight fields from a `SaSignerSetBaselinedV2` row: `rule_id`,
    /// `snapshot`, `observed_at_ledger_seq`, `observed_at_unix_ms`, `baseline_reason`,
    /// `prev_chain_tip_hash`, `account_digest`, and `smart_account_redacted`.
    /// Also removes `previous_threshold` from a `SaThresholdChangedV2` row
    /// and `threshold` inside the baselined row's snapshot.
    /// Each refusal must name the missing field.
    #[test]
    fn event_kind_v2_rows_refuse_a_missing_field() {
        let baselined = baselined_v2_for_schema_tests();
        for field in [
            "rule_id",
            "snapshot",
            "observed_at_ledger_seq",
            "observed_at_unix_ms",
            "baseline_reason",
            "prev_chain_tip_hash",
            "account_digest",
            "smart_account_redacted",
        ] {
            let err = serde_json::from_str::<EventKind>(&json_without(&baselined, field))
                .unwrap_err()
                .to_string();
            assert!(err.contains(field), "{field}: {err}");
        }

        let threshold_changed = EventKind::SaThresholdChangedV2 {
            rule_id: 5,
            previous_threshold: None,
            snapshot: v2_snapshot_for_schema_tests(),
            account_digest: [0xee; 32],
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...33333"),
        };
        let err = serde_json::from_str::<EventKind>(&json_without(
            &threshold_changed,
            "previous_threshold",
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("missing field `previous_threshold`"), "{err}");

        // The snapshot's own `threshold` key is required inside a row too.
        let mut obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&serde_json::to_string(&baselined).unwrap()).unwrap();
        let snapshot = obj
            .get_mut("snapshot")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap();
        assert!(snapshot.remove("threshold").is_some());
        let err = serde_json::from_str::<EventKind>(&serde_json::to_string(&obj).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing field `threshold`"), "{err}");
    }

    /// A 32-byte row field spelled with uppercase hex is refused, so each
    /// value has one accepted spelling.
    #[test]
    fn event_kind_v2_row_refuses_uppercase_hex() {
        let s = serde_json::to_string(&baselined_v2_for_schema_tests()).unwrap();
        let upper = s.replace(&"ee".repeat(32), &"EE".repeat(32));
        assert_ne!(upper, s);
        let err = serde_json::from_str::<EventKind>(&upper)
            .unwrap_err()
            .to_string();
        assert!(err.contains("uppercase"), "{err}");
    }

    /// Round-trip for the `PasskeyRegistered` variant.
    #[test]
    fn event_kind_passkey_registered_round_trip() {
        let ev = EventKind::PasskeyRegistered {
            credential_name: "my-passkey".to_owned(),
            credential_id_redacted: "AABBCC...XXYYZZ".to_owned(),
            rp_id: "127.0.0.1".to_owned(),
            status: "registered".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("passkey_registered"),
            "kind discriminant must be passkey_registered: {s}"
        );
        assert!(s.contains("credential_name"), "credential_name field: {s}");
        assert!(
            s.contains("credential_id_redacted"),
            "credential_id_redacted field: {s}"
        );
        assert!(s.contains("rp_id"), "rp_id field: {s}");
        assert!(s.contains("status"), "status field: {s}");
    }

    /// Timeout status round-trips correctly via the `PasskeyRegistered` variant.
    #[test]
    fn event_kind_passkey_registered_timeout_round_trip() {
        let ev = EventKind::PasskeyRegistered {
            credential_name: "test".to_owned(),
            credential_id_redacted: "AAAAA...BBBBB".to_owned(),
            rp_id: "localhost".to_owned(),
            status: "timeout".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(s.contains("timeout"), "status value must appear: {s}");
    }

    /// Round-trip for the `SaContextRuleDeleted` variant.
    #[test]
    fn event_kind_sa_context_rule_deleted_round_trip() {
        let ev = EventKind::SaContextRuleDeleted {
            smart_account: "CDABC...XYZ12".to_owned(),
            rule_id: 42,
            account_digest: None,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(s.contains("smart_account"), "smart_account field: {s}");
        assert!(s.contains("rule_id"), "rule_id field: {s}");
        assert!(
            s.contains("sa_context_rule_deleted"),
            "kind discriminant must be snake_case: {s}"
        );
    }

    /// Round-trip for `SaVerifierHashDrift`.
    #[test]
    fn event_kind_sa_verifier_hash_drift_round_trip() {
        let ev = EventKind::SaVerifierHashDrift {
            rule_id: 7,
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ"),
            deploy_address_redacted: RedactedStrkey::from_already_redacted("CBBBB...YYYYY"),
            pinned_hash_first8: "aabbccdd".to_owned(),
            observed_hash_first8: "11223344".to_owned(),
            observed_executable: None,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("sa_verifier_hash_drift"),
            "kind discriminant must be sa_verifier_hash_drift: {s}"
        );
        assert!(s.contains("rule_id"), "rule_id field: {s}");
        assert!(
            s.contains("smart_account_redacted"),
            "smart_account_redacted field: {s}"
        );
        assert!(
            s.contains("deploy_address_redacted"),
            "deploy_address_redacted field: {s}"
        );
        assert!(
            s.contains("pinned_hash_first8"),
            "pinned_hash_first8 field: {s}"
        );
        assert!(
            s.contains("observed_hash_first8"),
            "observed_hash_first8 field: {s}"
        );
        // request_id is NOT a variant field; it is delegated to AuditEntry::request_id
        // (top-level field common to all event kinds).
        assert!(
            !s.contains("request_id"),
            "request_id must NOT appear as a variant field: {s}"
        );
    }

    /// Tag-only `EventKind` JSON payloads with missing required fields fail
    /// deserialization so absent fields cannot silently default.
    #[test]
    fn event_kind_tag_only_payloads_fail_deserialization() {
        const CASES: &[&str] = &[
            "sa_verifier_hash_drift",
            "sa_policy_hash_drift",
            "sa_mutable_contract_override",
            "sa_unknown_contract_override",
            "sa_verifier_migrated",
            "sa_verifier_diversification_override",
            "sa_verifier_allowlist_advisory",
            "sa_policy_added",
            "sa_policy_removed",
            "sa_spending_limit_retuned",
            "sa_weighted_threshold_changed",
            "sa_external_execute_submitted",
            "sa_signer_weight_changed",
            "approval_attested",
            "approval_rejected",
            "approval_attested_remote",
            "approval_rejected_remote",
            "x402_payment_authorized",
            "opaque_payload_signed",
            "keyring_key_written",
            "policy_window_state_reset",
        ];

        for &kind in CASES {
            let json = format!(r#"{{"kind":"{kind}"}}"#);
            let result: Result<EventKind, _> = serde_json::from_str(&json);
            assert!(
                result.is_err(),
                "case {kind}: tag-only payload must fail deserialization, got {result:?}"
            );
        }
    }

    /// Round-trip: both drift events carry `observed_executable` when set.
    #[test]
    fn event_kind_hash_drift_round_trip_with_observed_executable() {
        let summary = "external reference owner CAAAA...ABSC4 tag \"v2\" resolved 2233445566778899";
        for ev in [
            EventKind::SaVerifierHashDrift {
                rule_id: 7,
                smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ"),
                deploy_address_redacted: RedactedStrkey::from_already_redacted("CBBBB...YYYYY"),
                pinned_hash_first8: "aabbccdd".to_owned(),
                observed_hash_first8: "2233445566778899".to_owned(),
                observed_executable: Some(summary.to_owned()),
            },
            EventKind::SaPolicyHashDrift {
                rule_id: 8,
                smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ"),
                deploy_address_redacted: RedactedStrkey::from_already_redacted("CCCCC...DDDDD"),
                pinned_hash_first8: "eeff0011".to_owned(),
                observed_hash_first8: "0000000000000000".to_owned(),
                observed_executable: Some("no code".to_owned()),
            },
        ] {
            let s = serde_json::to_string(&ev).unwrap();
            let back: EventKind = serde_json::from_str(&s).unwrap();
            assert_eq!(ev, back);
            assert!(s.contains("\"observed_executable\":"), "{s}");
        }
    }

    /// Missing-field: drift rows without `observed_executable` read it as
    /// `None`, and `None` is not serialised.
    #[test]
    fn event_kind_hash_drift_missing_observed_executable_defaults_none() {
        for (kind, json) in [
            (
                "sa_verifier_hash_drift",
                r#"{"kind":"sa_verifier_hash_drift","rule_id":7,"smart_account_redacted":"CAAAA...ZZZZZ","deploy_address_redacted":"CBBBB...YYYYY","pinned_hash_first8":"aabbccdd","observed_hash_first8":"11223344"}"#,
            ),
            (
                "sa_policy_hash_drift",
                r#"{"kind":"sa_policy_hash_drift","rule_id":8,"smart_account_redacted":"CAAAA...ZZZZZ","deploy_address_redacted":"CCCCC...DDDDD","pinned_hash_first8":"eeff0011","observed_hash_first8":"22334455"}"#,
            ),
        ] {
            let back: EventKind = serde_json::from_str(json).unwrap();
            let observed = match &back {
                EventKind::SaVerifierHashDrift {
                    observed_executable,
                    ..
                }
                | EventKind::SaPolicyHashDrift {
                    observed_executable,
                    ..
                } => observed_executable,
                other => panic!("{kind}: unexpected {other:?}"),
            };
            assert_eq!(*observed, None, "{kind}");
            let s = serde_json::to_string(&back).unwrap();
            assert!(!s.contains("observed_executable"), "{kind}: {s}");
        }
    }

    /// Round-trip for `SaPolicyHashDrift`.
    #[test]
    fn event_kind_sa_policy_hash_drift_round_trip() {
        let ev = EventKind::SaPolicyHashDrift {
            rule_id: 8,
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ"),
            deploy_address_redacted: RedactedStrkey::from_already_redacted("CCCCC...DDDDD"),
            pinned_hash_first8: "eeff0011".to_owned(),
            observed_hash_first8: "22334455".to_owned(),
            observed_executable: None,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("sa_policy_hash_drift"),
            "kind discriminant must be sa_policy_hash_drift: {s}"
        );
        assert!(s.contains("rule_id"), "rule_id field: {s}");
        // request_id is NOT a variant field; delegated to AuditEntry::request_id.
        assert!(
            !s.contains("request_id"),
            "request_id must NOT appear as a variant field: {s}"
        );
    }

    /// Round-trip for `SaMutableContractOverride`.
    #[test]
    fn event_kind_sa_mutable_contract_override_round_trip() {
        let ev = EventKind::SaMutableContractOverride {
            rule_id: Some(9),
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ"),
            contract_address_redacted: RedactedStrkey::from_already_redacted("CEFFE...11111"),
            contract_kind: ContractKind::Verifier,
            override_acknowledged_at: "2026-05-19T10:00:00Z".to_owned(),
            executable_owner_redacted: None,
            executable_tag: None,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("sa_mutable_contract_override"),
            "kind discriminant must be sa_mutable_contract_override: {s}"
        );
        assert!(s.contains("rule_id"), "rule_id field: {s}");
        assert!(
            s.contains("contract_address_redacted"),
            "contract_address_redacted field: {s}"
        );
        assert!(
            s.contains("verifier"),
            "contract_kind value must appear: {s}"
        );
        assert!(
            s.contains("override_acknowledged_at"),
            "override_acknowledged_at field: {s}"
        );
        assert!(s.contains("contract_kind"), "contract_kind field: {s}");
        // request_id is NOT a variant field; delegated to AuditEntry::request_id.
        assert!(
            !s.contains("request_id"),
            "request_id must NOT appear as a variant field: {s}"
        );
    }

    /// Round-trip: `SaMutableContractOverride` with the owner and tag of an
    /// external-reference executable.
    #[test]
    fn event_kind_sa_mutable_contract_override_round_trip_with_executable_ref() {
        let ev = EventKind::SaMutableContractOverride {
            rule_id: None,
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ"),
            contract_address_redacted: RedactedStrkey::from_already_redacted("CEFFE...11111"),
            contract_kind: ContractKind::Policy,
            override_acknowledged_at: "2026-09-26T10:00:00Z".to_owned(),
            executable_owner_redacted: Some(RedactedStrkey::from_already_redacted("GAAAA...AWHF1")),
            executable_tag: Some("policy-v1".to_owned()),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("\"executable_owner_redacted\":\"GAAAA...AWHF1\""),
            "{s}"
        );
        assert!(s.contains("\"executable_tag\":\"policy-v1\""), "{s}");
        assert!(!s.contains("rule_id"), "an absent rule_id is omitted: {s}");
    }

    /// Missing-field: an override row without `rule_id` reads it as `None`;
    /// a row carrying `rule_id` 0 reads it as `Some(0)` and re-serialises the
    /// same bytes.
    #[test]
    fn event_kind_override_rows_missing_rule_id_default_none() {
        let mutable = r#"{"kind":"sa_mutable_contract_override","smart_account_redacted":"CAAAA...ZZZZZ","contract_address_redacted":"CEFFE...11111","contract_kind":"verifier","override_acknowledged_at":"2026-05-19T10:00:00Z"}"#;
        let unknown = r#"{"kind":"sa_unknown_contract_override","smart_account_redacted":"CAAAA...ZZZZZ","contract_address_redacted":"CFFFF...22222","contract_kind":"policy","override_acknowledged_at":"2026-05-19T11:00:00Z","observed_hash_first8":"deadbeef"}"#;
        for json in [mutable, unknown] {
            let back: EventKind = serde_json::from_str(json).unwrap();
            let (EventKind::SaMutableContractOverride { rule_id, .. }
            | EventKind::SaUnknownContractOverride { rule_id, .. }) = &back
            else {
                panic!("expected an override row, got {back:?}");
            };
            assert_eq!(*rule_id, None, "{json}");
            assert_eq!(serde_json::to_string(&back).unwrap(), json);

            let with_zero = json.replacen(
                r#""smart_account_redacted""#,
                r#""rule_id":0,"smart_account_redacted""#,
                1,
            );
            let back: EventKind = serde_json::from_str(&with_zero).unwrap();
            let (EventKind::SaMutableContractOverride { rule_id, .. }
            | EventKind::SaUnknownContractOverride { rule_id, .. }) = &back
            else {
                panic!("expected an override row, got {back:?}");
            };
            assert_eq!(*rule_id, Some(0), "{with_zero}");
            assert_eq!(serde_json::to_string(&back).unwrap(), with_zero);
        }
    }

    /// Missing-field: override rows without the executable fields read them
    /// as `None`, and `None` is not serialised.
    #[test]
    fn event_kind_sa_mutable_contract_override_missing_executable_fields_default_none() {
        let json = r#"{"kind":"sa_mutable_contract_override","rule_id":0,"smart_account_redacted":"CAAAA...ZZZZZ","contract_address_redacted":"CEFFE...11111","contract_kind":"verifier","override_acknowledged_at":"2026-05-19T10:00:00Z"}"#;
        let back: EventKind = serde_json::from_str(json).unwrap();
        let EventKind::SaMutableContractOverride {
            executable_owner_redacted,
            executable_tag,
            ..
        } = &back
        else {
            panic!("expected SaMutableContractOverride, got {back:?}");
        };
        assert_eq!(*executable_owner_redacted, None);
        assert_eq!(*executable_tag, None);
        let s = serde_json::to_string(&back).unwrap();
        assert!(!s.contains("executable_"), "{s}");
    }

    /// Round-trip for `SaUnknownContractOverride`.
    #[test]
    fn event_kind_sa_unknown_contract_override_round_trip() {
        let ev = EventKind::SaUnknownContractOverride {
            rule_id: Some(10),
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ"),
            contract_address_redacted: RedactedStrkey::from_already_redacted("CFFFF...22222"),
            contract_kind: ContractKind::Policy,
            override_acknowledged_at: "2026-05-19T11:00:00Z".to_owned(),
            observed_hash_first8: "deadbeef".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("sa_unknown_contract_override"),
            "kind discriminant must be sa_unknown_contract_override: {s}"
        );
        assert!(s.contains("policy"), "contract_kind value must appear: {s}");
        assert!(s.contains("contract_kind"), "contract_kind field: {s}");
        assert!(
            s.contains("observed_hash_first8"),
            "observed_hash_first8 must be present: {s}"
        );
        assert!(
            s.contains("deadbeef"),
            "observed_hash_first8 value must appear: {s}"
        );
        // request_id is NOT a variant field; delegated to AuditEntry::request_id.
        assert!(
            !s.contains("request_id"),
            "request_id must NOT appear as a variant field: {s}"
        );
    }

    /// `VerifierAdvisoryKind` Display and serde closed-set test.
    ///
    /// Verifies the two-value closed set serialises as snake_case strings and
    /// that Display matches the wire form.
    #[test]
    fn verifier_advisory_kind_closed_set_and_display() {
        let kinds = [VerifierAdvisoryKind::Revoked, VerifierAdvisoryKind::Retired];
        let expected_wire = ["\"revoked\"", "\"retired\""];
        let expected_display = ["revoked", "retired"];

        for ((kind, wire), display) in kinds
            .iter()
            .zip(expected_wire.iter())
            .zip(expected_display.iter())
        {
            let s = serde_json::to_string(kind).unwrap();
            assert_eq!(
                s, *wire,
                "VerifierAdvisoryKind::{kind:?} wire form must be {wire}"
            );
            assert_eq!(
                format!("{kind}"),
                *display,
                "VerifierAdvisoryKind::{kind:?} Display must be {display}"
            );
        }

        for kind in &kinds {
            let s = serde_json::to_string(kind).unwrap();
            let back: VerifierAdvisoryKind = serde_json::from_str(&s).unwrap();
            assert_eq!(*kind, back, "VerifierAdvisoryKind must round-trip: {s}");
        }
    }

    #[test]
    fn verifier_advisory_kind_rejects_unknown_wire_string() {
        let result = serde_json::from_str::<VerifierAdvisoryKind>("\"deprecated\"");
        assert!(
            result.is_err(),
            "unknown VerifierAdvisoryKind strings must fail deserialisation"
        );
    }

    /// `SaVerifierMigrated` round-trip test.
    #[test]
    fn event_kind_sa_verifier_migrated_round_trip() {
        let ev = EventKind::SaVerifierMigrated {
            rule_id: 4,
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...12345"),
            from_hash_first8: "deadbeef".to_owned(),
            to_hash_first8: "cafebabe".to_owned(),
            tx_hash_redacted: "aabb1122...ccdd3344".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(s.contains("sa_verifier_migrated"), "kind discriminant: {s}");
        assert!(s.contains("rule_id"), "rule_id field: {s}");
        assert!(
            s.contains("smart_account_redacted"),
            "smart_account_redacted field: {s}"
        );
        assert!(
            s.contains("from_hash_first8"),
            "from_hash_first8 field: {s}"
        );
        assert!(s.contains("to_hash_first8"), "to_hash_first8 field: {s}");
        assert!(
            s.contains("tx_hash_redacted"),
            "tx_hash_redacted field: {s}"
        );
    }

    /// `SaVerifierDiversificationOverride` round-trip test.
    #[test]
    fn event_kind_sa_verifier_diversification_override_round_trip() {
        let ev = EventKind::SaVerifierDiversificationOverride {
            rule_id: 7,
            smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...12345"),
            verifier_hash_first8: "deadbeef".to_owned(),
            observed_value_threshold_stroops: 100_000_000_000_i64,
            override_acknowledged_at: "2026-05-20T12:34:56.000Z".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        assert!(
            s.contains("sa_verifier_diversification_override"),
            "kind discriminant: {s}"
        );
        assert!(s.contains("rule_id"), "rule_id field: {s}");
        assert!(
            s.contains("verifier_hash_first8"),
            "verifier_hash_first8 field: {s}"
        );
        assert!(
            s.contains("observed_value_threshold_stroops"),
            "observed_value_threshold_stroops field: {s}"
        );
        assert!(
            s.contains("override_acknowledged_at"),
            "override_acknowledged_at field: {s}"
        );
    }

    /// `SaVerifierAllowlistAdvisory` round-trip test.
    ///
    /// Tests both `Revoked` and `Retired` advisory status values.
    #[test]
    fn event_kind_sa_verifier_allowlist_advisory_round_trip() {
        for (advised_status, expected_wire) in &[
            (VerifierAdvisoryKind::Revoked, "revoked"),
            (VerifierAdvisoryKind::Retired, "retired"),
        ] {
            let ev = EventKind::SaVerifierAllowlistAdvisory {
                rule_id: 2,
                smart_account_redacted: RedactedStrkey::from_already_redacted("CDABC...12345"),
                revoked_hash_first8: "aabbccdd".to_owned(),
                advised_status: *advised_status,
            };
            let s = serde_json::to_string(&ev).unwrap();
            let back: EventKind = serde_json::from_str(&s).unwrap();
            assert_eq!(
                ev, back,
                "round-trip failed for advised_status={expected_wire}"
            );
            assert!(
                s.contains("sa_verifier_allowlist_advisory"),
                "kind discriminant: {s}"
            );
            assert!(s.contains("rule_id"), "rule_id field: {s}");
            assert!(
                s.contains("revoked_hash_first8"),
                "revoked_hash_first8 field: {s}"
            );
            assert!(
                s.contains(expected_wire),
                "advised_status wire form '{expected_wire}' must appear: {s}"
            );
        }
    }

    /// Asserts `SaPolicyAdded` serialises with the correct wire discriminant
    /// and all required fields, and round-trips cleanly.
    #[test]
    fn event_kind_sa_policy_added_round_trip() {
        let ev = EventKind::SaPolicyAdded {
            rule_id: 3,
            policy_id: 7,
            policy_address_redacted: RedactedStrkey::from_already_redacted("CAABB...ZZXYY"),
            transaction_hash_redacted: "abcd1234...ef567890".to_owned(),
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...BBBBB"),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "SaPolicyAdded must round-trip cleanly");
        assert!(
            s.contains("\"sa_policy_added\""),
            "wire discriminant must be 'sa_policy_added': {s}"
        );
        assert!(
            s.contains("\"rule_id\""),
            "rule_id field must be present: {s}"
        );
        assert!(
            s.contains("\"policy_id\""),
            "policy_id field must be present: {s}"
        );
        assert!(
            s.contains("\"policy_address_redacted\""),
            "policy_address_redacted field must be present: {s}"
        );
        assert!(
            s.contains("\"transaction_hash_redacted\""),
            "transaction_hash_redacted field must be present: {s}"
        );
        assert!(
            s.contains("\"smart_account_redacted\""),
            "smart_account_redacted field must be present: {s}"
        );
    }

    /// Asserts `SaPolicyRemoved` serialises with the correct wire discriminant
    /// and all required fields, and round-trips cleanly.
    #[test]
    fn event_kind_sa_policy_removed_round_trip() {
        let ev = EventKind::SaPolicyRemoved {
            rule_id: 1,
            policy_id: 2,
            transaction_hash_redacted: "11223344...55667788".to_owned(),
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...BBBBB"),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "SaPolicyRemoved must round-trip cleanly");
        assert!(
            s.contains("\"sa_policy_removed\""),
            "wire discriminant must be 'sa_policy_removed': {s}"
        );
        assert!(
            s.contains("\"rule_id\""),
            "rule_id field must be present: {s}"
        );
        assert!(
            s.contains("\"policy_id\""),
            "policy_id field must be present: {s}"
        );
        assert!(
            s.contains("\"transaction_hash_redacted\""),
            "transaction_hash_redacted field must be present: {s}"
        );
        assert!(
            s.contains("\"smart_account_redacted\""),
            "smart_account_redacted field must be present: {s}"
        );
    }

    /// Asserts `SaSpendingLimitRetuned` serialises with the correct wire
    /// discriminant and all required fields, and round-trips cleanly.
    ///
    /// Also asserts the serde-flatten field-collision rule: the wire JSON
    /// must NOT carry a `context.request_id`-shaped duplicate of the
    /// top-level `AuditEntry::request_id` field; this variant has no field
    /// named `request_id`.
    #[test]
    fn event_kind_sa_spending_limit_retuned_round_trip() {
        let ev = EventKind::SaSpendingLimitRetuned {
            rule_id: 4,
            old_limit: 10_000_000,
            new_limit: 25_000_000,
            period_ledgers: 17_280,
            policy_address_redacted: RedactedStrkey::from_already_redacted("CPOLI...YYYYY"),
            transaction_hash_redacted: "aabb1122...ccdd3344".to_owned(),
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...BBBBB"),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "SaSpendingLimitRetuned must round-trip cleanly");
        assert!(
            s.contains("\"sa_spending_limit_retuned\""),
            "wire discriminant must be 'sa_spending_limit_retuned': {s}"
        );
        assert!(
            s.contains("\"rule_id\""),
            "rule_id field must be present: {s}"
        );
        assert!(
            s.contains("\"old_limit\""),
            "old_limit field must be present: {s}"
        );
        assert!(
            s.contains("\"new_limit\""),
            "new_limit field must be present: {s}"
        );
        assert!(
            s.contains("\"period_ledgers\""),
            "period_ledgers field must be present: {s}"
        );
        assert!(
            s.contains("\"policy_address_redacted\""),
            "policy_address_redacted field must be present: {s}"
        );
        assert!(
            s.contains("\"transaction_hash_redacted\""),
            "transaction_hash_redacted field must be present: {s}"
        );
        assert!(
            s.contains("\"smart_account_redacted\""),
            "smart_account_redacted field must be present: {s}"
        );
        assert!(
            !s.contains("\"request_id\""),
            "SaSpendingLimitRetuned must not carry a request_id field (would collide \
             with AuditEntry's flattened top-level request_id): {s}"
        );
    }

    /// Asserts `SaWeightedThresholdChanged` serialises with the correct wire
    /// discriminant and all required fields, and round-trips cleanly.
    #[test]
    fn event_kind_sa_weighted_threshold_changed_round_trip() {
        let ev = EventKind::SaWeightedThresholdChanged {
            rule_id: 4,
            old_threshold: 1,
            new_threshold: 2,
            policy_address_redacted: RedactedStrkey::from_already_redacted("CPOLI...YYYYY"),
            transaction_hash_redacted: "aabb1122...ccdd3344".to_owned(),
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...BBBBB"),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(
            ev, back,
            "SaWeightedThresholdChanged must round-trip cleanly"
        );
        assert!(
            s.contains("\"sa_weighted_threshold_changed\""),
            "wire discriminant must be 'sa_weighted_threshold_changed': {s}"
        );
        assert!(s.contains("\"rule_id\""), "rule_id field: {s}");
        assert!(s.contains("\"old_threshold\""), "old_threshold field: {s}");
        assert!(s.contains("\"new_threshold\""), "new_threshold field: {s}");
        assert!(
            s.contains("\"policy_address_redacted\""),
            "policy_address_redacted field: {s}"
        );
        assert!(
            s.contains("\"transaction_hash_redacted\""),
            "transaction_hash_redacted field: {s}"
        );
        assert!(
            s.contains("\"smart_account_redacted\""),
            "smart_account_redacted field: {s}"
        );
        assert!(
            !s.contains("\"request_id\""),
            "SaWeightedThresholdChanged must not carry a request_id field: {s}"
        );
    }

    /// Asserts `SaExternalExecuteSubmitted` serialises with the correct wire
    /// discriminant and all required fields, and round-trips cleanly.
    #[test]
    fn event_kind_sa_external_execute_submitted_round_trip() {
        let ev = EventKind::SaExternalExecuteSubmitted {
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...BBBBB"),
            target_contract: "CTOKE...ZZZZZ".to_owned(),
            function: "transfer".to_owned(),
            arg_count: 3,
            auth_rule_ids: vec![1],
            rule_signer_pubkey_first8: "aabb1122".to_owned(),
            verifier_address: "CVERI...WWWWW".to_owned(),
            transaction_hash_redacted: "aabb1122...ccdd3344".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(
            ev, back,
            "SaExternalExecuteSubmitted must round-trip cleanly"
        );
        assert!(
            s.contains("\"sa_external_execute_submitted\""),
            "wire discriminant must be 'sa_external_execute_submitted': {s}"
        );
        assert!(
            s.contains("\"smart_account_redacted\""),
            "smart_account_redacted field: {s}"
        );
        assert!(
            s.contains("\"target_contract\""),
            "target_contract field: {s}"
        );
        assert!(s.contains("\"function\""), "function field: {s}");
        assert!(s.contains("\"arg_count\""), "arg_count field: {s}");
        assert!(s.contains("\"auth_rule_ids\""), "auth_rule_ids field: {s}");
        assert!(
            s.contains("\"rule_signer_pubkey_first8\""),
            "rule_signer_pubkey_first8 field: {s}"
        );
        assert!(
            s.contains("\"verifier_address\""),
            "verifier_address field: {s}"
        );
        assert!(
            s.contains("\"transaction_hash_redacted\""),
            "transaction_hash_redacted field: {s}"
        );
        assert!(
            !s.contains("\"request_id\""),
            "SaExternalExecuteSubmitted must not carry a request_id field: {s}"
        );
    }

    /// Asserts `SaSignerWeightChanged` serialises with the correct wire
    /// discriminant and all required fields, and round-trips cleanly.
    #[test]
    fn event_kind_sa_signer_weight_changed_round_trip() {
        let ev = EventKind::SaSignerWeightChanged {
            rule_id: 4,
            signer_identity_redacted: "delegated:GAAAA...BBBBB".to_owned(),
            old_weight: 1,
            new_weight: 2,
            policy_address_redacted: RedactedStrkey::from_already_redacted("CPOLI...YYYYY"),
            transaction_hash_redacted: "aabb1122...ccdd3344".to_owned(),
            smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...BBBBB"),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "SaSignerWeightChanged must round-trip cleanly");
        assert!(
            s.contains("\"sa_signer_weight_changed\""),
            "wire discriminant must be 'sa_signer_weight_changed': {s}"
        );
        assert!(s.contains("\"rule_id\""), "rule_id field: {s}");
        assert!(
            s.contains("\"signer_identity_redacted\""),
            "signer_identity_redacted field: {s}"
        );
        assert!(s.contains("\"old_weight\""), "old_weight field: {s}");
        assert!(s.contains("\"new_weight\""), "new_weight field: {s}");
        assert!(
            s.contains("\"policy_address_redacted\""),
            "policy_address_redacted field: {s}"
        );
        assert!(
            s.contains("\"transaction_hash_redacted\""),
            "transaction_hash_redacted field: {s}"
        );
        assert!(
            s.contains("\"smart_account_redacted\""),
            "smart_account_redacted field: {s}"
        );
        assert!(
            !s.contains("\"request_id\""),
            "SaSignerWeightChanged must not carry a request_id field: {s}"
        );
    }

    /// Asserts `ApprovalAttested` serialises with the correct wire discriminant
    /// and all required fields, and round-trips cleanly.
    #[test]
    fn event_kind_approval_attested_round_trip() {
        let ev = EventKind::ApprovalAttested {
            approval_kind: "PaymentSimulated".to_owned(),
            gated_tool: "stellar_pay_commit".to_owned(),
            envelope_sha256_hex: Some("a".repeat(64)),
            nonce_prefix: "AAAAAAAA".to_owned(),
            origin: "cli".to_owned(),
            mainnet_presence: None,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "ApprovalAttested must round-trip cleanly");
        assert!(
            s.contains("\"approval_attested\""),
            "wire discriminant must be 'approval_attested': {s}"
        );
        assert!(s.contains("\"approval_kind\""), "approval_kind field: {s}");
        assert!(s.contains("\"gated_tool\""), "gated_tool field: {s}");
        assert!(
            s.contains("\"envelope_sha256_hex\""),
            "envelope_sha256_hex field: {s}"
        );
        assert!(s.contains("\"nonce_prefix\""), "nonce_prefix field: {s}");
        assert!(s.contains("\"origin\""), "origin field: {s}");
    }

    /// `envelope_sha256_hex` is sparse on both `ApprovalAttested` and
    /// `ApprovalAttestedRemote`: absent for kinds with no signed envelope
    /// (`ToolsetFirstInvokeGate`, `TrustlineClawbackOptIn`).
    #[test]
    fn event_kind_approval_attested_omits_absent_envelope_hash() {
        for ev in [
            EventKind::ApprovalAttested {
                approval_kind: "ToolsetFirstInvokeGate".to_owned(),
                gated_tool: "toolset:my-toolset:sign-payment".to_owned(),
                envelope_sha256_hex: None,
                nonce_prefix: "AAAAAAAA".to_owned(),
                origin: "cli".to_owned(),
                mainnet_presence: None,
            },
            EventKind::ApprovalAttestedRemote {
                approval_kind: "ToolsetFirstInvokeGate".to_owned(),
                gated_tool: "toolset:my-toolset:sign-payment".to_owned(),
                envelope_sha256_hex: None,
                nonce_prefix: "AAAAAAAA".to_owned(),
                operator_credential_id_redacted: "deadbeef".to_owned(),
            },
        ] {
            let s = serde_json::to_string(&ev).unwrap();
            let back: EventKind = serde_json::from_str(&s).unwrap();
            assert_eq!(ev, back);
            assert!(
                !s.contains("envelope_sha256_hex"),
                "absent envelope_sha256_hex must be skipped, not null: {s}"
            );
        }
    }

    /// A mainnet consent row carries its presence object, round-trips, and
    /// a row without one omits the member rather than writing `null`.
    #[test]
    fn event_kind_approval_attested_carries_mainnet_presence() {
        let presence = PresenceAudit {
            credential_fingerprint: format!("sha256:{}", "c".repeat(64)),
            challenge_sha256_hex: "d".repeat(64),
            receipt_sha256_hex: "e".repeat(64),
            policy_digest_hex: "f".repeat(64),
            policy_sequence: 3,
            rp_id: "localhost".to_owned(),
            webauthn_origin: "http://localhost:4100".to_owned(),
            user_present: true,
            user_verified: true,
            sign_count: 12,
            verified_at_unix_ms: 1_700_000_000_000,
        };
        let ev = EventKind::ApprovalAttested {
            approval_kind: "PaymentSimulated".to_owned(),
            gated_tool: "stellar_pay_commit".to_owned(),
            envelope_sha256_hex: Some("a".repeat(64)),
            nonce_prefix: "AAAAAAAA".to_owned(),
            origin: "cli".to_owned(),
            mainnet_presence: Some(presence),
        };
        let s = serde_json::to_string(&ev).unwrap();
        assert!(s.contains("\"mainnet_presence\""), "presence object: {s}");
        assert!(s.contains("\"sign_count\":12"), "counter: {s}");
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);

        let legacy = r#"{"kind":"approval_attested","approval_kind":"PaymentSimulated","gated_tool":"stellar_pay_commit","nonce_prefix":"AAAAAAAA","origin":"cli"}"#;
        let parsed: EventKind = serde_json::from_str(legacy).unwrap();
        assert!(matches!(
            parsed,
            EventKind::ApprovalAttested {
                mainnet_presence: None,
                ..
            }
        ));
        assert!(
            !serde_json::to_string(&parsed)
                .unwrap()
                .contains("mainnet_presence")
        );
    }

    /// Asserts `ApprovalRejected` serialises with the correct wire discriminant
    /// and all required fields, and round-trips cleanly.
    #[test]
    fn event_kind_approval_rejected_round_trip() {
        let ev = EventKind::ApprovalRejected {
            approval_kind: "PaymentSimulated".to_owned(),
            nonce_prefix: "BBBBBBBB".to_owned(),
            origin: "serve".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "ApprovalRejected must round-trip cleanly");
        assert!(
            s.contains("\"approval_rejected\""),
            "wire discriminant must be 'approval_rejected': {s}"
        );
        assert!(s.contains("\"approval_kind\""), "approval_kind field: {s}");
        assert!(s.contains("\"nonce_prefix\""), "nonce_prefix field: {s}");
        assert!(s.contains("\"origin\""), "origin field: {s}");
    }

    /// None of these flattened variants collides with the outer
    /// `AuditEntry::request_id`; a full `AuditEntry` round-trip must produce
    /// exactly one `request_id` key and deserialise back cleanly (the
    /// serde-flatten collision class documented on `SaContextRuleNameUpdated`).
    #[test]
    fn flattened_event_variants_do_not_collide_with_outer_request_id() {
        use crate::audit_log::entry::AuditEntry;

        let attested = AuditEntry::new_approval_attested(
            "PaymentSimulated",
            "stellar_pay_commit",
            Some("a".repeat(64)),
            "AAAAAAAAAAAAAAAAAAAAAA",
            "cli",
            "00000000-0000-0000-0000-0000000000a1",
        );
        assert!(attested.chain_id.is_none());

        let entries = [
            AuditEntry::new_sa_weighted_threshold_changed(
                4,
                1,
                2,
                RedactedStrkey::from_already_redacted("CPOLI...YYYYY"),
                "aabb1122...ccdd3344",
                RedactedStrkey::from_already_redacted("CAAAA...BBBBB"),
                "stellar:testnet",
                "00000000-0000-0000-0000-0000000000b1",
            ),
            AuditEntry::new_sa_signer_weight_changed(
                4,
                "delegated:GAAAA...BBBBB",
                1,
                2,
                RedactedStrkey::from_already_redacted("CPOLI...YYYYY"),
                "aabb1122...ccdd3344",
                RedactedStrkey::from_already_redacted("CAAAA...BBBBB"),
                "stellar:testnet",
                "00000000-0000-0000-0000-0000000000b2",
            ),
            attested,
            AuditEntry::new_approval_rejected(
                "PaymentSimulated",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "cli",
                "00000000-0000-0000-0000-0000000000a2",
            ),
            AuditEntry::new_approval_attested_remote(
                "PaymentSimulated",
                "stellar_pay_commit",
                Some("a".repeat(64)),
                "AAAAAAAAAAAAAAAAAAAAAA",
                "enrolled-operator-cred-id",
                "00000000-0000-0000-0000-0000000000b1",
            ),
            AuditEntry::new_approval_rejected_remote(
                "PaymentSimulated",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "enrolled-operator-cred-id",
                "00000000-0000-0000-0000-0000000000b2",
            ),
        ];

        for entry in entries {
            let s = serde_json::to_string(&entry).unwrap();
            assert_eq!(
                s.matches("\"request_id\"").count(),
                1,
                "exactly one request_id key must appear: {s}"
            );
            let back: AuditEntry = serde_json::from_str(&s).unwrap();
            assert_eq!(back.request_id, entry.request_id);
        }
    }

    /// Asserts `ApprovalAttestedRemote` serialises with the correct wire
    /// discriminant and all required fields, and round-trips cleanly.
    #[test]
    fn event_kind_approval_attested_remote_round_trip() {
        let ev = EventKind::ApprovalAttestedRemote {
            approval_kind: "PaymentSimulated".to_owned(),
            gated_tool: "stellar_pay_commit".to_owned(),
            envelope_sha256_hex: Some("a".repeat(64)),
            nonce_prefix: "AAAAAAAA".to_owned(),
            operator_credential_id_redacted: "deadbeef".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "ApprovalAttestedRemote must round-trip cleanly");
        assert!(
            s.contains("\"approval_attested_remote\""),
            "wire discriminant must be 'approval_attested_remote': {s}"
        );
        assert!(s.contains("\"approval_kind\""), "approval_kind field: {s}");
        assert!(s.contains("\"gated_tool\""), "gated_tool field: {s}");
        assert!(
            s.contains("\"envelope_sha256_hex\""),
            "envelope_sha256_hex field: {s}"
        );
        assert!(s.contains("\"nonce_prefix\""), "nonce_prefix field: {s}");
        assert!(
            s.contains("\"operator_credential_id_redacted\""),
            "operator_credential_id_redacted field: {s}"
        );
    }

    /// Asserts `ApprovalRejectedRemote` serialises with the correct wire
    /// discriminant and all required fields, and round-trips cleanly.
    #[test]
    fn event_kind_approval_rejected_remote_round_trip() {
        let ev = EventKind::ApprovalRejectedRemote {
            approval_kind: "PaymentSimulated".to_owned(),
            nonce_prefix: "BBBBBBBB".to_owned(),
            operator_credential_id_redacted: "cafebabe".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "ApprovalRejectedRemote must round-trip cleanly");
        assert!(
            s.contains("\"approval_rejected_remote\""),
            "wire discriminant must be 'approval_rejected_remote': {s}"
        );
        assert!(s.contains("\"approval_kind\""), "approval_kind field: {s}");
        assert!(s.contains("\"nonce_prefix\""), "nonce_prefix field: {s}");
        assert!(
            s.contains("\"operator_credential_id_redacted\""),
            "operator_credential_id_redacted field: {s}"
        );
    }

    // ── Keyring and approval audit records ──────────────────────────────────────────────

    #[test]
    fn revocation_audit_round_trips_and_redacts() {
        use crate::approval::Surface;
        use crate::audit_log::AuditEntry;
        for origin in [Surface::Cli, Surface::Serve, Surface::ServeRemote] {
            let entry = AuditEntry::new_approval_revoked(
                "PaymentSimulated",
                "abcdefgh-secret",
                origin,
                Some("fixture-credential"),
                "revocation-request",
            );
            let text = serde_json::to_string(&entry).unwrap();
            assert_eq!(text.matches("\"request_id\"").count(), 1);
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["kind"], "approval_revoked");
            assert_eq!(value["approval_kind"], "PaymentSimulated");
            assert_eq!(value["nonce_prefix"], "abcdefgh");
            assert_eq!(value["origin"], origin.as_str());
            let back: AuditEntry = serde_json::from_str(&text).unwrap();
            assert_eq!(back.event_kind, entry.event_kind);
            assert_eq!(back.request_id, "revocation-request");
            for field in ["approval_kind", "nonce_prefix", "origin"] {
                let mut missing = value.clone();
                missing.as_object_mut().unwrap().remove(field);
                assert!(
                    serde_json::from_value::<AuditEntry>(missing).is_err(),
                    "{field}"
                );
            }
            assert!(!text.contains("abcdefgh-secret"));
            assert!(!text.contains("fixture-credential"));
        }
    }

    #[test]
    fn event_kind_value_action_submitted_round_trip() {
        let ev = EventKind::ValueActionSubmitted {
            witness: None,
            approval_nonce: None,
            legs: vec![ValueLegRecord {
                action: ValueActionKind::Payment,
                amount: Some(1_500_000_000),
                asset: Some("native".to_owned()),
                destination_redacted: Some("GAAAA...ZZZZZ".to_owned()),
                destination_sha256: None,
            }],
            opaque_reason: None,
            transaction_hash_redacted: "aabb1122...ccdd3344".to_owned(),
            ledger: 12_345,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "ValueActionSubmitted must round-trip cleanly");
        assert!(
            s.contains("\"value_action_submitted\""),
            "wire discriminant: {s}"
        );
        assert!(s.contains("\"legs\""), "legs field: {s}");
        assert!(
            s.contains("\"transaction_hash_redacted\""),
            "tx-hash field: {s}"
        );
        assert!(s.contains("\"ledger\""), "ledger field: {s}");
        assert!(
            s.contains("\"1500000000\""),
            "amount must be a decimal string, not a JSON number: {s}"
        );
        // A sized submit skips opaque_reason entirely.
        assert!(
            !s.contains("opaque_reason"),
            "opaque_reason must be skipped for a sized submit: {s}"
        );
        // Flatten-collision guard: the outer AuditEntry owns request_id and tool.
        assert!(
            !s.contains("request_id"),
            "request_id must NOT appear as a variant field: {s}"
        );
        assert!(
            !s.contains("\"tool\""),
            "tool must NOT appear as a variant field: {s}"
        );
    }

    #[test]
    fn event_kind_value_action_submitted_opaque_round_trip() {
        // The opaque shape: empty legs, opaque_reason Some, a raw submit the
        // policy could not size (e.g. sep43 sign-and-submit).
        let ev = EventKind::ValueActionSubmitted {
            witness: None,
            approval_nonce: None,
            legs: vec![],
            opaque_reason: Some("opaque_sign".to_owned()),
            transaction_hash_redacted: "aabb1122...ccdd3344".to_owned(),
            ledger: 777,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "opaque ValueActionSubmitted must round-trip");
        assert!(
            s.contains("\"opaque_reason\":\"opaque_sign\""),
            "opaque_reason present for an opaque submit: {s}"
        );
    }

    #[test]
    fn event_kind_value_action_submitted_missing_fields_fail() {
        // opaque_reason absent MUST still deserialize (the sized shape): only
        // the always-required fields (transaction_hash_redacted, ledger) drive
        // rejection here.
        let json = r#"{"kind":"value_action_submitted"}"#;
        let result: Result<EventKind, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "missing-field deserialisation must fail for ValueActionSubmitted"
        );
        // The sized shape (legs present, opaque_reason absent) deserializes.
        let sized = r#"{"kind":"value_action_submitted","legs":[],"transaction_hash_redacted":"aa..bb","ledger":1}"#;
        assert!(
            serde_json::from_str::<EventKind>(sized).is_ok(),
            "opaque_reason absent must still deserialize for the sized shape"
        );
    }

    #[test]
    fn event_kind_x402_payment_authorized_round_trip() {
        let ev = EventKind::X402PaymentAuthorized {
            witness: None,
            signature_expiration_ledger: None,
            legs: vec![ValueLegRecord {
                action: ValueActionKind::X402Payment,
                amount: Some(2_500_000),
                asset: Some("CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA".to_owned()),
                destination_redacted: Some("GBPXX...MWIVL".to_owned()),
                destination_sha256: None,
            }],
            network: "stellar:testnet".to_owned(),
            scheme: "exact".to_owned(),
            policy_digest: None,
            policy_sequence: None,
            rule_index: None,
            evaluated_at_ms: None,
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "X402PaymentAuthorized must round-trip cleanly");
        assert!(
            s.contains("\"x402_payment_authorized\""),
            "wire discriminant: {s}"
        );
        assert!(s.contains("\"network\""), "network field: {s}");
        assert!(s.contains("\"scheme\""), "scheme field: {s}");
        assert!(
            !s.contains("request_id"),
            "request_id must NOT appear as a variant field: {s}"
        );
        assert!(
            !s.contains("\"tool\""),
            "tool must NOT appear as a variant field: {s}"
        );
    }

    #[test]
    fn event_kind_x402_authorization_withheld_round_trip() {
        let ev = EventKind::X402AuthorizationWithheld {
            network: "stellar:testnet".to_owned(),
            scheme: "exact".to_owned(),
            failure_stage: "resimulation".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(
            ev, back,
            "X402AuthorizationWithheld must round-trip cleanly"
        );
        assert!(
            s.contains(r#""kind":"x402_authorization_withheld""#),
            "wire discriminant: {s}"
        );
        assert!(
            s.contains(r#""failure_stage":"resimulation""#),
            "stage: {s}"
        );
        assert!(
            !s.contains("request_id") && !s.contains(r#""tool""#),
            "outer fields must NOT appear as variant fields: {s}"
        );
        // Each field is required on its own: a payload missing exactly one of
        // them does not deserialize.
        for field in ["network", "scheme", "failure_stage"] {
            assert!(
                serde_json::from_str::<EventKind>(&json_without(&ev, field)).is_err(),
                "X402AuthorizationWithheld without `{field}` must not deserialize"
            );
        }
    }

    #[test]
    fn event_kind_opaque_payload_signed_round_trip() {
        let ev = EventKind::OpaquePayloadSigned {
            payload_sha256_redacted: "dfe78222...9d11baf1".to_owned(),
            signer_redacted: RedactedStrkey::from_already_redacted("GBPXX...MWIVL"),
            legs: Vec::new(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let old = r#"{"kind":"opaque_payload_signed","payload_sha256_redacted":"dfe78222...9d11baf1","signer_redacted":"GBPXX...MWIVL"}"#;
        assert_eq!(s, old, "empty legs preserve historical row bytes");
        assert_eq!(serde_json::from_str::<EventKind>(old).unwrap(), ev);
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "OpaquePayloadSigned must round-trip cleanly");
        assert!(
            s.contains("\"opaque_payload_signed\""),
            "wire discriminant: {s}"
        );
        assert!(
            s.contains("\"payload_sha256_redacted\""),
            "payload digest field: {s}"
        );
        assert!(s.contains("\"signer_redacted\""), "signer field: {s}");
        assert!(
            !s.contains("request_id"),
            "request_id must NOT appear as a variant field: {s}"
        );
        assert!(
            !s.contains("\"tool\""),
            "tool must NOT appear as a variant field: {s}"
        );
    }

    #[test]
    fn a_signed_payload_keeps_its_evaluated_legs() {
        use crate::audit_log::entry::AuditEntry;
        let legs = vec![ValueLegRecord {
            action: ValueActionKind::Payment,
            amount: Some(i128::MAX),
            asset: Some("native".to_owned()),
            destination_redacted: Some("GAAAA...AWHF".to_owned()),
            destination_sha256: Some("ab".repeat(32)),
        }];
        let entry = AuditEntry::new_opaque_payload_signed(
            "stellar_sep43_sign_transaction",
            "stellar:testnet",
            "dfe78222...9d11baf1",
            RedactedStrkey::from_already_redacted("GBPXX...MWIVL"),
            "request",
            legs.clone(),
            PolicyDecision::Allow,
        );
        let expected = EventKind::OpaquePayloadSigned {
            payload_sha256_redacted: "dfe78222...9d11baf1".to_owned(),
            signer_redacted: RedactedStrkey::from_already_redacted("GBPXX...MWIVL"),
            legs,
        };
        assert_eq!(
            entry.event_kind, expected,
            "the constructor preserves every leg field"
        );
        let encoded = serde_json::to_string(&entry.event_kind).unwrap();
        assert_eq!(
            serde_json::from_str::<EventKind>(&encoded).unwrap(),
            expected
        );
    }

    #[test]
    fn event_kind_keyring_key_written_round_trip() {
        let ev = EventKind::KeyringKeyWritten {
            key_purpose: KeyPurpose::McpSignerSeed,
            keyring_service: "stellar-agent-signer".to_owned(),
            keyring_entry: "default".to_owned(),
            public_address: Some(RedactedStrkey::from_already_redacted("GAAAA...ZZZZZ")),
        };
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "KeyringKeyWritten must round-trip cleanly");
        assert!(
            s.contains("\"keyring_key_written\""),
            "wire discriminant: {s}"
        );
        assert!(s.contains("\"key_purpose\""), "key_purpose field: {s}");
        assert!(
            s.contains("\"mcp_signer_seed\""),
            "key_purpose snake_case wire: {s}"
        );
        assert!(
            s.contains("\"keyring_service\""),
            "keyring_service field: {s}"
        );
        assert!(s.contains("\"keyring_entry\""), "keyring_entry field: {s}");
        assert!(
            !s.contains("request_id"),
            "request_id must NOT appear as a variant field: {s}"
        );
        assert!(
            !s.contains("\"tool\""),
            "tool must NOT appear as a variant field: {s}"
        );
    }

    /// The identity row has its own wire discriminant, carries the redacted
    /// address and role, and no key material field exists to carry a seed.
    #[test]
    fn event_kind_signer_identity_enrolled_round_trip() {
        let ev = EventKind::SignerIdentityEnrolled {
            keyring_service: "stellar-agent-signer-default".to_owned(),
            keyring_entry: "enrolled-identity".to_owned(),
            public_address: RedactedStrkey::from_already_redacted("GAAAA...ZZZZZ"),
            role: "agent".to_owned(),
        };
        let s = serde_json::to_string(&ev).unwrap();
        assert_eq!(
            s,
            "{\"kind\":\"signer_identity_enrolled\",\"keyring_service\":\
             \"stellar-agent-signer-default\",\"keyring_entry\":\"enrolled-identity\",\
             \"public_address\":\"GAAAA...ZZZZZ\",\"role\":\"agent\"}"
        );
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back);
        let missing: Result<EventKind, _> =
            serde_json::from_str(r#"{"kind":"signer_identity_enrolled"}"#);
        assert!(missing.is_err());
    }

    #[test]
    fn mpp_state_lifecycle_events_round_trip() {
        use crate::audit_log::AuditEntry;
        let adopted = AuditEntry::new_mpp_state_adopted("alice", 7, "adopt-request");
        let reset = AuditEntry::new_mpp_state_reset(
            "alice",
            Some(9),
            None,
            false,
            "operator recovery",
            "reset-request",
        );
        for (entry, kind, generation_field, generation) in [
            (adopted, "mpp_state_adopted", "generation", 7),
            (reset, "mpp_state_reset", "discarded_generation", 9),
        ] {
            let value = serde_json::to_value(&entry).unwrap();
            assert_eq!(value["kind"], kind);
            assert_eq!(value["profile"], "alice");
            assert_eq!(value[generation_field], generation);
            let decoded: AuditEntry = serde_json::from_value(value).unwrap();
            assert_eq!(decoded.event_kind, entry.event_kind);
        }
        let missing =
            AuditEntry::new_mpp_state_reset("alice", None, None, false, "recovery", "request");
        let wire = serde_json::to_value(&missing).unwrap();
        assert!(wire["discarded_generation"].is_null());
        let decoded: AuditEntry = serde_json::from_value(wire).unwrap();
        assert_eq!(decoded.event_kind, missing.event_kind);
        for kind in ["mpp_state_adopted", "mpp_state_reset"] {
            assert!(serde_json::from_value::<EventKind>(serde_json::json!({"kind":kind})).is_err());
        }
    }

    #[test]
    fn event_kind_policy_window_state_reset_round_trip() {
        let ev = EventKind::PolicyWindowStateReset {
            profile: "alice".to_owned(),
            reason: "corrupt-file recovery".to_owned(),
            owner_authorization: None,
            wiped: None,
        };
        assert!(
            serde_json::to_value(&ev)
                .unwrap()
                .get("owner_authorization")
                .is_none()
        );
        let authorized = EventKind::PolicyWindowStateReset {
            profile: "alice".to_owned(),
            reason: "repair".to_owned(),
            wiped: None,
            owner_authorization: Some(WindowResetAuthorization {
                owner_redacted: RedactedStrkey::from_full(
                    &stellar_strkey::ed25519::PublicKey([0x55; 32]).to_string(),
                ),
                store_sha256: Some("11".repeat(32)),
                challenge: "33".repeat(32),
                signature: "22".repeat(64),
            }),
        };
        let encoded = serde_json::to_value(&authorized).unwrap();
        assert_eq!(
            encoded["owner_authorization"]["challenge"],
            serde_json::Value::String("33".repeat(32))
        );
        assert_eq!(
            serde_json::from_value::<EventKind>(encoded).unwrap(),
            authorized
        );
        let s = serde_json::to_string(&ev).unwrap();
        let back: EventKind = serde_json::from_str(&s).unwrap();
        assert_eq!(ev, back, "PolicyWindowStateReset must round-trip cleanly");
        assert!(
            s.contains("\"policy_window_state_reset\""),
            "wire discriminant: {s}"
        );
        assert!(s.contains("\"profile\""), "profile field: {s}");
        assert!(s.contains("\"reason\""), "reason field: {s}");
        assert!(
            !s.contains("\"request_id\""),
            "request_id must NOT appear as a variant field: {s}"
        );
        assert!(
            !s.contains("\"tool\""),
            "tool must NOT appear as a variant field: {s}"
        );
    }

    #[test]
    fn profile_halt_lifecycle_events_round_trip() {
        use crate::audit_log::AuditEntry;
        let halted = AuditEntry::new_profile_halted(
            "alice",
            "2026-10-31T12:00:00Z",
            Some("incident"),
            "halt-request",
        );
        let value = serde_json::to_value(&halted).unwrap();
        assert_eq!(value["kind"], "profile_halted");
        assert_eq!(value["tool"], "profile_halt");
        assert_eq!(value["profile"], "alice");
        assert_eq!(value["halted_at"], "2026-10-31T12:00:00Z");
        assert_eq!(value["reason"], "incident");
        let decoded: AuditEntry = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.event_kind, halted.event_kind);

        let no_reason = AuditEntry::new_profile_halted("alice", "2026-10-31T12:00:00Z", None, "r");
        let wire = serde_json::to_value(&no_reason).unwrap();
        assert!(wire.get("reason").is_none(), "{wire}");

        let resumed = AuditEntry::new_profile_resumed("alice", true, "resume-request");
        let value = serde_json::to_value(&resumed).unwrap();
        assert_eq!(value["kind"], "profile_resumed");
        assert_eq!(value["tool"], "profile_resume");
        assert_eq!(value["was_halted"], true);
        let decoded: AuditEntry = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.event_kind, resumed.event_kind);

        for kind in ["profile_halted", "profile_resumed"] {
            assert!(serde_json::from_value::<EventKind>(serde_json::json!({"kind":kind})).is_err());
        }
    }

    #[test]
    fn key_purpose_serialization_forms() {
        let cases = [
            (KeyPurpose::McpSignerSeed, "mcp_signer_seed"),
            (KeyPurpose::OwnerPublicKey, "owner_public_key"),
            (KeyPurpose::NonceHmac, "nonce_hmac"),
            (KeyPurpose::AttestationHmac, "attestation_hmac"),
            (KeyPurpose::AuditHashChainHmac, "audit_hash_chain_hmac"),
            (KeyPurpose::CounterpartyCacheHmac, "counterparty_cache_hmac"),
            (
                KeyPurpose::PolicyWindowStateHmac,
                "policy_window_state_hmac",
            ),
            (KeyPurpose::RpcCredential, "rpc_credential"),
        ];
        for (purpose, wire) in cases {
            let s = serde_json::to_string(&purpose).unwrap();
            assert_eq!(s, format!("\"{wire}\""), "KeyPurpose wire form");
            assert_eq!(
                purpose.to_string(),
                wire,
                "KeyPurpose Display must match the wire form"
            );
            let back: KeyPurpose = serde_json::from_str(&s).unwrap();
            assert_eq!(back, purpose, "KeyPurpose round-trip");
        }
    }

    #[test]
    fn value_action_kind_serialization_forms() {
        let cases = [
            (ValueActionKind::Payment, "payment"),
            (ValueActionKind::PathPaymentReceive, "path_payment_receive"),
            (ValueActionKind::AccountCreation, "account_creation"),
            (ValueActionKind::Claim, "claim"),
            (ValueActionKind::Trustline, "trustline"),
            (ValueActionKind::DexTrade, "dex_trade"),
            (ValueActionKind::Lend, "lend"),
            (ValueActionKind::LendWithdraw, "lend_withdraw"),
            (ValueActionKind::VaultDeposit, "vault_deposit"),
            (ValueActionKind::VaultWithdraw, "vault_withdraw"),
            (ValueActionKind::X402Payment, "x402_payment"),
            (ValueActionKind::MppCharge, "mpp_charge"),
            (ValueActionKind::ContractInvoke, "contract_invoke"),
        ];
        for (kind, wire) in cases {
            let s = serde_json::to_string(&kind).unwrap();
            assert_eq!(s, format!("\"{wire}\""), "ValueActionKind wire form");
            let back: ValueActionKind = serde_json::from_str(&s).unwrap();
            assert_eq!(back, kind, "ValueActionKind round-trip");
        }
    }

    #[test]
    fn value_action_kind_from_action_kind_exhaustive_mapping() {
        use crate::policy::v1::value::ActionKind;
        // Every current ActionKind maps to its audit-wire mirror. The From impl
        // is exhaustive; if a new ActionKind variant is added, this array (and
        // the impl) must grow.
        let cases = [
            (ActionKind::Payment, ValueActionKind::Payment),
            (
                ActionKind::PathPaymentReceive,
                ValueActionKind::PathPaymentReceive,
            ),
            (
                ActionKind::AccountCreation,
                ValueActionKind::AccountCreation,
            ),
            (ActionKind::Claim, ValueActionKind::Claim),
            (ActionKind::Trustline, ValueActionKind::Trustline),
            (ActionKind::DexTrade, ValueActionKind::DexTrade),
            (ActionKind::Lend, ValueActionKind::Lend),
            (ActionKind::LendWithdraw, ValueActionKind::LendWithdraw),
            (ActionKind::VaultDeposit, ValueActionKind::VaultDeposit),
            (ActionKind::VaultWithdraw, ValueActionKind::VaultWithdraw),
            (ActionKind::X402Payment, ValueActionKind::X402Payment),
            (ActionKind::MppCharge, ValueActionKind::MppCharge),
            (ActionKind::ContractInvoke, ValueActionKind::ContractInvoke),
        ];
        for (src, expected) in cases {
            let got = ValueActionKind::from(src);
            assert_eq!(got, expected, "ActionKind {src:?} must map to {expected:?}");
        }
    }

    #[test]
    fn value_leg_record_from_value_leg_redacts_destination_and_strings_amount() {
        use crate::policy::v1::value::{ActionKind, ValueLeg};
        let full_dest = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
        let leg = ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(9_223_372_036_854_775_808), // i64::MAX + 1
            asset: Some("native".to_owned()),
            destination: Some(full_dest.to_owned()),
        };
        let record = ValueLegRecord::from(&leg);
        assert_eq!(record.action, ValueActionKind::Payment);
        assert_eq!(record.amount, Some(9_223_372_036_854_775_808));
        let dest = record.destination_redacted.as_deref().unwrap();
        assert!(
            dest.starts_with("GBPXX") && dest.ends_with("MWIVL") && dest.contains("..."),
            "destination must be first-5-last-5 redacted: {dest}"
        );
        assert!(
            !record
                .destination_redacted
                .as_deref()
                .unwrap()
                .contains(full_dest),
            "the full destination strkey must never appear in the record"
        );
        let s = serde_json::to_string(&record).unwrap();
        assert!(
            !s.contains(full_dest),
            "serialized leg must not contain the full destination strkey: {s}"
        );
        assert!(
            s.contains("\"9223372036854775808\""),
            "amount must serialize as a decimal string beyond i64 range: {s}"
        );
    }

    /// The G account of the key `[1; 32]` and its M addresses with IDs zero
    /// and `u64::MAX`, each with the SHA-256 of its UTF-8 bytes from an
    /// independent calculation.
    const PAYMENT_DESTINATIONS: [(&str, &str); 3] = [
        (
            "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H",
            "85a9f00609ab4eb40a277132a2a1d8b0195f9242e6d304b837f9542010feba7a",
        ),
        (
            "MAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAAAAAAAAAAAABAXI",
            "6c1fbca75b9ef827bf5c2cfa0463c0872bab256271e4c33b78d3969f1dad7a45",
        ),
        (
            "MAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQD7777777777776QNE",
            "0a74e8528a9ef1ef73cafc13768bb9870a88e8ce6e2846be7a33a84e94a19c56",
        ),
    ];

    fn payment_leg(destination: Option<&str>) -> crate::policy::v1::value::ValueLeg {
        crate::policy::v1::value::ValueLeg {
            kind: crate::policy::v1::value::ActionKind::Payment,
            amount: Some(9_223_372_036_854_775_808),
            asset: Some("USDC:GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA".to_owned()),
            destination: destination.map(str::to_owned),
        }
    }

    #[test]
    fn payment_leg_hashes_match_independent_sha256_and_differ_by_id() {
        let mut hashes = std::collections::BTreeSet::new();
        for (destination, expected) in PAYMENT_DESTINATIONS {
            let record = ValueLegRecord::from_payment_leg(&payment_leg(Some(destination))).unwrap();
            assert_eq!(
                record.destination_sha256.as_deref(),
                Some(expected),
                "{destination}"
            );
            assert_eq!(
                record.destination_redacted,
                Some(crate::observability::redact_strkey_first5_last5(
                    destination
                ))
            );
            hashes.insert(expected);
        }
        assert_eq!(hashes.len(), 3, "an ID-only change changes the hash");
    }

    #[test]
    fn payment_leg_records_keep_the_legs_action_amount_and_asset() {
        use crate::policy::v1::value::ActionKind;
        let (destination, _) = PAYMENT_DESTINATIONS[2];
        for kind in [ActionKind::Payment, ActionKind::AccountCreation] {
            let leg = crate::policy::v1::value::ValueLeg {
                kind,
                ..payment_leg(Some(destination))
            };
            let record = ValueLegRecord::from_payment_leg(&leg).unwrap();
            assert_eq!(record.action, ValueActionKind::from(kind));
            assert_eq!(record.amount, Some(9_223_372_036_854_775_808));
            assert_eq!(
                record.asset.as_deref(),
                Some("USDC:GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA")
            );
        }
    }

    #[test]
    fn payment_leg_serialization_holds_no_complete_destination() {
        for (destination, expected) in PAYMENT_DESTINATIONS {
            let record = ValueLegRecord::from_payment_leg(&payment_leg(Some(destination))).unwrap();
            let wire = serde_json::to_string(&record).unwrap();
            assert!(!wire.contains(destination), "{wire}");
            assert!(
                wire.contains(&format!("\"destination_sha256\":\"{expected}\"")),
                "{wire}"
            );
            let reread: ValueLegRecord = serde_json::from_str(&wire).unwrap();
            assert_eq!(reread, record);
        }
    }

    #[test]
    fn payment_leg_records_refuse_a_missing_or_non_payment_destination() {
        let (g, _) = PAYMENT_DESTINATIONS[0];
        let corrupted = format!("{}A", &g[..55]);
        let contract = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let lowercase = contract.to_lowercase();
        let w = format!(
            "{}",
            stellar_strkey::MuxedContract {
                contract_id: [0; 32],
                id: 7
            }
        );
        for destination in [
            None,
            Some(lowercase.as_str()),
            Some(w.as_str()),
            Some(corrupted.as_str()),
            Some("example.com"),
        ] {
            let err = ValueLegRecord::from_payment_leg(&payment_leg(destination)).unwrap_err();
            assert_eq!(err.code(), "validation.address_invalid", "{destination:?}");
        }
    }

    /// A contract payment leg records the redacted C and the SHA-256 of the
    /// full C, which never appears in the audit form.
    #[test]
    fn contract_payment_leg_hashes_match_independent_sha256() {
        let mut hashes = std::collections::BTreeSet::new();
        for (contract, expected) in [
            (
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "f36ca94889cb4ccf6e7e78cd299d1524e85f2c86efa8e2998babd83afa8faf7a",
            ),
            (
                "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ",
                "141bc40836f98ac606b04502c74283d06d6b427ed329bac4686a38b6d5c108d8",
            ),
        ] {
            let leg = payment_leg(Some(contract));
            let record = ValueLegRecord::from_payment_leg(&leg).unwrap();
            assert_eq!(
                record.destination_sha256.as_deref(),
                Some(expected),
                "C hash"
            );
            assert_eq!(
                record.destination_redacted,
                Some(crate::observability::redact_strkey_first5_last5(contract))
            );
            assert_eq!(record.action, ValueActionKind::Payment);
            let wire = serde_json::to_string(&record).unwrap();
            assert!(!wire.contains(contract), "{wire}");
            assert_eq!(ValueLegRecord::from(&leg).destination_sha256, None);
            hashes.insert(expected);
        }
        assert_eq!(hashes.len(), 2, "another C changes the hash");
    }

    /// A row without the field reads as `None` and writes the same bytes.
    /// The generic conversion records no hash, also for a payment leg.
    #[test]
    fn rows_without_a_destination_hash_keep_their_wire_bytes() {
        let historical = r#"{"action":"payment","amount":"10","asset":"native","destination_redacted":"GAAQC...QDZ7H"}"#;
        let record: ValueLegRecord = serde_json::from_str(historical).unwrap();
        assert_eq!(record.destination_sha256, None);
        assert_eq!(serde_json::to_string(&record).unwrap(), historical);
        let (destination, _) = PAYMENT_DESTINATIONS[2];
        let generic = ValueLegRecord::from(&payment_leg(Some(destination)));
        assert_eq!(generic.destination_sha256, None);
        let x402 = crate::policy::v1::value::ValueLeg {
            kind: crate::policy::v1::value::ActionKind::X402Payment,
            amount: Some(10),
            asset: Some("native".to_owned()),
            destination: Some(
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            ),
        };
        assert_eq!(
            serde_json::to_string(&ValueLegRecord::from(&x402)).unwrap(),
            r#"{"action":"x402_payment","amount":"10","asset":"native","destination_redacted":"CAAAA...AD2KM"}"#
        );
    }

    #[test]
    fn counterparty_supplied_strings_are_bounded_in_records() {
        use crate::policy::v1::value::{ActionKind, ValueLeg};
        let oversized = "A".repeat(RECORDED_STR_MAX * 64);
        let leg = ValueLeg {
            kind: ActionKind::X402Payment,
            amount: Some(1),
            asset: Some(oversized.clone()),
            destination: None,
        };
        let record = ValueLegRecord::from(&leg);
        assert_eq!(
            record.asset.as_deref().map(|a| a.chars().count()),
            Some(RECORDED_STR_MAX),
            "a counterparty-supplied asset string must be bounded at conversion"
        );
        // A within-bound asset passes through unchanged.
        let short_leg = ValueLeg {
            kind: ActionKind::X402Payment,
            amount: Some(1),
            asset: Some("native".to_owned()),
            destination: None,
        };
        assert_eq!(
            ValueLegRecord::from(&short_leg).asset.as_deref(),
            Some("native")
        );
        // Truncation is char-boundary safe for multi-byte input.
        let multibyte = "\u{00e9}".repeat(RECORDED_STR_MAX + 7);
        assert_eq!(
            bound_recorded_str(&multibyte).chars().count(),
            RECORDED_STR_MAX
        );
    }

    /// Records keep the M. The audit form of a payment leg identifies the
    /// full M0 and M17 destination by its SHA-256 and never records it in
    /// clear text, a submission receipt carries the full M0 and M17
    /// destination, the redacted form stays on every leg, and G, C and W legs
    /// and legacy records keep their bytes.
    #[test]
    fn muxed_original_address_records() {
        use crate::policy::v1::value::{ActionKind, ValueLeg};
        use crate::profile::receipt::{BeginSubmissionOutcome, ReceiptStore};
        use sha2::Digest as _;
        let key = [0xAD; 32];
        let m = |id: u64| {
            format!(
                "{}",
                stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
            )
        };
        let leg_to = |destination: &str| ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(5),
            asset: Some("native".to_owned()),
            destination: Some(destination.to_owned()),
        };
        let record = |destination: &str| ValueLegRecord::from(&leg_to(destination));
        let g = format!("{}", stellar_strkey::ed25519::PublicKey(key));
        let sha = |text: &str| crate::hex::encode(&sha2::Sha256::digest(text.as_bytes()));
        for id in [0, 17] {
            let leg = ValueLegRecord::from_payment_leg(&leg_to(&m(id))).unwrap();
            assert_eq!(leg.destination_sha256, Some(sha(&m(id))), "M{id}");
            assert_ne!(leg.destination_sha256, Some(sha(&g)), "M{id}");
            assert_ne!(leg.destination_sha256, Some(sha(&m(id + 1))), "M{id}");
            let redacted = leg.destination_redacted.as_deref().unwrap();
            assert!(redacted.contains("...") && redacted != m(id), "{redacted}");
            let wire = serde_json::to_string(&leg).unwrap();
            assert!(!wire.contains(&m(id)), "{wire}");
            let back: ValueLegRecord = serde_json::from_str(&wire).unwrap();
            assert_eq!(back, leg);
        }
        let c = format!("{}", stellar_strkey::Contract(key));
        let w = format!(
            "{}",
            stellar_strkey::MuxedContract {
                contract_id: key,
                id: 17
            }
        );
        for plain in [&g, &c, &w] {
            let leg = record(plain);
            assert_eq!(leg.destination_sha256, None, "{plain}");
            let legacy = format!(
                "{{\"action\":\"payment\",\"amount\":\"5\",\"asset\":\"native\",\
                 \"destination_redacted\":\"{}\"}}",
                crate::observability::redact_strkey_first5_last5(plain)
            );
            assert_eq!(serde_json::to_string(&leg).unwrap(), legacy, "{plain}");
            let back: ValueLegRecord = serde_json::from_str(&legacy).unwrap();
            assert_eq!(back, leg);
        }

        let dir = tempfile::TempDir::new().unwrap();
        let store = ReceiptStore::open_at(dir.path(), "records").unwrap();
        let hash = |byte: u8| format!("{byte:02x}").repeat(32);
        for (byte, destination) in [(1, Some(m(17))), (2, Some(m(0))), (3, None)] {
            let outcome = store
                .begin_submission_to(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    &hash(byte),
                    &hash(byte + 16),
                    &g,
                    i64::from(byte),
                    0,
                    7,
                    None,
                    None,
                    &destination
                        .clone()
                        .map(crate::profile::receipt::PaymentDestinations::Single)
                        .unwrap_or_default(),
                    false,
                )
                .unwrap();
            assert!(matches!(outcome, BeginSubmissionOutcome::Recorded));
            let receipt = store.get(&hash(byte)).unwrap().unwrap();
            assert_eq!(
                receipt.destinations,
                destination
                    .clone()
                    .map(crate::profile::receipt::PaymentDestinations::Single)
                    .unwrap_or_default()
            );
            let wire = serde_json::to_string(&receipt).unwrap();
            assert_eq!(wire.contains("\"destination\""), destination.is_some());
            let mut legacy: serde_json::Value = serde_json::from_str(&wire).unwrap();
            legacy.as_object_mut().unwrap().remove("destination");
            let reread: crate::profile::receipt::SubmissionReceipt =
                serde_json::from_value(legacy.clone()).unwrap();
            assert_eq!(
                reread.destinations,
                crate::profile::receipt::PaymentDestinations::None
            );
            assert_eq!(serde_json::to_value(&reread).unwrap(), legacy);
        }
    }

    mod witness_tests {
        #![allow(clippy::unwrap_used, reason = "test assertions")]
        use super::super::*;

        #[test]
        fn pending_without_witness_serializes_unchanged() {
            let event = EventKind::ValueActionPending {
                witness: None,
                approval_nonce: None,
                legs: vec![],
                transaction_hash_redacted: "hash".into(),
                source_redacted: "source".into(),
                sequence: 7,
                policy_digest: None,
                rule_index: None,
            };
            assert_eq!(
                serde_json::to_string(&event).unwrap(),
                concat!(
                    "{\"kind\":\"value_action_pending\",\"legs\":[],",
                    "\"transaction_hash_redacted\":\"hash\",",
                    "\"source_redacted\":\"source\",\"sequence\":7}"
                )
            );
        }

        #[test]
        fn submitted_without_witness_serializes_unchanged() {
            let event = EventKind::ValueActionSubmitted {
                witness: None,
                approval_nonce: None,
                legs: vec![],
                opaque_reason: None,
                transaction_hash_redacted: "hash".into(),
                ledger: 7,
            };
            assert_eq!(
                serde_json::to_string(&event).unwrap(),
                concat!(
                    "{\"kind\":\"value_action_submitted\",\"legs\":[],",
                    "\"transaction_hash_redacted\":\"hash\",\"ledger\":7}"
                )
            );
        }

        #[test]
        fn x402_without_witness_serializes_unchanged() {
            let event = EventKind::X402PaymentAuthorized {
                witness: None,
                signature_expiration_ledger: None,
                legs: vec![],
                network: "stellar:testnet".into(),
                scheme: "exact".into(),
                policy_digest: None,
                policy_sequence: None,
                rule_index: None,
                evaluated_at_ms: None,
            };
            assert_eq!(
                serde_json::to_string(&event).unwrap(),
                concat!(
                    "{\"kind\":\"x402_payment_authorized\",\"legs\":[],",
                    "\"network\":\"stellar:testnet\",\"scheme\":\"exact\"}"
                )
            );
        }
        #[test]
        fn x402_with_the_expiration_ledger_round_trips() {
            let event = EventKind::X402PaymentAuthorized {
                witness: None,
                signature_expiration_ledger: Some(1_060),
                legs: vec![],
                network: "stellar:mainnet".into(),
                scheme: "exact".into(),
                policy_digest: None,
                policy_sequence: None,
                rule_index: None,
                evaluated_at_ms: None,
            };
            let text = serde_json::to_string(&event).unwrap();
            assert_eq!(
                text,
                concat!(
                    "{\"kind\":\"x402_payment_authorized\",",
                    "\"signature_expiration_ledger\":1060,\"legs\":[],",
                    "\"network\":\"stellar:mainnet\",\"scheme\":\"exact\"}"
                )
            );
            let decoded: EventKind = serde_json::from_str(&text).unwrap();
            assert_eq!(decoded, event);
            let without: EventKind = serde_json::from_str(concat!(
                "{\"kind\":\"x402_payment_authorized\",\"legs\":[],",
                "\"network\":\"stellar:mainnet\",\"scheme\":\"exact\"}"
            ))
            .unwrap();
            let EventKind::X402PaymentAuthorized {
                signature_expiration_ledger,
                ..
            } = without
            else {
                panic!("wrong event kind");
            };
            assert_eq!(signature_expiration_ledger, None);
        }
        #[test]
        fn pending_submitted_and_x402_with_witness_round_trip() {
            let witness = CrossCheckRecord {
                provider: "https://oracle.example".into(),
                ledger: 123,
                inputs_digest: "ab".repeat(32),
                kinds: vec![crate::cross_check::WitnessEntry::SourceAccount],
            };
            let soroban = CrossCheckRecord {
                kinds: vec![crate::cross_check::WitnessEntry::SorobanSimulation],
                ..witness.clone()
            };
            let x402 = EventKind::X402PaymentAuthorized {
                witness: Some(soroban.clone()),
                signature_expiration_ledger: None,
                legs: vec![],
                network: "stellar:testnet".into(),
                scheme: "exact".into(),
                policy_digest: None,
                policy_sequence: None,
                rule_index: None,
                evaluated_at_ms: None,
            };
            let json = serde_json::to_value(&x402).unwrap();
            assert_eq!(
                json["witness"]["kinds"],
                serde_json::json!(["soroban_simulation"])
            );
            let decoded: EventKind = serde_json::from_value(json.clone()).unwrap();
            assert_eq!(serde_json::to_value(decoded).unwrap(), json);
            let events = [
                EventKind::ValueActionPending {
                    witness: Some(witness.clone()),
                    approval_nonce: None,
                    legs: vec![],
                    transaction_hash_redacted: "hash".into(),
                    source_redacted: "source".into(),
                    sequence: 7,
                    policy_digest: None,
                    rule_index: None,
                },
                EventKind::ValueActionSubmitted {
                    witness: Some(witness.clone()),
                    approval_nonce: None,
                    legs: vec![],
                    opaque_reason: None,
                    transaction_hash_redacted: "hash".into(),
                    ledger: 7,
                },
                EventKind::X402PaymentAuthorized {
                    witness: Some(witness.clone()),
                    signature_expiration_ledger: None,
                    legs: vec![],
                    network: "stellar:testnet".into(),
                    scheme: "exact".into(),
                    policy_digest: None,
                    policy_sequence: None,
                    rule_index: None,
                    evaluated_at_ms: None,
                },
            ];
            for event in events {
                let json = serde_json::to_value(&event).unwrap();
                assert_eq!(json["witness"], serde_json::to_value(&witness).unwrap());
                let decoded: EventKind = serde_json::from_value(json.clone()).unwrap();
                assert_eq!(serde_json::to_value(decoded).unwrap(), json);
            }
        }
    }
    #[test]
    fn reset_record_golden_carries_decimal_string_totals() {
        let record = WipedAccrualRecord {
            previous: PreviousState::Verified,
            entry_count: 3,
            buckets: vec![WipedBucket {
                scope_specificity: 2,
                bucket: "native".to_owned(),
                window_secs: 86_400,
                confirmed_count: 2,
                confirmed_total: i128::MIN,
                pending_count: 1,
                pending_total: i128::MAX,
            }],
            truncated: false,
            generation_before: Some(4),
            generation_after: 5,
            retained_authorizations: 0,
        };
        let golden = "{\"previous\":\"verified\",\"entry_count\":3,\"buckets\":[{\
            \"scope_specificity\":2,\"bucket\":\"native\",\"window_secs\":86400,\
            \"confirmed_count\":2,\
            \"confirmed_total\":\"-170141183460469231731687303715884105728\",\
            \"pending_count\":1,\
            \"pending_total\":\"170141183460469231731687303715884105727\"}],\
            \"truncated\":false,\"generation_before\":4,\"generation_after\":5";
        let expected = format!("{golden}}}");
        let json = serde_json::to_string(&record).unwrap();
        assert_eq!(json, expected);
        assert_eq!(
            serde_json::from_str::<WipedAccrualRecord>(&json).unwrap(),
            record
        );
        let retained = WipedAccrualRecord {
            retained_authorizations: 3,
            ..record
        };
        let expected = format!("{golden},\"retained_authorizations\":3}}");
        let json = serde_json::to_string(&retained).unwrap();
        assert_eq!(json, expected);
        assert_eq!(
            serde_json::from_str::<WipedAccrualRecord>(&json).unwrap(),
            retained
        );
    }

    #[test]
    fn reset_record_golden_states() {
        for (previous, name) in [
            (PreviousState::Verified, "verified"),
            (PreviousState::Missing, "missing"),
            (PreviousState::Unverifiable, "unverifiable"),
        ] {
            let record = WipedAccrualRecord {
                previous,
                entry_count: 0,
                buckets: vec![],
                truncated: false,
                generation_before: None,
                generation_after: 1,
                retained_authorizations: 0,
            };
            let expected = format!(
                "{{\"previous\":\"{name}\",\"entry_count\":0,\"buckets\":[],\"truncated\":false,\
                 \"generation_before\":null,\"generation_after\":1}}"
            );
            let json = serde_json::to_string(&record).unwrap();
            assert_eq!(json, expected);
            assert_eq!(
                serde_json::from_str::<WipedAccrualRecord>(&json).unwrap(),
                record
            );
        }
    }

    /// A discarding MPP reset row keeps its serialized bytes; a carrying row
    /// adds the carried generation and, only when set, the stale flag.
    #[test]
    fn mpp_reset_row_carry_fields_are_additive() {
        let golden =
            r#"{"kind":"mpp_state_reset","profile":"alice","discarded_generation":4,"reason":"r"}"#;
        let row: EventKind = serde_json::from_str(golden).unwrap();
        assert!(matches!(
            &row,
            EventKind::MppStateReset {
                carried_generation: None,
                stale_carry: false,
                ..
            }
        ));
        assert_eq!(serde_json::to_string(&row).unwrap(), golden);

        for (stale_carry, expected) in [
            (
                false,
                r#"{"kind":"mpp_state_reset","profile":"alice","discarded_generation":4,"carried_generation":3,"reason":"r"}"#,
            ),
            (
                true,
                r#"{"kind":"mpp_state_reset","profile":"alice","discarded_generation":4,"carried_generation":1,"stale_carry":true,"reason":"r"}"#,
            ),
        ] {
            let row = EventKind::MppStateReset {
                profile: "alice".to_owned(),
                discarded_generation: Some(4),
                carried_generation: Some(if stale_carry { 1 } else { 3 }),
                stale_carry,
                reason: "r".to_owned(),
            };
            let json = serde_json::to_string(&row).unwrap();
            assert_eq!(json, expected);
            assert_eq!(serde_json::from_str::<EventKind>(&json).unwrap(), row);
        }
    }

    #[test]
    fn reset_row_without_wiped_keeps_golden_bytes() {
        let golden = r#"{"kind":"policy_window_state_reset","profile":"alice","reason":"repair"}"#;
        let row: EventKind = serde_json::from_str(golden).unwrap();
        assert_eq!(serde_json::to_string(&row).unwrap(), golden);
    }

    /// The accounting-expiry event carries its fixed code and unknown chain
    /// outcome under its own wire kind.
    #[test]
    fn accounting_expired_row_has_its_own_kind() {
        let golden = concat!(
            r#"{"kind":"submission_accounting_expired","decision_id":"ab","generation":4,"#,
            r#""transaction_hash_redacted":"abcd...wxyz","observed_at_ms":10,"#,
            r#""accounting_until_ms":9,"code":"submission.accounting_expired","#,
            r#""chain_outcome":"unknown"}"#
        );
        let row: EventKind = serde_json::from_str(golden).unwrap();
        assert!(matches!(
            &row,
            EventKind::SubmissionAccountingExpired { generation: 4, .. }
        ));
        assert_eq!(serde_json::to_string(&row).unwrap(), golden);
    }

    /// A cleared row without evidence keeps its serialized bytes, and one with
    /// evidence carries the wire code.
    #[test]
    fn cleared_row_evidence_is_additive() {
        let golden = concat!(
            r#"{"kind":"submission_receipt_cleared","transaction_hash_redacted":"abcd...wxyz","#,
            r#""cleared_from":"pending","reservation_released":true}"#
        );
        let row: EventKind = serde_json::from_str(golden).unwrap();
        assert!(matches!(
            &row,
            EventKind::SubmissionReceiptCleared { evidence: None, .. }
        ));
        assert_eq!(serde_json::to_string(&row).unwrap(), golden);

        let with_evidence = EventKind::SubmissionReceiptCleared {
            transaction_hash_redacted: "abcd...wxyz".to_owned(),
            cleared_from: "ambiguous".to_owned(),
            reservation_released: true,
            unbounded_exposure: false,
            evidence: Some("submission.time_bound_passed".to_owned()),
        };
        let json = serde_json::to_string(&with_evidence).unwrap();
        assert!(
            json.ends_with(r#""evidence":"submission.time_bound_passed"}"#),
            "{json}"
        );
        assert_eq!(
            serde_json::from_str::<EventKind>(&json).unwrap(),
            with_evidence
        );
    }

    #[test]
    fn wasm_hash_pin_parse_reports_character_count_for_non_ascii_length() {
        let sixty_three_chars = format!("{}é", "a".repeat(62));
        assert_eq!(sixty_three_chars.chars().count(), 63);
        assert_eq!(sixty_three_chars.len(), 64);
        let err = WasmHashPin::parse(&sixty_three_chars).unwrap_err();
        assert_eq!(err, WasmHashPinParseError::InvalidLength { actual: 63 });
        assert_eq!(
            err.to_string(),
            "a Wasm hash pin is 64 lowercase hex characters, got 63 characters"
        );

        let short_non_ascii = "é".repeat(5);
        assert_eq!(short_non_ascii.chars().count(), 5);
        assert_eq!(short_non_ascii.len(), 10);
        assert_eq!(
            WasmHashPin::parse(&short_non_ascii),
            Err(WasmHashPinParseError::InvalidLength { actual: 5 })
        );

        let sixty_four_chars = format!("{}é", "a".repeat(63));
        assert_eq!(sixty_four_chars.chars().count(), 64);
        assert_eq!(sixty_four_chars.len(), 65);
        assert_eq!(
            WasmHashPin::parse(&sixty_four_chars),
            Err(WasmHashPinParseError::InvalidChar { offset: 63 })
        );

        assert_eq!(
            WasmHashPin::try_from(&[0u8; 31][..]),
            Err(WasmHashPinParseError::InvalidLength { actual: 62 })
        );
    }
}
