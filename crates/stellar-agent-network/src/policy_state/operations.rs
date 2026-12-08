//! The operation record an optional business id names.
//!
//! A retained value call has one authenticated operation record per retained
//! business id, kept in the window file beside the authorizations it links.
//! The record carries the call's identity, its intent slot, its state, its
//! attempts, their exposure and recovery evidence, its result and its
//! clocks. No separate file or lock exists: every step takes the window lock
//! once and commits one generation. Standard-testnet calls without a business
//! id run through the same engine in process-local [`EphemeralOperations`].
//!
//! # Identity and replay
//!
//! A business id holds 1 to 64 printable ASCII bytes and is unique within the
//! profile's retained set of records and tombstones. Opening an id compares
//! only the intent slot's kind and its `intent_digest`; the store never
//! computes a digest. A business id becomes reusable once its tombstone is
//! removed. Standard-testnet calls without an id open a fresh [`OperationId`].
//!
//! # States and edges
//!
//! [`OperationState`] has twelve states. One edge check holds the whole
//! table; every other edge refuses with `internal.unexpected_state`. The
//! terminal states are `Succeeded`, `Failed`, `NotSent`, `PayloadReleased`,
//! `Expired` and `Cancelled`; `NotIncluded` stays resumable.
//!
//! # Release rows and floors
//!
//! Each linked authorization carries a release row once its native
//! reservation is released. A record, or an authorization it links, is
//! compacted or pruned only after every linked authorization has a release
//! row and no unresolved mainnet classic pair remains. Removing an
//! authorization whose release row has a ledger or close-time bound raises
//! the window's admissible floors in the same commit; an `Always` bound
//! raises nothing. Floors never decrease; a window reset keeps both, raised
//! by the release bounds of any removed records.
//!
//! # Retention
//!
//! A terminal record keeps its full form for seven days, and at most 256
//! such records stay; the oldest eligible records compact first into
//! tombstones. A tombstone stays 30 days, and at most 1,024 stay; the oldest
//! goes first. A protected record exceeds the terminal cap and never refuses
//! an `open`.
//!
//! # Audit
//!
//! Every creation, transition and exposure appends an `operation_transition`
//! row, and every commit that adds evidence rows or first records a sequence
//! release appends one `operation_evidence` row. The row is appended before
//! the window write; an append failure commits nothing. Each try draws a
//! fresh commit identifier from the operating system's random source.

use rand_core::{OsRng, RngCore as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use stellar_agent_core::audit_log::schema::{EvidenceKind, OperationEvidenceRow};
use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision};
use stellar_agent_core::policy::pin::{self, PinScope};
use stellar_agent_core::policy::state_lock::WindowStoreLock;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::receipt::{
    AttemptRef, CheckedReceiptProjection, PaymentDestinations, ReceiptStatus, SequenceReleases,
};
use stellar_agent_core::profile::schema::Profile;

use super::WindowStoreError;
use super::ledger::{
    AuthorizationState, ConsumptionBinding, DomainBinding, MintAuthority, MintOptions, MintRequest,
    MintedRecord, WireAuthorization,
};
use super::notices::{CommittedBatch, CommittedTransition};
use super::recovery::{CheckedRecoveryDecision, DecidedTransition};
use super::recovery_run::{RawRecoveryRun, RecoveryRunSnapshot};
use super::store::{
    ChainScope, ChainTransition, PersistedWindowStore, WireFile, generation_entry_ref, now_ms,
    prune_stale,
};
use crate::mainnet::MainnetPrecondition;
use crate::mainnet::types::{AuthorizationId, hex32};

mod ephemeral;
mod projection;
pub(super) mod provenance;
pub use ephemeral::EphemeralOperations;
pub use projection::{
    ApprovalLink, AttemptProjection, HoldProjection, OperationProjection, StatusSelectors,
    StatusTarget, TransitionProjection,
};
pub use provenance::OperationProvenance;
pub(super) use provenance::{check_records_profile, check_scope, has_explicit_provenance};

// ─────────────────────────────────────────────────────────────────────────────
// Limits
// ─────────────────────────────────────────────────────────────────────────────

/// The longest business id, in bytes. A longer id refuses with
/// `validation.business_id_invalid`.
pub const BUSINESS_ID_MAX: usize = 64;

/// The most operations one profile keeps in `Prepared` or `AwaitingApproval`.
/// A further new record refuses with `operation.capacity`, detail
/// `waiting_operations`.
pub const MAX_WAITING_OPERATIONS: usize = 16;

/// The longest envelope a record or an attempt stores, in base64 bytes. A
/// longer envelope refuses with `operation.capacity`, detail
/// `envelope_size`.
pub const ENVELOPE_XDR_MAX: usize = 8_192;

/// The largest serialized intent slot of a new record, in bytes, with its
/// digest and wrappers. A larger slot refuses with `operation.capacity`,
/// detail `intent_size`.
pub const INTENT_SLOT_MAX: usize = 1_377;

/// M: the serialized operation allowance, including eight bounded run objects.
/// A larger new record refuses with `operation.capacity`, detail `record_size`.
pub const RECORD_MAX: usize = 192_685;

/// T: the committed image size at which a new record refuses with
/// `operation.capacity`, detail `file_size`. It is 4 MiB less the headroom
/// of sixteen records of size M, rounded up to 64 KiB.
pub const FILE_THRESHOLD: usize = 1_048_576;

/// The most attempts one operation makes. A further `begin_attempt` refuses
/// with `operation.attempt_limit`.
pub const MAX_ATTEMPTS: usize = 8;

/// The most evidence rows one attempt keeps. A further row evicts the row
/// with the lowest observed ledger.
pub const MAX_EVIDENCE_ROWS: usize = 8;

/// The most history entries one record keeps: the initial transition and
/// the latest 31.
pub const HISTORY_MAX: usize = 32;

/// The most transition and exposure commit identifiers one record keeps. The
/// state machine admits no more; a further append refuses with
/// `internal.unexpected_state`.
pub const COMMIT_IDS_MAX: usize = 36;

/// How long a terminal record keeps its full form, in milliseconds.
pub const TERMINAL_RETENTION_MS: u64 = 7 * 86_400_000;

/// The most terminal records kept in full form; protected records may exceed
/// it.
pub const TERMINAL_RECORDS_MAX: usize = 256;

/// How long a tombstone stays after its record closed, in milliseconds.
pub const TOMBSTONE_RETENTION_MS: u64 = 30 * 86_400_000;

/// The most tombstones kept; the oldest goes first.
pub const TOMBSTONES_MAX: usize = 1_024;

/// The serialized bound of an endpoint `status` or `tx_hash` text.
const ENDPOINT_TEXT_MAX: usize = 256;

/// The serialized bound of a history entry's evidence text.
const HISTORY_EVIDENCE_MAX: usize = 128;

/// The serialized bound of a recovery diagnostic.
const DIAGNOSTIC_MAX: usize = 256;

/// The longest agreed result XDR kept as text, in base64 bytes.
pub(crate) const RESULT_XDR_MAX: usize = 2_048;

/// The serialized allowance of a prepared decision.
const PREPARED_DECISION_MAX: usize = 1_024;

/// The serialized allowance of a record's hold references.
const HOLDS_MAX: usize = 4_096;

/// The longest approval nonce an authority snapshot keeps, in bytes.
pub(super) const APPROVAL_NONCE_MAX: usize = 128;

/// The longest error code or profile name a record keeps, in bytes.
const NAME_MAX: usize = 64;

/// The longest receipt reference an exposure keeps, in bytes: a prefix and
/// 64 hex characters.
const RECEIPT_REFERENCE_MAX: usize = 78;

/// The longest request identifier an attempt keeps, in bytes.
const REQUEST_ID_MAX: usize = 64;

/// The longest recovery outcome class name, in bytes.
const RECOVERY_OUTCOME_MAX: usize = 32;

/// The most commit identifiers a waiting record holds: its creation and its
/// approval request. Adoption adds the third, so an expiry sweep adopts
/// without a refusal path.
const WAITING_COMMIT_IDS_MAX: usize = 2;

/// The `invalidation` text of an authorization retired for a remint.
const RETIRED_REASON: &str = "retired for a remint";

/// The `invalidation` text of an unused authorization released by its
/// operation's end.
const RELEASED_REASON: &str = "released by its operation's end";

// ─────────────────────────────────────────────────────────────────────────────
// Identifiers
// ─────────────────────────────────────────────────────────────────────────────

fn random_16() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn decode_hex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

macro_rules! hex16_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 16]);

        impl $name {
            /// A fresh identifier from the operating system's random source.
            #[must_use]
            pub fn random() -> Self {
                Self(random_16())
            }

            /// The identifier with these bytes.
            #[must_use]
            pub fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// The identifier's bytes.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            /// The identifier as 32 lowercase hex characters, its stored form.
            #[must_use]
            pub fn to_hex(&self) -> String {
                stellar_agent_core::hex::encode(&self.0)
            }

            /// Parses the stored form: exactly 32 lowercase hex characters.
            #[must_use]
            pub fn from_hex(text: &str) -> Option<Self> {
                decode_hex16(text).map(Self)
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let text = String::deserialize(d)?;
                Self::from_hex(&text).ok_or_else(|| {
                    serde::de::Error::custom("expected 32 lowercase hex characters")
                })
            }
        }
    };
}

hex16_id!(
    /// The identity of one operation record: 16 random bytes.
    OperationId
);

hex16_id!(
    /// The identity of one commit that touched an operation record: 16 random
    /// bytes drawn for each try.
    CommitId
);

/// The caller's identity for one value call: 1 to 64 bytes, each a printable
/// ASCII byte from `!` to `~`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct BusinessId(String);

impl BusinessId {
    /// Parses a business id.
    ///
    /// # Errors
    ///
    /// `validation.business_id_required` for an empty value, and
    /// `validation.business_id_invalid` for a value longer than
    /// [`BUSINESS_ID_MAX`] bytes or holding a byte outside 0x21 to 0x7E.
    pub fn parse(value: &str) -> Result<Self, stellar_agent_core::error::WalletError> {
        use stellar_agent_core::error::ValidationError;
        if value.is_empty() {
            return Err(ValidationError::BusinessIdRequired.into());
        }
        if value.len() > BUSINESS_ID_MAX || !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(ValidationError::BusinessIdInvalid.into());
        }
        Ok(Self(value.to_owned()))
    }

    /// The id's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for BusinessId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).map_err(|_| serde::de::Error::custom("not a valid business id"))
    }
}

/// The link from an authorization to the operation attempt it was minted
/// for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationLink {
    /// The operation the authorization serves.
    pub operation_id: OperationId,
    /// The attempt the authorization serves, starting at 1.
    pub attempt_index: u32,
}

// ─────────────────────────────────────────────────────────────────────────────
// Record vocabulary
// ─────────────────────────────────────────────────────────────────────────────

/// Where an operation is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    /// Opened; no authority yet.
    Prepared,
    /// Waiting for an operator approval.
    AwaitingApproval,
    /// An authority stands; no attempt is in progress.
    Authorized,
    /// An attempt is open and may sign.
    Sending,
    /// The attempt provably never left.
    NotSent,
    /// The attempt left or may have left; its outcome is unknown.
    SentOutcomeUnknown,
    /// The signed x402 payload was returned to its caller.
    PayloadReleased,
    /// The transaction succeeded.
    Succeeded,
    /// The transaction failed on chain.
    Failed,
    /// Evidence shows the attempt was not included; a successor may follow.
    NotIncluded,
    /// The operation's window ended.
    Expired,
    /// An operator cleared the unknown outcome with evidence.
    Cancelled,
}

impl OperationState {
    /// The state's wire name.
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Authorized => "authorized",
            Self::Sending => "sending",
            Self::NotSent => "not_sent",
            Self::SentOutcomeUnknown => "sent_outcome_unknown",
            Self::PayloadReleased => "payload_released",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::NotIncluded => "not_included",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    /// Whether the state ends the operation.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::Failed
                | Self::NotSent
                | Self::PayloadReleased
                | Self::Expired
                | Self::Cancelled
        )
    }

    /// Whether the operation waits for its first authority.
    #[must_use]
    pub fn is_waiting(self) -> bool {
        matches!(self, Self::Prepared | Self::AwaitingApproval)
    }

    /// Whether a call under the operation's business id continues it: a
    /// waiting operation, and one whose authority stands with no attempt
    /// in progress. Every other state answers a retry with its stored
    /// state.
    #[must_use]
    pub fn resumes(self) -> bool {
        matches!(
            self,
            Self::Prepared | Self::AwaitingApproval | Self::Authorized | Self::NotIncluded
        )
    }

    /// Every state, in table order.
    pub const ALL: [Self; 12] = [
        Self::Prepared,
        Self::AwaitingApproval,
        Self::Authorized,
        Self::Sending,
        Self::NotSent,
        Self::SentOutcomeUnknown,
        Self::PayloadReleased,
        Self::Succeeded,
        Self::Failed,
        Self::NotIncluded,
        Self::Expired,
        Self::Cancelled,
    ];
}

/// Whether the state table admits the edge from `from` to `to`; `None` is
/// the record's creation.
#[must_use]
pub fn edge_allowed(from: Option<OperationState>, to: OperationState) -> bool {
    use OperationState as S;
    matches!(
        (from, to),
        (None, S::Prepared)
            | (Some(S::Prepared), S::AwaitingApproval)
            | (
                Some(S::Prepared | S::AwaitingApproval),
                S::Authorized | S::Expired
            )
            | (Some(S::Authorized | S::NotIncluded), S::Expired)
            | (Some(S::Authorized | S::NotIncluded), S::Sending)
            | (
                Some(S::Sending),
                S::NotSent | S::SentOutcomeUnknown | S::PayloadReleased
            )
            | (
                Some(S::SentOutcomeUnknown),
                S::Succeeded | S::Failed | S::NotIncluded | S::Expired | S::Cancelled
            )
    )
}

fn check_edge(from: Option<OperationState>, to: OperationState) -> Result<(), WindowStoreError> {
    if edge_allowed(from, to) {
        Ok(())
    } else {
        Err(unexpected(format!(
            "the operation state table has no edge from {} to {}",
            from.map_or("none", OperationState::wire_name),
            to.wire_name()
        )))
    }
}

fn unexpected(detail: impl Into<String>) -> WindowStoreError {
    WindowStoreError::UnexpectedState {
        detail: detail.into(),
    }
}

/// The refusal of an approval open for an operation that is not a matching
/// `Prepared` record.
pub(crate) fn approval_requires_prepared() -> WindowStoreError {
    unexpected("the approval requires a matching prepared operation")
}

fn invalid(detail: impl Into<String>) -> WindowStoreError {
    WindowStoreError::Invalid {
        detail: detail.into(),
    }
}

fn capacity(detail: CapacityDetail) -> WindowStoreError {
    WindowStoreError::OperationCapacity { detail }
}

/// The value call an operation records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    /// A payment.
    Pay,
    /// An account creation.
    CreateAccount,
    /// A trustline change.
    Trustline,
    /// A claimable balance claim.
    Claim,
    /// An x402 payment.
    X402Payment,
    /// An authenticated x402 payment.
    X402AuthenticatedPayment,
}

impl OperationKind {
    /// Whether the kind signs authorization entries rather than a classic
    /// transaction; such an operation never retries.
    #[must_use]
    pub fn is_x402(self) -> bool {
        matches!(self, Self::X402Payment | Self::X402AuthenticatedPayment)
    }
}

/// The entry point that opened an operation: six MCP tools and four CLI
/// verbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationTool {
    /// The MCP `stellar_pay` tool.
    StellarPay,
    /// The MCP `stellar_claim` tool.
    StellarClaim,
    /// The MCP `stellar_create_account` tool.
    StellarCreateAccount,
    /// The MCP `stellar_trustline` tool.
    StellarTrustline,
    /// The MCP `x402_create_payment` tool.
    X402CreatePayment,
    /// The MCP `x402_authenticated_payment` tool.
    X402AuthenticatedPayment,
    /// The CLI `pay` verb.
    CliPay,
    /// The CLI `claim` verb.
    CliClaim,
    /// The CLI `accounts create` verb.
    CliAccountsCreate,
    /// The CLI `trustline` verb.
    CliTrustline,
}

impl OperationTool {
    /// The tool's wire name.
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::StellarPay => "stellar_pay",
            Self::StellarClaim => "stellar_claim",
            Self::StellarCreateAccount => "stellar_create_account",
            Self::StellarTrustline => "stellar_trustline",
            Self::X402CreatePayment => "x402_create_payment",
            Self::X402AuthenticatedPayment => "x402_authenticated_payment",
            Self::CliPay => "cli_pay",
            Self::CliClaim => "cli_claim",
            Self::CliAccountsCreate => "cli_accounts_create",
            Self::CliTrustline => "cli_trustline",
        }
    }
}

/// The digest inputs of an x402 payment intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X402Intent {
    /// The payment network.
    pub network: String,
    /// The asset contract.
    pub asset: String,
    /// The paying account.
    pub payer: String,
    /// The receiving account.
    pub pay_to: String,
    /// The amount as the payment requirements' decimal string.
    pub amount: String,
}

/// What a business id is bound to. The store compares the slot's kind and
/// its `intent_digest` and never computes a digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum IntentSlot {
    /// A classic envelope prepared before the record opened.
    Envelope {
        /// The unsigned envelope's digest.
        #[serde(with = "hex32")]
        unsigned_envelope_sha256: [u8; 32],
        /// The intent digest of the request facts.
        #[serde(with = "hex32")]
        intent_digest: [u8; 32],
        /// The envelope's `max_time` in Unix seconds; zero for none. The
        /// record's waiting and execution expiry are each at most this time.
        max_time: u64,
    },
    /// A canonical classic intent.
    Canonical {
        /// The intent digest.
        #[serde(with = "hex32")]
        intent_digest: [u8; 32],
        /// The canonical intent.
        intent: serde_json::Value,
    },
    /// An x402 payment intent.
    X402 {
        /// The intent digest the x402 crate computed.
        #[serde(with = "hex32")]
        intent_digest: [u8; 32],
        /// The digest inputs.
        intent: X402Intent,
    },
}

impl IntentSlot {
    /// The digest a business id is compared by.
    #[must_use]
    pub fn intent_digest(&self) -> [u8; 32] {
        match self {
            Self::Envelope { intent_digest, .. }
            | Self::Canonical { intent_digest, .. }
            | Self::X402 { intent_digest, .. } => *intent_digest,
        }
    }

    /// The slot's kind.
    #[must_use]
    pub fn kind(&self) -> SlotKind {
        match self {
            Self::Envelope { .. } => SlotKind::Envelope,
            Self::Canonical { .. } => SlotKind::Canonical,
            Self::X402 { .. } => SlotKind::X402,
        }
    }

    /// The end of an envelope's validity in Unix milliseconds, when the slot
    /// binds an envelope with a `max_time`.
    fn envelope_end_ms(&self) -> Option<u64> {
        match self {
            Self::Envelope { max_time, .. } if *max_time > 0 => Some(max_time.saturating_mul(1000)),
            _ => None,
        }
    }
}

/// The kind of an intent slot, which a tombstone keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotKind {
    /// [`IntentSlot::Envelope`].
    Envelope,
    /// [`IntentSlot::Canonical`].
    Canonical,
    /// [`IntentSlot::X402`].
    X402,
}

/// The authority an operation proceeds under, as recorded at its mint or
/// adoption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OperationAuthority {
    /// A policy decision.
    Policy {
        /// The verified policy's digest.
        #[serde(with = "hex32")]
        policy_digest: [u8; 32],
        /// The deciding rule's document position.
        rule_index: u32,
    },
    /// An operator approval.
    Approval {
        /// The linked durable approval record, when one is linked.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "super::ledger::opt_hex32"
        )]
        approval_record_id: Option<[u8; 32]>,
        /// The approval nonce.
        approval_nonce: String,
    },
}

/// One hold of the authorization an attempt runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HoldRef {
    pub(super) authorization_id: AuthorizationId,
    pub(super) ordinal: u32,
}

/// A free text kept within a serialized bound, or the SHA-256 hex of a text
/// above it with `truncated: true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundedText {
    text: String,
    #[serde(default, skip_serializing_if = "is_false")]
    truncated: bool,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip predicate receives a reference to the field"
)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// The length of `text` as `serde_json` serializes it, escapes included and
/// quotes excluded.
fn serialized_text_len(text: &str) -> usize {
    serde_json::to_string(text).map_or(usize::MAX, |quoted| quoted.len().saturating_sub(2))
}

fn sha256_hex(bytes: &[u8]) -> String {
    stellar_agent_core::hex::encode(&Sha256::digest(bytes))
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl BoundedText {
    /// `raw` when its serialized form fits `max` bytes, otherwise its
    /// SHA-256 hex marked truncated.
    fn bound(raw: &str, max: usize) -> Self {
        if serialized_text_len(raw) <= max {
            Self {
                text: raw.to_owned(),
                truncated: false,
            }
        } else {
            Self {
                text: sha256_hex(raw.as_bytes()),
                truncated: true,
            }
        }
    }

    /// The kept text: the original, or the SHA-256 hex of an overlong text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether the text is the digest of an overlong original.
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    fn fits(&self, max: usize) -> bool {
        if self.truncated {
            is_lower_hex(&self.text, 64)
        } else {
            serialized_text_len(&self.text) <= max
        }
    }
}

/// One state change of a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HistoryEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) from: Option<OperationState>,
    pub(super) to: OperationState,
    pub(super) at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) evidence: Option<BoundedText>,
}

/// What an attempt exposed: a classic transaction or x402 authorization
/// entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ExposureIdentity {
    /// A signed classic transaction.
    Classic {
        /// The signed envelope's hash.
        #[serde(with = "hex32")]
        envelope_sha256: [u8; 32],
        /// The network transaction hash.
        #[serde(with = "hex32")]
        tx_hash: [u8; 32],
        /// The sequence the transaction consumes.
        sequence: i64,
        /// The transaction's `max_time` in Unix seconds; zero for none.
        max_time: u64,
        /// The submission receipt's reference: lowercase printable ASCII, at
        /// most 78 bytes.
        receipt: String,
    },
    /// Signed x402 authorization entries.
    X402 {
        /// The authorization the entries were signed under.
        authorization_id: AuthorizationId,
        /// The digest of the signed authorization entries.
        #[serde(with = "hex32")]
        auth_entry_sha256: [u8; 32],
        /// The ledger after which the signatures expire.
        signature_expiration_ledger: u32,
    },
}

impl ExposureIdentity {
    fn well_formed(&self) -> bool {
        match self {
            Self::Classic { receipt, .. } => {
                !receipt.is_empty()
                    && receipt.len() <= RECEIPT_REFERENCE_MAX
                    && receipt
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase())
            }
            Self::X402 { .. } => true,
        }
    }
}

/// A committed exposure.
///
/// `source` and `submission_ledger` are the receipt projection facts a
/// consumption commit records beside the exposure. An exposure without them
/// omits both fields, so its bytes stay as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireExposure {
    pub(super) identity: ExposureIdentity,
    pub(super) commit_id: CommitId,
    pub(super) exposed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) submission_ledger: Option<u32>,
}

/// The length of a G-strkey account identity.
const ACCOUNT_ID_LEN: usize = 56;

/// Whether `source` has the shape of a G-strkey account identity.
pub(super) fn account_id_shaped(source: &str) -> bool {
    source.len() == ACCOUNT_ID_LEN
        && source
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// The first commit that proved an attempt's sequence released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SequenceReleased {
    pub(super) primary_ledger: u32,
    pub(super) witness_ledger: u32,
    pub(super) min_close_time_ms: u64,
    pub(super) commit_id: CommitId,
    pub(super) released_at_ms: u64,
}

impl SequenceReleased {
    fn is_matched(&self) -> bool {
        self.primary_ledger == self.witness_ledger
    }
}

/// One endpoint's ledger coverage for a non-inclusion proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointCoverage {
    /// The first ledger the endpoint covered.
    pub first_ledger: u32,
    /// The last ledger the endpoint covered.
    pub last_ledger: u32,
    /// The endpoint's latest ledger.
    pub latest_ledger: u32,
    /// The endpoint's oldest retained ledger.
    pub oldest_ledger: u32,
}

/// The evidence that an attempt was not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum NotIncludedProof {
    /// The account sequence passed the attempt's sequence without it.
    AccountSequence {
        /// The primary endpoint's coverage.
        primary: EndpointCoverage,
        /// The witness endpoint's coverage.
        witness: EndpointCoverage,
    },
    /// Complete history over the attempt's window holds no inclusion.
    CompleteHistory {
        /// The primary endpoint's coverage.
        primary: EndpointCoverage,
        /// The witness endpoint's coverage.
        witness: EndpointCoverage,
    },
}

/// The outcome both endpoints agreed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgreedOutcome {
    /// The endpoint status text.
    pub status: String,
    /// The ledger that included the transaction.
    pub ledger: u32,
    /// The inclusion's close time in Unix seconds.
    pub created_at: u64,
    /// The result XDR in base64.
    pub result_xdr: String,
    /// The digest of the included envelope XDR.
    pub envelope_xdr_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireAgreedOutcome {
    pub(super) status: BoundedText,
    pub(super) ledger: u32,
    pub(super) created_at: u64,
    pub(super) result_xdr: BoundedText,
    #[serde(with = "hex32")]
    pub(super) envelope_xdr_sha256: [u8; 32],
}

impl WireAgreedOutcome {
    fn from_input(input: &AgreedOutcome) -> Self {
        Self {
            status: BoundedText::bound(&input.status, ENDPOINT_TEXT_MAX),
            ledger: input.ledger,
            created_at: input.created_at,
            result_xdr: BoundedText::bound(&input.result_xdr, RESULT_XDR_MAX),
            envelope_xdr_sha256: input.envelope_xdr_sha256,
        }
    }
}

/// The endpoint an evidence row came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceEndpoint {
    /// The configured endpoint.
    Primary,
    /// The independent witness endpoint.
    Witness,
}

/// One endpoint answer, as the recovery pass read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceAnswer {
    /// A ledger read.
    Ledger {
        /// The ledger whose expiry the answer reports.
        expiry_ledger: u32,
        /// The ledger's close time in Unix seconds.
        close_time: u64,
        /// The endpoint's latest ledger.
        latest_ledger: u32,
    },
    /// An account read.
    Account {
        /// The account's sequence, when reported.
        sequence: Option<i64>,
        /// The endpoint's latest ledger, when reported.
        latest_ledger: Option<u32>,
    },
    /// A transaction outcome read. Every field the endpoint omits stays
    /// absent; none takes a zero or empty substitute.
    Outcome {
        /// The endpoint's status text, when reported.
        status: Option<String>,
        /// The including ledger, when reported.
        ledger: Option<u32>,
        /// The inclusion time in Unix seconds, when reported and valid.
        created_at: Option<u64>,
        /// The endpoint's transaction hash text, when reported.
        tx_hash: Option<String>,
        /// The digest of the reported envelope XDR, when reported.
        envelope_xdr: Option<[u8; 32]>,
        /// The digest of the reported result XDR, when reported.
        result_xdr: Option<[u8; 32]>,
        /// The endpoint's latest ledger, when reported.
        latest_ledger: Option<u32>,
        /// The endpoint's oldest retained ledger, when reported.
        oldest_ledger: Option<u32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum WireEvidenceAnswer {
    Ledger {
        expiry_ledger: u32,
        close_time: u64,
        latest_ledger: u32,
    },
    Account {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sequence: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latest_ledger: Option<u32>,
    },
    Outcome {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<BoundedText>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ledger: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        created_at: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tx_hash: Option<BoundedText>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "super::ledger::opt_hex32"
        )]
        envelope_xdr: Option<[u8; 32]>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "super::ledger::opt_hex32"
        )]
        result_xdr: Option<[u8; 32]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latest_ledger: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oldest_ledger: Option<u32>,
    },
}

impl WireEvidenceAnswer {
    fn from_input(answer: &EvidenceAnswer) -> Self {
        match answer {
            EvidenceAnswer::Ledger {
                expiry_ledger,
                close_time,
                latest_ledger,
            } => Self::Ledger {
                expiry_ledger: *expiry_ledger,
                close_time: *close_time,
                latest_ledger: *latest_ledger,
            },
            EvidenceAnswer::Account {
                sequence,
                latest_ledger,
            } => Self::Account {
                sequence: *sequence,
                latest_ledger: *latest_ledger,
            },
            EvidenceAnswer::Outcome {
                status,
                ledger,
                created_at,
                tx_hash,
                envelope_xdr,
                result_xdr,
                latest_ledger,
                oldest_ledger,
            } => Self::Outcome {
                status: status
                    .as_deref()
                    .map(|text| BoundedText::bound(text, ENDPOINT_TEXT_MAX)),
                ledger: *ledger,
                created_at: *created_at,
                tx_hash: tx_hash
                    .as_deref()
                    .map(|text| BoundedText::bound(text, ENDPOINT_TEXT_MAX)),
                envelope_xdr: *envelope_xdr,
                result_xdr: *result_xdr,
                latest_ledger: *latest_ledger,
                oldest_ledger: *oldest_ledger,
            },
        }
    }

    fn kind(&self) -> u8 {
        match self {
            Self::Ledger { .. } => 0,
            Self::Account { .. } => 1,
            Self::Outcome { .. } => 2,
        }
    }

    fn fits(&self) -> bool {
        match self {
            Self::Outcome {
                status, tx_hash, ..
            } => [status, tx_hash].into_iter().all(|text| {
                text.as_ref()
                    .is_none_or(|text| text.fits(ENDPOINT_TEXT_MAX))
            }),
            Self::Ledger { .. } | Self::Account { .. } => true,
        }
    }
}

/// One retained evidence row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireEvidenceRow {
    pub(super) endpoint: EvidenceEndpoint,
    pub(super) observed_ledger: u32,
    pub(super) answer: WireEvidenceAnswer,
    #[serde(with = "hex32")]
    pub(super) digest: [u8; 32],
    pub(super) commit_id: CommitId,
    pub(super) evidence_seq: u64,
}

impl WireEvidenceRow {
    /// The duplicate key is the endpoint, answer kind and observed ledger.
    fn key(&self) -> (EvidenceEndpoint, u8, u32) {
        (self.endpoint, self.answer.kind(), self.observed_ledger)
    }

    fn audit_kind(&self) -> EvidenceKind {
        match (&self.answer, self.endpoint) {
            (WireEvidenceAnswer::Ledger { .. }, EvidenceEndpoint::Primary) => {
                EvidenceKind::PrimaryLedger
            }
            (WireEvidenceAnswer::Ledger { .. }, EvidenceEndpoint::Witness) => {
                EvidenceKind::OracleLedger
            }
            (WireEvidenceAnswer::Account { .. }, EvidenceEndpoint::Primary) => {
                EvidenceKind::PrimaryAccount
            }
            (WireEvidenceAnswer::Account { .. }, EvidenceEndpoint::Witness) => {
                EvidenceKind::OracleAccount
            }
            (WireEvidenceAnswer::Outcome { .. }, EvidenceEndpoint::Primary) => {
                EvidenceKind::PrimaryOutcome
            }
            (WireEvidenceAnswer::Outcome { .. }, EvidenceEndpoint::Witness) => {
                EvidenceKind::OracleOutcome
            }
        }
    }
}

/// The replaceable recovery state of an attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryUpdate {
    /// The primary endpoint's scan cursor.
    pub primary_cursor: Option<u32>,
    /// The witness endpoint's scan cursor.
    pub witness_cursor: Option<u32>,
    /// The primary endpoint's upper bound.
    pub primary_upper: Option<u32>,
    /// The witness endpoint's upper bound.
    pub witness_upper: Option<u32>,
    /// The count of endpoint disagreements; it saturates at 255.
    pub disagreements: u8,
    /// When the last pass ran, in Unix milliseconds.
    pub last_pass_at_ms: Option<u64>,
    /// The last pass's outcome class name.
    pub last_outcome: Option<String>,
    /// Whether history loss or a missing lower bound was recorded; once set,
    /// no update clears it.
    pub history_incomplete: bool,
    /// A replaceable diagnostic text.
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireRecovery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) primary_cursor: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) witness_cursor: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) primary_upper: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) witness_upper: Option<u32>,
    #[serde(default)]
    pub(super) disagreements: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) last_pass_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) last_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) history_incomplete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) diagnostic: Option<BoundedText>,
}

fn outcome_class_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= RECOVERY_OUTCOME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.')
}

impl WireRecovery {
    fn snapshot(&self) -> RecoveryUpdate {
        RecoveryUpdate {
            primary_cursor: self.primary_cursor,
            witness_cursor: self.witness_cursor,
            primary_upper: self.primary_upper,
            witness_upper: self.witness_upper,
            disagreements: self.disagreements,
            last_pass_at_ms: self.last_pass_at_ms,
            last_outcome: self.last_outcome.clone(),
            history_incomplete: self.history_incomplete,
            diagnostic: self.diagnostic.as_ref().map(|text| text.text.clone()),
        }
    }

    /// Applies `update`. `history_incomplete` only ever becomes set.
    fn apply(&mut self, update: &RecoveryUpdate) -> Result<(), WindowStoreError> {
        if let Some(name) = &update.last_outcome
            && !outcome_class_ok(name)
        {
            return Err(invalid("a recovery outcome class is not a class name"));
        }
        self.primary_cursor = update.primary_cursor;
        self.witness_cursor = update.witness_cursor;
        self.primary_upper = update.primary_upper;
        self.witness_upper = update.witness_upper;
        self.disagreements = update.disagreements;
        self.last_pass_at_ms = update.last_pass_at_ms;
        self.last_outcome.clone_from(&update.last_outcome);
        self.history_incomplete |= update.history_incomplete;
        self.diagnostic = update
            .diagnostic
            .as_deref()
            .map(|text| BoundedText::bound(text, DIAGNOSTIC_MAX));
        Ok(())
    }

    fn fits(&self) -> bool {
        self.diagnostic
            .as_ref()
            .is_none_or(|text| text.fits(DIAGNOSTIC_MAX))
            && self.last_outcome.as_deref().is_none_or(outcome_class_ok)
    }
}

/// The committed identity of an attempt's recovery decision: its commit,
/// its evidence digest, both deciding ledgers, a failure's charged fee and
/// the projection marker a successor needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireDecision {
    pub(super) commit_id: CommitId,
    #[serde(with = "hex32")]
    pub(super) evidence_digest: [u8; 32],
    pub(super) primary_ledger: u32,
    pub(super) witness_ledger: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) fee_charged: Option<i64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) projected: bool,
    /// A failure's stable code, derived from its complete result XDR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) failure_code: Option<String>,
}

/// Whether `code` fits a stored error code: 1 to 64 printable ASCII bytes.
fn code_fits(code: &str) -> bool {
    !code.is_empty() && code.len() <= NAME_MAX && code.bytes().all(|b| b.is_ascii_graphic())
}

/// The stable code of a failed transaction's complete base64 result XDR, or
/// `None` when the result does not decode or its code exceeds its bound.
fn failure_code_of(result_xdr: &str) -> Option<String> {
    use stellar_xdr::{ReadXdr as _, TransactionResult};
    let result = TransactionResult::from_xdr_base64(
        result_xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(result_xdr.len()),
    )
    .ok()?;
    let code = crate::submit::map_failed_result(Some(&result)).code();
    code_fits(code).then(|| code.to_owned())
}

/// One attempt of an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireAttempt {
    pub(super) index: u32,
    pub(super) authorization_id: AuthorizationId,
    pub(super) authority: OperationAuthority,
    pub(super) send_by_ms: u64,
    pub(super) request_id: String,
    pub(super) started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) outcome: Option<OperationState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) pre_exposure_ledger: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) exposure: Option<WireExposure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) sequence_released: Option<SequenceReleased>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) not_included: Option<NotIncludedProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) agreed_outcome: Option<WireAgreedOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) evidence: Vec<WireEvidenceRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) recovery: Option<WireRecovery>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::recovery_run::deserialize_run"
    )]
    pub(super) recovery_run: Option<RawRecoveryRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) decision: Option<WireDecision>,
}

/// An operation's result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationResult {
    /// The network transaction hash, when one exists.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "super::ledger::opt_hex32"
    )]
    pub tx_hash: Option<[u8; 32]>,
    /// The including ledger, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,
    /// The refusal or failure code, at most 64 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Whether a signed x402 payload was released.
    #[serde(default, skip_serializing_if = "is_false")]
    pub payload_released: bool,
}

impl OperationResult {
    fn well_formed(&self) -> bool {
        self.error_code.as_deref().is_none_or(code_fits)
    }
}

/// One operation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireOperation {
    pub(super) id: OperationId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) business_id: Option<BusinessId>,
    pub(super) profile: String,
    pub(super) chain_id: Caip2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) provenance: Option<OperationProvenance>,
    pub(super) state: OperationState,
    pub(super) tool: OperationTool,
    pub(super) kind: OperationKind,
    pub(super) intent: IntentSlot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) envelope_xdr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) prepared_decision: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) authority: Option<OperationAuthority>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "super::ledger::opt_hex32"
    )]
    pub(super) approval_record_id: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) holds: Vec<HoldRef>,
    pub(super) history: Vec<HistoryEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) last_commit_id: Option<CommitId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) commit_ids: Vec<CommitId>,
    #[serde(default)]
    pub(super) evidence_committed_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) attempts: Vec<WireAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) result: Option<OperationResult>,
    pub(super) created_at_ms: u64,
    pub(super) updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) closed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) execution_expires_at_ms: Option<u64>,
    pub(super) waiting_expires_at_ms: u64,
}

impl WireOperation {
    /// Records `commit` as a transition or exposure commit. A commit that
    /// already ends the list is not repeated.
    ///
    /// # Errors
    ///
    /// [`WindowStoreError::UnexpectedState`] when the record already holds
    /// [`COMMIT_IDS_MAX`] identifiers.
    fn note_commit(&mut self, commit: CommitId) -> Result<(), WindowStoreError> {
        if self.commit_ids.last() != Some(&commit) {
            if self.commit_ids.len() >= COMMIT_IDS_MAX {
                return Err(unexpected(format!(
                    "an operation record holds {COMMIT_IDS_MAX} commit identifiers and admits no \
                     further transition"
                )));
            }
            self.commit_ids.push(commit);
        }
        self.last_commit_id = Some(commit);
        Ok(())
    }

    /// Moves the record to `to` at `at_ms` under `commit`, keeping the initial
    /// history entry and the latest 31.
    fn step(
        &mut self,
        to: OperationState,
        at_ms: u64,
        evidence: Option<&str>,
        commit: CommitId,
    ) -> Result<(), WindowStoreError> {
        check_edge(Some(self.state), to)?;
        self.note_commit(commit)?;
        self.history.push(HistoryEntry {
            from: Some(self.state),
            to,
            at_ms,
            evidence: evidence.map(|text| BoundedText::bound(text, HISTORY_EVIDENCE_MAX)),
        });
        if self.history.len() > HISTORY_MAX {
            self.history.remove(1);
        }
        self.state = to;
        self.updated_at_ms = at_ms;
        if to.is_terminal() {
            self.closed_at_ms = Some(at_ms);
        }
        Ok(())
    }

    fn current_attempt(&self) -> Option<&WireAttempt> {
        self.attempts.last()
    }

    fn attempt_mut(&mut self, index: u32) -> Result<&mut WireAttempt, WindowStoreError> {
        self.attempts
            .iter_mut()
            .find(|attempt| attempt.index == index)
            .ok_or_else(|| unexpected(format!("the operation has no attempt {index}")))
    }

    fn history_incomplete(&self) -> bool {
        self.attempts.iter().any(|attempt| {
            attempt
                .recovery
                .as_ref()
                .is_some_and(|recovery| recovery.history_incomplete)
        })
    }

    fn tombstone(&self) -> WireTombstone {
        WireTombstone {
            id: self.id,
            business_id: self.business_id.clone(),
            provenance: self.provenance,
            state: self.state,
            result: self.result.clone(),
            intent_digest: self.intent.intent_digest(),
            slot_kind: self.intent.kind(),
            closed_at_ms: self.closed_at_ms.unwrap_or(self.updated_at_ms),
        }
    }
}

/// A compacted terminal record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireTombstone {
    pub(super) id: OperationId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) business_id: Option<BusinessId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) provenance: Option<OperationProvenance>,
    pub(super) state: OperationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) result: Option<OperationResult>,
    #[serde(with = "hex32")]
    pub(super) intent_digest: [u8; 32],
    pub(super) slot_kind: SlotKind,
    pub(super) closed_at_ms: u64,
}

/// The operation records and tombstones of one window file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OperationsSection {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) records: Vec<WireOperation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) tombstones: Vec<WireTombstone>,
}

impl OperationsSection {
    fn is_empty(&self) -> bool {
        self.records.is_empty() && self.tombstones.is_empty()
    }
}

/// Whether the window file's operations section is absent or empty, so it
/// stays out of the serialized body.
#[allow(
    clippy::ref_option,
    reason = "serde's skip predicate receives a reference to the field"
)]
pub(super) fn section_absent(section: &Option<OperationsSection>) -> bool {
    section.as_ref().is_none_or(OperationsSection::is_empty)
}

/// The window's last stored chain observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowObservation {
    /// The observed ledger.
    pub ledger: u32,
    /// The lower bound of that ledger's close time, in Unix milliseconds.
    pub close_time_floor_ms: u64,
    /// When the observation was read, in Unix milliseconds.
    pub observed_at_ms: u64,
}

// ─────────────────────────────────────────────────────────────────────────────
// Authorization dispositions and release rows
// ─────────────────────────────────────────────────────────────────────────────

/// How a linked authorization ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// Consumed once.
    Used,
    /// Ended without a signature leaving.
    Unused,
}

/// Why a native reservation was released.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReleaseClass {
    /// Nothing was spent.
    ProvedUnspent,
    /// The spend settled.
    Settled,
    /// An operator cleared an unknown outcome.
    Unknown,
    /// Retired unused for a remint.
    RetiredUnused,
}

/// From when a release row releases its reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReleaseBound {
    /// From this ledger on.
    Ledger(u32),
    /// From this close time on, in Unix milliseconds.
    CloseTime(u64),
    /// Unconditionally.
    Always,
}

/// The release row of one native reservation; the reservation's identity is
/// its authorization's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReleaseRow {
    pub(super) class: ReleaseClass,
    pub(super) bound: ReleaseBound,
    #[serde(default)]
    pub(super) observed_ledger: Option<u32>,
    pub(super) commit_id: CommitId,
}

impl ReleaseRow {
    /// An unconditional row of `class` without an observation.
    pub(super) fn always(class: ReleaseClass, commit_id: CommitId) -> Self {
        Self {
            class,
            bound: ReleaseBound::Always,
            observed_ledger: None,
            commit_id,
        }
    }
}

/// The window's admissible floors: observations below either refuse.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdmissibleFloors {
    /// The lowest admissible observed ledger.
    pub ledger: Option<u32>,
    /// The lowest admissible observed close time, in Unix milliseconds.
    pub close_time_ms: Option<u64>,
}

/// Removes every authorization `remove` selects. Each removed release row
/// with a ledger or close-time bound raises the matching admissible floor to
/// at least that bound; an `Always` bound raises nothing. Floors never
/// decrease here. Removing an [`unreleased_native`] row clears the native
/// coverage marker.
pub(super) fn remove_authorizations(
    wire: &mut WireFile,
    remove: impl Fn(&WireAuthorization) -> bool,
) {
    let mut floor_ledger = wire.admissible_floor_ledger;
    let mut floor_close = wire.admissible_floor_close_time_ms;
    let mut uncovered = false;
    wire.authorizations.retain(|auth| {
        if !remove(auth) {
            return true;
        }
        uncovered |= unreleased_native(auth);
        match auth.native_release.map(|row| row.bound) {
            Some(ReleaseBound::Ledger(bound)) => {
                floor_ledger = Some(floor_ledger.map_or(bound, |floor| floor.max(bound)));
            }
            Some(ReleaseBound::CloseTime(bound)) => {
                floor_close = Some(floor_close.map_or(bound, |floor| floor.max(bound)));
            }
            Some(ReleaseBound::Always) | None => {}
        }
        false
    });
    wire.admissible_floor_ledger = floor_ledger;
    wire.admissible_floor_close_time_ms = floor_close;
    if uncovered {
        wire.native_coverage = None;
    }
}

/// Whether `auth` serves an operation and has no release row, which protects
/// it and its record from pruning and compaction.
pub(super) fn unreleased_link(auth: &WireAuthorization) -> bool {
    auth.operation.is_some() && auth.native_release.is_none()
}

/// Whether `auth` belongs to a value-holding or fee-holding domain and has
/// no release row. Only its release row can show that its native obligation
/// ended, so retention keeps it whatever its link, age or clock. A reset
/// keeps it too, except an unused one that no operation links and that was
/// never claimed.
pub(super) fn unreleased_native(auth: &WireAuthorization) -> bool {
    auth.native_release.is_none() && auth.domain.hold_owner() != crate::mainnet::HoldOwner::NoHolds
}

/// Whether `row` releases its reservation at `observation`. `Always`
/// releases without an observation; `Ledger(b)` releases once `b` is at or
/// below the observed ledger, and `CloseTime(b)` once `b` is at or below the
/// observed close-time floor. Without an observation a bounded row holds.
pub(super) fn row_releases(row: &ReleaseRow, observation: Option<&WindowObservation>) -> bool {
    match row.bound {
        ReleaseBound::Always => true,
        ReleaseBound::Ledger(bound) => observation.is_some_and(|seen| bound <= seen.ledger),
        ReleaseBound::CloseTime(bound) => {
            observation.is_some_and(|seen| bound <= seen.close_time_floor_ms)
        }
    }
}

/// Counts each authorization's native amounts once at `observation`.
/// NoHolds domains and proved releases contribute nothing. A used disposition
/// alone releases nothing; missing amounts add no invented charge.
pub(super) fn native_reserved(
    wire: &WireFile,
    observation: Option<&WindowObservation>,
) -> Result<i128, WindowStoreError> {
    wire.authorizations
        .iter()
        .filter(|auth| super::accounting::native_counts(auth, observation))
        .filter_map(|auth| auth.native_reservation)
        .try_fold(0, |mut sum, amounts| {
            super::accounting::add_native(&mut sum, amounts)?;
            Ok(sum)
        })
}

/// Releases an unused authorization: it becomes invalidated with disposition
/// `unused`, its holds go, and it gets an `Always` row of `class`.
fn release_unused(
    wire: &mut WireFile,
    id: AuthorizationId,
    class: ReleaseClass,
    reason: &str,
    now_ms: u64,
    commit: CommitId,
) {
    if let Some(auth) = wire.authorizations.iter_mut().find(|auth| auth.id == id) {
        auth.state = AuthorizationState::Invalidated;
        auth.settled_ms = Some(now_ms);
        auth.invalidation = Some(reason.to_owned());
        auth.disposition = Some(Disposition::Unused);
        auth.native_release = Some(ReleaseRow::always(class, commit));
    }
    wire.holds.retain(|hold| hold.authorization_id != id);
}

/// Whether a committed exposure of any record names authorization `id`.
fn exposed(wire: &WireFile, id: AuthorizationId) -> bool {
    records(wire).iter().any(|record| {
        record
            .attempts
            .iter()
            .any(|attempt| attempt.authorization_id == id && attempt.exposure.is_some())
    }) || wire.detached_recovery.iter().any(|subject| {
        subject.authorization == Some(id)
            && (subject.signed.is_some() || subject.decision.is_some())
    })
}

/// Every authorization a committed exposure names.
pub(super) fn exposed_authorizations(wire: &WireFile) -> Vec<AuthorizationId> {
    records(wire)
        .iter()
        .flat_map(|record| &record.attempts)
        .filter(|attempt| attempt.exposure.is_some())
        .map(|attempt| attempt.authorization_id)
        .chain(
            wire.detached_recovery
                .iter()
                .filter(|subject| subject.signed.is_some() || subject.decision.is_some())
                .filter_map(|subject| subject.authorization),
        )
        .collect()
}

/// Every authorization whose retained attempt holds a recovery decision
/// whose receipt projection is still owed.
pub(super) fn projection_owed(wire: &WireFile) -> Vec<AuthorizationId> {
    records(wire)
        .iter()
        .flat_map(|record| &record.attempts)
        .filter(|attempt| {
            attempt
                .decision
                .as_ref()
                .is_some_and(|decision| !decision.projected)
        })
        .map(|attempt| attempt.authorization_id)
        .chain(
            wire.detached_recovery
                .iter()
                .filter(|subject| {
                    subject
                        .decision
                        .as_ref()
                        .is_some_and(|decision| !decision.checked.projected)
                })
                .filter_map(|subject| subject.authorization),
        )
        .collect()
}

/// Every authorization whose retained attempt holds a checked recovery
/// decision of success. Its total debits are final charges.
pub(super) fn checked_successes(wire: &WireFile) -> Vec<AuthorizationId> {
    records(wire)
        .iter()
        .flat_map(|record| &record.attempts)
        .filter(|attempt| {
            attempt.decision.is_some() && attempt.outcome == Some(OperationState::Succeeded)
        })
        .map(|attempt| attempt.authorization_id)
        .chain(
            wire.detached_recovery
                .iter()
                .filter(|subject| {
                    subject
                        .decision
                        .as_ref()
                        .is_some_and(|decision| decision.state == OperationState::Succeeded)
                })
                .filter_map(|subject| subject.authorization),
        )
        .collect()
}

/// Every retained operation that has not ended. A writer without an
/// operation audit leaves the authorizations they link untouched.
pub(super) fn live_operations(wire: &WireFile) -> Vec<OperationId> {
    records(wire)
        .iter()
        .filter(|record| !record.state.is_terminal())
        .map(|record| record.id)
        .collect()
}

/// Releases every authorization linked to operation `id` that has no
/// release row, was never claimed, was not used and that no committed
/// exposure names. An open one is invalidated and its holds go; each gets
/// disposition `unused` and an `Always` row of class `proved_unspent` under
/// `commit`. Returns how many were released.
fn release_linked_unused(
    wire: &mut WireFile,
    id: OperationId,
    now_ms: u64,
    commit: CommitId,
) -> usize {
    let exposed = exposed_authorizations(wire);
    let unused: Vec<(AuthorizationId, AuthorizationState)> = wire
        .authorizations
        .iter()
        .filter(|auth| {
            auth.operation.is_some_and(|link| link.operation_id == id)
                && auth.native_release.is_none()
                && auth.claimed_ms.is_none()
                && auth.state != AuthorizationState::Used
                && !exposed.contains(&auth.id)
        })
        .map(|auth| (auth.id, auth.state))
        .collect();
    for (auth_id, state) in &unused {
        if *state == AuthorizationState::Open {
            release_unused(
                wire,
                *auth_id,
                ReleaseClass::ProvedUnspent,
                RELEASED_REASON,
                now_ms,
                commit,
            );
        } else if let Some(auth) = wire
            .authorizations
            .iter_mut()
            .find(|auth| auth.id == *auth_id)
        {
            auth.disposition = Some(Disposition::Unused);
            auth.native_release = Some(ReleaseRow::always(ReleaseClass::ProvedUnspent, commit));
        }
    }
    unused.len()
}

/// Writes an unsent attempt's missing `proved_unspent` row. This requires no
/// committed exposure or proof that no send starts.
fn release_unsent_attempt(
    wire: &mut WireFile,
    auth_id: AuthorizationId,
    commit: CommitId,
    send_never_started: bool,
) {
    if exposed(wire, auth_id) && !send_never_started {
        return;
    }
    if let Some(auth) = wire
        .authorizations
        .iter_mut()
        .find(|auth| auth.id == auth_id)
        && auth.native_release.is_none()
    {
        auth.native_release = Some(ReleaseRow::always(ReleaseClass::ProvedUnspent, commit));
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Section access, adoption and expiry
// ─────────────────────────────────────────────────────────────────────────────

pub(super) fn records(wire: &WireFile) -> &[WireOperation] {
    wire.operations
        .as_ref()
        .map_or(&[], |section| section.records.as_slice())
}

pub(super) fn tombstones(wire: &WireFile) -> &[WireTombstone] {
    wire.operations
        .as_ref()
        .map_or(&[], |section| section.tombstones.as_slice())
}

/// Whether an entry closed at `closed_at_ms`, or still open, belongs to the
/// selection since `ts_ms`. The boundary is inclusive.
pub(super) fn retained_since(closed_at_ms: Option<u64>, ts_ms: u64) -> bool {
    closed_at_ms.is_none_or(|closed| closed >= ts_ms)
}

fn section_mut(wire: &mut WireFile) -> &mut OperationsSection {
    wire.operations
        .get_or_insert_with(OperationsSection::default)
}

fn record_index(wire: &WireFile, id: OperationId) -> Result<usize, WindowStoreError> {
    records(wire)
        .iter()
        .position(|record| record.id == id)
        .ok_or_else(|| unexpected("the window holds no operation with this identity"))
}

/// Whether version-11 content is present: an operation section, a floor, a
/// stored observation, or an authorization's link, disposition or release
/// row.
pub(super) fn has_content(wire: &WireFile) -> bool {
    !section_absent(&wire.operations)
        || wire.admissible_floor_ledger.is_some()
        || wire.admissible_floor_close_time_ms.is_some()
        || wire.last_observation.is_some()
        || wire.authorizations.iter().any(|auth| {
            auth.operation.is_some() || auth.disposition.is_some() || auth.native_release.is_some()
        })
}

/// The authority snapshot of `auth` for `record`.
fn authority_of(
    record: &WireOperation,
    auth: &WireAuthorization,
) -> Result<OperationAuthority, WindowStoreError> {
    Ok(match auth.authority()? {
        MintAuthority::Policy(binding) => OperationAuthority::Policy {
            policy_digest: binding.policy_digest,
            rule_index: binding.rule_index,
        },
        MintAuthority::Approval { nonce, .. } => {
            if nonce.len() > APPROVAL_NONCE_MAX {
                return Err(invalid("an approval nonce exceeds its allowance"));
            }
            OperationAuthority::Approval {
                approval_record_id: record.approval_record_id,
                approval_nonce: nonce,
            }
        }
    })
}

/// On the operation route the handle `operation` names the approval
/// identity, so a raw mint that carries an approval operation or a link to
/// another operation refuses before any read. A link to the handle's own
/// operation passes.
fn handle_identity_only(
    mint: &MintRequest,
    operation: OperationId,
) -> Result<(), WindowStoreError> {
    if mint.approval_operation.is_some()
        || mint
            .operation
            .is_some_and(|link| link.operation_id != operation)
    {
        return Err(unexpected(
            "an operation mint takes its identity from the handle",
        ));
    }
    Ok(())
}

/// Takes `auth`'s authority onto `record`: the authority on first adoption,
/// and an execution expiry no later than the authority's end, the envelope's
/// end, the durable consent bound and any earlier execution expiry.
fn take_authority(
    record: &mut WireOperation,
    auth: &WireAuthorization,
    cap: Option<u64>,
) -> Result<(), WindowStoreError> {
    if record.authority.is_none() {
        record.authority = Some(authority_of(record, auth)?);
    }
    let end = auth.authority_end_ms().min(cap.unwrap_or(u64::MAX));
    let end = record
        .intent
        .envelope_end_ms()
        .map_or(end, |envelope| envelope.min(end));
    record.execution_expires_at_ms = Some(
        record
            .execution_expires_at_ms
            .map_or(end, |existing| existing.min(end)),
    );
    Ok(())
}

/// Moves the waiting `record` into `Authorized` under `auth`'s authority,
/// or leaves it unchanged on a refusal.
fn adopt(
    record: &mut WireOperation,
    auth: &WireAuthorization,
    now_ms: u64,
    commit: CommitId,
    cap: Option<u64>,
) -> Result<(), WindowStoreError> {
    let mut adopted = record.clone();
    take_authority(&mut adopted, auth, cap)?;
    adopted.step(OperationState::Authorized, now_ms, None, commit)?;
    *record = adopted;
    Ok(())
}

/// The waiting record an open authorization links, when one is retained.
fn waiting_record<'w>(
    section: &'w mut Option<OperationsSection>,
    auth: &WireAuthorization,
) -> Option<&'w mut WireOperation> {
    let link = auth.operation?;
    if auth.state != AuthorizationState::Open {
        return None;
    }
    section
        .as_mut()?
        .records
        .iter_mut()
        .find(|record| record.id == link.operation_id && record.state.is_waiting())
}

/// Adopts the waiting operation `auth` links into `Authorized`, when `auth`
/// is still open. The sweep calls this before it marks `auth` expired.
/// Returns whether a record was adopted.
pub(super) fn adopt_on_expiry(
    section: &mut Option<OperationsSection>,
    auth: &WireAuthorization,
    now_ms: u64,
    commit: CommitId,
    cap: Option<u64>,
) -> bool {
    waiting_record(section, auth)
        .is_some_and(|record| adopt(record, auth, now_ms, commit, cap).is_ok())
}

/// Requires the operation a mint links to exist and be open, and the link to
/// name its next attempt.
pub(super) fn check_mint_link(
    wire: &WireFile,
    link: OperationLink,
) -> Result<(), WindowStoreError> {
    let record = records(wire)
        .iter()
        .find(|record| record.id == link.operation_id)
        .ok_or_else(|| {
            unexpected("an authorization links an operation the window does not hold")
        })?;
    if record.state.is_terminal() {
        return Err(unexpected("an authorization links an ended operation"));
    }
    let next = record.attempts.len() + 1;
    if usize::try_from(link.attempt_index).ok() != Some(next) || next > MAX_ATTEMPTS {
        return Err(unexpected(
            "an authorization links an attempt other than the operation's next one",
        ));
    }
    Ok(())
}

/// Whether `operation` names a retained operation that holds a canonical intent.
pub(super) fn links_canonical(wire: &WireFile, operation: Option<OperationId>) -> bool {
    operation.is_some_and(|operation| {
        records(wire).iter().any(|record| {
            record.id == operation && matches!(record.intent, IntentSlot::Canonical { .. })
        })
    })
}

/// Checks canonical lineage on the same locked image as the mint.
pub(super) fn check_mint_lineage(
    wire: &WireFile,
    link: Option<OperationLink>,
    digest: Option<[u8; 32]>,
    predecessor: Option<AuthorizationId>,
) -> Result<(), WindowStoreError> {
    let refuse = |precondition| WindowStoreError::AuthorizationRefused { precondition };
    if digest.is_none() {
        if links_canonical(wire, link.map(|link| link.operation_id)) {
            return Err(refuse(MainnetPrecondition::IntentMismatch));
        }
        return if predecessor.is_none() {
            Ok(())
        } else {
            Err(refuse(MainnetPrecondition::PredecessorMismatch))
        };
    }
    let record = link
        .and_then(|link| records(wire).iter().find(|r| r.id == link.operation_id))
        .ok_or_else(|| refuse(MainnetPrecondition::IntentMismatch))?;
    match &record.intent {
        IntentSlot::Canonical { intent_digest, .. } if Some(*intent_digest) == digest => {}
        IntentSlot::Canonical { .. } => {
            return Err(refuse(MainnetPrecondition::IntentDivergence));
        }
        _ => return Err(refuse(MainnetPrecondition::IntentMismatch)),
    }
    if predecessor
        != record
            .current_attempt()
            .map(|attempt| attempt.authorization_id)
    {
        return Err(refuse(MainnetPrecondition::PredecessorMismatch));
    }
    Ok(())
}

/// Collects the audit rows one commit appends, before the window write, and
/// the state edges those rows name.
pub(super) struct AuditBatch<'a> {
    request_id: &'a str,
    chain_id: &'static str,
    commit: CommitId,
    entries: Vec<AuditEntry>,
    committed: CommittedBatch,
}

impl AuditBatch<'_> {
    /// Appends the transition row of `record` for `step`. A step that names
    /// a state also records that edge; the `expose` step names none.
    fn transition(
        &mut self,
        record: &WireOperation,
        attempt_index: Option<u32>,
        from: Option<OperationState>,
        step: &str,
    ) {
        if let Some(state) = OperationState::ALL
            .into_iter()
            .find(|state| state.wire_name() == step)
        {
            self.committed.push(CommittedTransition::from_record(
                record,
                attempt_index,
                state,
            ));
        }
        self.entries.push(AuditEntry::new_operation_transition(
            record.tool.wire_name(),
            self.chain_id,
            record.id.to_hex(),
            attempt_index,
            from.map(|state| state.wire_name().to_owned()),
            step,
            self.commit.to_hex(),
            self.request_id,
        ));
    }
}

/// Adopts every waiting record whose linked authorization is open and
/// inside its lifetime.
fn adopt_live(
    wire: &mut WireFile,
    now_ms: u64,
    audit: &mut AuditBatch<'_>,
) -> Result<bool, WindowStoreError> {
    let mut changed = false;
    let live: Vec<WireAuthorization> = wire
        .authorizations
        .iter()
        .filter(|auth| auth.operation.is_some() && super::ledger::effective(auth, now_ms))
        .cloned()
        .collect();
    for auth in live {
        let cap = auth
            .approval_nonce
            .as_deref()
            .and_then(|nonce| super::approvals::record_cap(&wire.approvals, nonce));
        let Some(record) = waiting_record(&mut wire.operations, &auth) else {
            continue;
        };
        let from = record.state;
        adopt(record, &auth, now_ms, audit.commit, cap)?;
        audit.transition(
            record,
            None,
            Some(from),
            OperationState::Authorized.wire_name(),
        );
        changed = true;
    }
    Ok(changed)
}

/// Applies the expiry edges at `now_ms` and releases the unused
/// authorizations of ended operations. Returns how many records expired or
/// had an authorization released.
fn expire_records(
    wire: &mut WireFile,
    now_ms: u64,
    audit: &mut AuditBatch<'_>,
) -> Result<usize, WindowStoreError> {
    use OperationState as S;
    let mut ended = 0;
    let count = records(wire).len();
    for index in 0..count {
        let record = &records(wire)[index];
        let id = record.id;
        let open_link = wire.authorizations.iter().any(|auth| {
            auth.operation.is_some_and(|link| link.operation_id == id)
                && auth.state == AuthorizationState::Open
        });
        let target = match record.state {
            S::Prepared | S::AwaitingApproval
                if !open_link
                    && record.waiting_expires_at_ms <= now_ms
                    && !super::approvals::keeps_waiting(
                        wire,
                        record.id,
                        record.approval_record_id,
                        now_ms,
                    ) =>
            {
                Some(S::Expired)
            }
            S::Authorized | S::NotIncluded
                if record
                    .execution_expires_at_ms
                    .is_some_and(|end| end <= now_ms) =>
            {
                Some(S::Expired)
            }
            S::Sending => sending_crash_edge(wire, record),
            _ => None,
        };
        let Some(to) = target else {
            if record.state.is_terminal()
                && release_linked_unused(wire, id, now_ms, audit.commit) > 0
            {
                ended += 1;
            }
            continue;
        };
        let record = &mut section_mut(wire).records[index];
        let from = record.state;
        let attempt = record.current_attempt().map(|attempt| attempt.index);
        if from == S::Sending
            && let Some(index) = attempt
        {
            record.attempt_mut(index)?.outcome = Some(to);
        }
        record.step(to, now_ms, None, audit.commit)?;
        audit.transition(record, attempt, Some(from), to.wire_name());
        let attempt_auth = record
            .current_attempt()
            .map(|attempt| attempt.authorization_id);
        release_linked_unused(wire, id, now_ms, audit.commit);
        if from == S::Sending
            && let Some(auth_id) = attempt_auth
        {
            release_unsent_attempt(wire, auth_id, audit.commit, false);
        }
        ended += 1;
    }
    Ok(ended)
}

/// The release row an operator clear of `record` writes, and the
/// authorization of the last exposed attempt it belongs to. `Untimed` needs
/// an exposure without `max_time` and writes `Always`; `Timed` needs one with
/// `max_time` and writes `CloseTime` at `max_time` in milliseconds. An x402
/// exposure has no clear: recovery bounds it by its ledger.
fn clear_release(
    wire: &WireFile,
    record: &WireOperation,
    clear: Option<ClearForm>,
    commit: CommitId,
) -> Result<(AuthorizationId, ReleaseRow), WindowStoreError> {
    let clear = clear.ok_or_else(|| unexpected("a cancellation needs the operator's clear"))?;
    let (auth_id, identity) = record
        .attempts
        .iter()
        .rev()
        .find_map(|attempt| {
            attempt
                .exposure
                .as_ref()
                .map(|exposure| (attempt.authorization_id, &exposure.identity))
        })
        .ok_or_else(|| unexpected("a clear needs an exposed attempt"))?;
    let ExposureIdentity::Classic { max_time, .. } = identity else {
        return Err(unexpected("an x402 exposure has no operator clear"));
    };
    let bound = match (clear, *max_time) {
        (ClearForm::Untimed, 0) => ReleaseBound::Always,
        (ClearForm::Timed, max_time) if max_time > 0 => ReleaseBound::CloseTime(
            max_time
                .checked_mul(1000)
                .ok_or_else(|| unexpected("an exposure's max_time exceeds its range"))?,
        ),
        (ClearForm::Untimed, _) => {
            return Err(unexpected("a bounded exposure needs the timed clear"));
        }
        (ClearForm::Timed, _) => {
            return Err(unexpected("an unbounded exposure needs the untimed clear"));
        }
    };
    if !wire.authorizations.iter().any(|auth| auth.id == auth_id) {
        return Err(unexpected("an exposed attempt's authorization is gone"));
    }
    Ok((
        auth_id,
        ReleaseRow {
            class: ReleaseClass::Unknown,
            bound,
            observed_ledger: None,
            commit_id: commit,
        },
    ))
}

/// The crash edge of a `Sending` record: `NotSent` when its attempt has no
/// committed exposure and its authorization has left `Open` without ever
/// being claimed. A claimed authorization keeps the record `Sending`.
fn sending_crash_edge(wire: &WireFile, record: &WireOperation) -> Option<OperationState> {
    let attempt = record.current_attempt()?;
    if attempt.exposure.is_some() {
        return None;
    }
    let auth = wire
        .authorizations
        .iter()
        .find(|auth| auth.id == attempt.authorization_id)?;
    let ended_unused = auth.state != AuthorizationState::Open
        && auth.claimed_ms.is_none()
        && (auth.disposition == Some(Disposition::Unused)
            || auth.state == AuthorizationState::Invalidated);
    ended_unused.then_some(OperationState::NotSent)
}

// ─────────────────────────────────────────────────────────────────────────────
// The section's registration points
// ─────────────────────────────────────────────────────────────────────────────

/// A window-file section's registration points: its checks on both prepared
/// sides, its survivors of a window reset, and its in-memory pruning.
pub(super) trait WindowSection {
    /// What a reset keeps of the section.
    type Survivors;

    /// Checks the section's invariants on one snapshot.
    fn validate(wire: &WireFile) -> Result<(), WindowStoreError>;

    /// The section's part of a reset successor at the store clock `now_ms`,
    /// or the refusal of the reset.
    fn on_reset(wire: Option<&WireFile>, now_ms: u64) -> Result<Self::Survivors, WindowStoreError>;

    /// Prunes the section at `now_ms`.
    fn prune(wire: &mut WireFile, now_ms: u64);
}

/// The operations section's registration.
pub(super) struct Operations;

impl WindowSection for Operations {
    type Survivors = Option<OperationsSection>;

    fn validate(wire: &WireFile) -> Result<(), WindowStoreError> {
        validate_section(wire, RetentionMode::Durable)
    }

    /// Refuses while any record is not terminal once the sweep and the
    /// expiry edges apply at `now_ms`; those apply to a copy only, so the
    /// reset changes no record. Keeps the stored records and tombstones. A
    /// record the expiry edges end stays as stored until an operation step
    /// commits that expiry with its audit row.
    fn on_reset(wire: Option<&WireFile>, now_ms: u64) -> Result<Self::Survivors, WindowStoreError> {
        let Some(wire) = wire else {
            return Ok(None);
        };
        let mut expired = wire.clone();
        let mut audit = AuditBatch {
            request_id: "",
            chain_id: "",
            commit: CommitId::random(),
            entries: Vec::new(),
            committed: CommittedBatch::default(),
        };
        super::ledger::sweep_expired_with(&mut expired, now_ms, audit.commit);
        expire_records(&mut expired, now_ms, &mut audit)?;
        let open = records(&expired)
            .iter()
            .filter(|record| !record.state.is_terminal())
            .count();
        if open > 0 {
            return Err(WindowStoreError::OperationsOpen { open });
        }
        Ok(wire
            .operations
            .clone()
            .filter(|section| !section.is_empty()))
    }

    fn prune(wire: &mut WireFile, now_ms: u64) {
        prune_section(wire, now_ms);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetentionMode {
    Durable,
    Ephemeral,
}

fn validate_section(wire: &WireFile, mode: RetentionMode) -> Result<(), WindowStoreError> {
    if wire.version < super::store::WIRE_VERSION_OPERATIONS && has_content(wire) {
        return Err(invalid(format!(
            "operation records, floors, observations and authorization links require wire \
             version {}",
            super::store::WIRE_VERSION_OPERATIONS
        )));
    }
    for auth in &wire.authorizations {
        let disposition_ok = match auth.disposition {
            None => true,
            Some(Disposition::Used) => auth.state == AuthorizationState::Used,
            Some(Disposition::Unused) => {
                matches!(
                    auth.state,
                    AuthorizationState::Expired | AuthorizationState::Invalidated
                ) && auth.claimed_ms.is_none()
            }
        };
        let release_ok = auth.native_release.is_none_or(|row| match row.class {
            ReleaseClass::ProvedUnspent | ReleaseClass::RetiredUnused => {
                row.bound == ReleaseBound::Always && row.observed_ledger.is_none()
            }
            ReleaseClass::Settled | ReleaseClass::Unknown => true,
        });
        let link_ok = auth.operation.is_none_or(|link| {
            link.attempt_index >= 1
                && usize::try_from(link.attempt_index).is_ok_and(|index| index <= MAX_ATTEMPTS)
        });
        if !disposition_ok || !release_ok || !link_ok {
            return Err(invalid(
                "an authorization's operation link, disposition or release row disagrees with \
                 its state",
            ));
        }
    }
    let ephemeral = mode == RetentionMode::Ephemeral;
    if ephemeral
        && (wire.version < super::store::WIRE_VERSION_OPERATION_PROVENANCE
            || wire.chain_scope != Some(ChainScope::for_chain(Caip2::Testnet)))
    {
        return Err(invalid("ephemeral operations require standard testnet"));
    }
    let Some(section) = &wire.operations else {
        return Ok(());
    };
    if ephemeral && !section.tombstones.is_empty() {
        return Err(invalid("ephemeral operations cannot retain tombstones"));
    }
    if section.tombstones.len() > TOMBSTONES_MAX {
        return Err(invalid("the window holds more tombstones than it keeps"));
    }
    let mut ids = std::collections::HashSet::new();
    let mut business_ids = std::collections::HashSet::new();
    for record in &section.records {
        let duplicate = !ids.insert(record.id)
            || match (mode, &record.business_id) {
                (RetentionMode::Durable, Some(id)) => !business_ids.insert(id.as_str()),
                (RetentionMode::Durable, None) => {
                    return Err(invalid("a retained operation requires a business id"));
                }
                (RetentionMode::Ephemeral, Some(_)) => {
                    return Err(invalid(
                        "an ephemeral operation cannot retain a business id",
                    ));
                }
                (RetentionMode::Ephemeral, None) => false,
            };
        if duplicate {
            return Err(invalid("an operation identity or business id repeats"));
        }
        let prov = provenance::resolve(record.provenance, Some(record.chain_id), wire.chain_scope)?;
        if ephemeral && (prov.requirements()?.is_protected() || prov.chain() != Caip2::Testnet) {
            return Err(invalid("ephemeral operations require standard testnet"));
        }
        validate_record(record)?;
    }
    for tombstone in &section.tombstones {
        let Some(business_id) = &tombstone.business_id else {
            return Err(invalid(
                "a retained operation tombstone requires a business id",
            ));
        };
        if !ids.insert(tombstone.id)
            || !business_ids.insert(business_id.as_str())
            || !tombstone.state.is_terminal()
            || !tombstone
                .result
                .as_ref()
                .is_none_or(OperationResult::well_formed)
        {
            return Err(invalid("an operation tombstone repeats or is not terminal"));
        }
        provenance::resolve(tombstone.provenance, None, wire.chain_scope)?;
    }
    Ok(())
}

fn serialized_len<T: Serialize>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |bytes| bytes.len())
}

#[allow(
    clippy::too_many_lines,
    reason = "one pass over every bound and invariant of a record"
)]
fn validate_record(record: &WireOperation) -> Result<(), WindowStoreError> {
    let bad = |detail: &str| Err(invalid(format!("an operation record {detail}")));
    if record.profile.is_empty() || record.profile.len() > NAME_MAX {
        return bad("names no valid profile");
    }
    if record.history.is_empty()
        || record.history.len() > HISTORY_MAX
        || record.history[0].from.is_some()
        || record.history[0].to != OperationState::Prepared
        || record.history.last().map(|entry| entry.to) != Some(record.state)
        || record.history.iter().any(|entry| {
            entry
                .evidence
                .as_ref()
                .is_some_and(|text| !text.fits(HISTORY_EVIDENCE_MAX))
        })
    {
        return bad("holds a history that disagrees with its state or bounds");
    }
    if record.commit_ids.len() > COMMIT_IDS_MAX
        || (record.state.is_waiting() && record.commit_ids.len() > WAITING_COMMIT_IDS_MAX)
    {
        return bad("holds more commit identifiers than its state admits");
    }
    if record.state.is_terminal() != record.closed_at_ms.is_some() {
        return bad("has a closing time that disagrees with its state");
    }
    if record
        .envelope_xdr
        .as_ref()
        .is_some_and(|xdr| xdr.len() > ENVELOPE_XDR_MAX)
        || serialized_len(&record.intent) > INTENT_SLOT_MAX
        || record
            .prepared_decision
            .as_ref()
            .is_some_and(|decision| serialized_len(decision) > PREPARED_DECISION_MAX)
        || serialized_len(&record.holds) > HOLDS_MAX
        || !record
            .result
            .as_ref()
            .is_none_or(OperationResult::well_formed)
    {
        return bad("exceeds an allowance");
    }
    if let Some(OperationAuthority::Approval { approval_nonce, .. }) = &record.authority
        && approval_nonce.len() > APPROVAL_NONCE_MAX
    {
        return bad("holds an approval nonce above its allowance");
    }
    if record.attempts.len() > MAX_ATTEMPTS {
        return bad("holds more attempts than it may make");
    }
    let mut seqs = std::collections::HashSet::new();
    for (position, attempt) in record.attempts.iter().enumerate() {
        if usize::try_from(attempt.index).ok() != Some(position + 1) {
            return bad("numbers its attempts out of order");
        }
        if attempt.request_id.is_empty()
            || attempt.request_id.len() > REQUEST_ID_MAX
            || attempt.exposure.as_ref().is_some_and(|exposure| {
                !exposure.identity.well_formed()
                    || exposure
                        .source
                        .as_deref()
                        .is_some_and(|source| !account_id_shaped(source))
            })
            || attempt
                .decision
                .as_ref()
                .and_then(|decision| decision.failure_code.as_deref())
                .is_some_and(|code| !code_fits(code))
            || attempt.agreed_outcome.as_ref().is_some_and(|outcome| {
                !outcome.status.fits(ENDPOINT_TEXT_MAX) || !outcome.result_xdr.fits(RESULT_XDR_MAX)
            })
            || attempt.recovery.as_ref().is_some_and(|r| !r.fits())
        {
            return bad("holds an attempt outside its bounds");
        }
        if let Some(decision) = &attempt.decision {
            let proved = match attempt.outcome {
                Some(OperationState::Succeeded) => {
                    attempt.agreed_outcome.is_some() && decision.fee_charged.is_none()
                }
                Some(OperationState::Failed) => {
                    attempt.agreed_outcome.is_some()
                        && decision.fee_charged.is_some_and(|fee| fee >= 0)
                }
                Some(OperationState::NotIncluded) => {
                    attempt.not_included.is_some()
                        && attempt.sequence_released.is_some()
                        && decision.fee_charged.is_none()
                }
                _ => false,
            };
            if !proved || !record.commit_ids.contains(&decision.commit_id) {
                return bad("holds a recovery decision without its committed proof");
            }
        }
        if attempt.evidence.len() > MAX_EVIDENCE_ROWS
            || attempt.evidence.iter().any(|row| {
                !row.answer.fits()
                    || row.evidence_seq == 0
                    || row.evidence_seq > record.evidence_committed_seq
                    || !seqs.insert(row.evidence_seq)
            })
        {
            return bad("holds evidence rows outside its sequence or bounds");
        }
    }
    Ok(())
}

/// Prunes tombstones, then compacts terminal records past retention or above
/// the terminal cap. A record compacts only when every authorization it
/// links has a release row and no unresolved mainnet classic pair remains;
/// the linked authorizations ordinary pruning would
/// drop are removed through [`remove_authorizations`]. A compacted record
/// without a business id is removed and leaves no tombstone.
fn prune_section(wire: &mut WireFile, now_ms: u64) {
    let Some(section) = wire.operations.as_mut() else {
        return;
    };
    section.tombstones.retain(|tombstone| {
        tombstone
            .closed_at_ms
            .saturating_add(TOMBSTONE_RETENTION_MS)
            > now_ms
    });

    // A record whose committed decision still owes its receipt projection
    // stays until that acknowledgement, whatever its age. A checked success
    // stays while a total debit of its attempt awaits the final marker, since
    // the success is the evidence for that marker.
    let eligible = |wire: &WireFile, record: &WireOperation| {
        record.state.is_terminal()
            && !record.attempts.iter().any(|attempt| {
                attempt
                    .decision
                    .as_ref()
                    .is_some_and(|decision| !decision.projected)
                    || (attempt.decision.is_some()
                        && attempt.outcome == Some(OperationState::Succeeded)
                        && super::store::total_awaits_final(wire, attempt.authorization_id))
            })
            && !wire.authorizations.iter().any(|auth| {
                auth.operation
                    .is_some_and(|link| link.operation_id == record.id)
                    && (auth.native_release.is_none()
                        || super::ledger::unresolved_classic(auth, &wire.pair_releases))
            })
    };
    let mut compact: Vec<OperationId> = records(wire)
        .iter()
        .filter(|record| {
            eligible(wire, record)
                && record
                    .closed_at_ms
                    .is_some_and(|closed| closed.saturating_add(TERMINAL_RETENTION_MS) <= now_ms)
        })
        .map(|record| record.id)
        .collect();
    let terminal_kept = records(wire)
        .iter()
        .filter(|record| record.state.is_terminal() && !compact.contains(&record.id))
        .count();
    if terminal_kept > TERMINAL_RECORDS_MAX {
        let mut candidates: Vec<(u64, OperationId)> = records(wire)
            .iter()
            .filter(|record| eligible(wire, record) && !compact.contains(&record.id))
            .map(|record| {
                (
                    record.closed_at_ms.unwrap_or(record.updated_at_ms),
                    record.id,
                )
            })
            .collect();
        candidates.sort();
        compact.extend(
            candidates
                .into_iter()
                .take(terminal_kept - TERMINAL_RECORDS_MAX)
                .map(|(_, id)| id),
        );
    }
    if !compact.is_empty() {
        let cutoff = now_ms.saturating_sub(super::store::RETENTION_MS);
        remove_authorizations(wire, |auth| {
            auth.operation
                .is_some_and(|link| compact.contains(&link.operation_id))
                && super::ledger::prunable(auth, cutoff, now_ms)
        });
        let section = section_mut(wire);
        let mut kept = Vec::with_capacity(section.records.len());
        for record in std::mem::take(&mut section.records) {
            if compact.contains(&record.id) {
                // An ephemeral record has no business id to retain, so it
                // leaves the memory image without a tombstone.
                if record.business_id.is_some() {
                    section.tombstones.push(record.tombstone());
                }
            } else {
                kept.push(record);
            }
        }
        section.records = kept;
    }
    let section = section_mut(wire);
    if section.tombstones.len() > TOMBSTONES_MAX {
        section
            .tombstones
            .sort_by_key(|tombstone| tombstone.closed_at_ms);
        let excess = section.tombstones.len() - TOMBSTONES_MAX;
        section.tombstones.drain(..excess);
    }
    if section.is_empty() {
        wire.operations = None;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Facade inputs and results
// ─────────────────────────────────────────────────────────────────────────────

/// The limit a new record or an attempt's envelope exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityDetail {
    /// The envelope exceeds [`ENVELOPE_XDR_MAX`] base64 bytes.
    EnvelopeSize,
    /// The committed image reached [`FILE_THRESHOLD`] bytes.
    FileSize,
    /// The serialized intent slot exceeds [`INTENT_SLOT_MAX`] bytes.
    IntentSize,
    /// The serialized record exceeds [`RECORD_MAX`] bytes.
    RecordSize,
    /// [`MAX_WAITING_OPERATIONS`] operations already wait.
    WaitingOperations,
}

impl CapacityDetail {
    /// The detail's wire label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::EnvelopeSize => "envelope_size",
            Self::FileSize => "file_size",
            Self::IntentSize => "intent_size",
            Self::RecordSize => "record_size",
            Self::WaitingOperations => "waiting_operations",
        }
    }
}

impl std::fmt::Display for CapacityDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// What [`OperationRecorder::open`] records for an unknown business id or an
/// ephemeral operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRequest {
    /// The caller's business id; `None` selects process-local ephemeral state
    /// on standard testnet.
    pub business_id: Option<BusinessId>,
    /// The entry point.
    pub tool: OperationTool,
    /// The value call.
    pub kind: OperationKind,
    /// The intent the id is bound to.
    pub intent: IntentSlot,
    /// The prepared envelope of an `Envelope` record, or the envelope built
    /// for a `Canonical` record's first attempt; absent for x402.
    pub envelope_xdr: Option<String>,
    /// The prepared decision, for audit and status; at most 1,024 serialized
    /// bytes.
    pub prepared_decision: Option<serde_json::Value>,
    /// The deciding rule's lifetime in milliseconds; absent means the
    /// mainnet policy-authority lifetime.
    pub rule_ttl_ms: Option<u64>,
}

/// The result of [`OperationRecorder::open`].
#[derive(Debug)]
pub enum OpenOutcome {
    /// The id was unknown; a `Prepared` record was committed.
    New(OperationHandle),
    /// The id names a record or tombstone with the same intent in a state
    /// that does no further work; nothing was done for it.
    Replay(OperationView),
    /// The id names a waiting record inside its window, or an `Authorized`
    /// or `NotIncluded` record inside its execution window.
    Resumable(OperationHandle),
    /// The id names a record or tombstone with another intent digest or slot
    /// kind; the caller refuses with `operation.business_id_conflict`.
    Conflict,
}

/// The result of [`OperationRecorder::lookup`]: what a retained business id
/// names, before any comparison with a request's intent.
#[derive(Debug)]
pub enum LookupOutcome {
    /// A record or tombstone in a state that does no further work.
    Replay(OperationView),
    /// A waiting record inside its window, or an `Authorized` or
    /// `NotIncluded` record inside its execution window.
    Resumable(OperationHandle),
}

impl LookupOutcome {
    /// The slot kind and intent digest the business id is bound to.
    #[must_use]
    pub fn binding(&self) -> (SlotKind, [u8; 32]) {
        match self {
            Self::Replay(view) => (view.slot_kind, view.intent_digest),
            Self::Resumable(handle) => (handle.intent().kind(), handle.intent().intent_digest()),
        }
    }
}

/// The envelope an attempt signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptEnvelope {
    /// The envelope in base64; at most [`ENVELOPE_XDR_MAX`] bytes.
    pub xdr: String,
    /// The unsigned envelope's digest.
    pub unsigned_envelope_sha256: [u8; 32],
}

/// The authorization an attempt runs under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptAuthorization {
    /// The open authorization already linked to the operation's next
    /// attempt.
    Linked,
    /// A mint under the window lock, linked to the next attempt. Open
    /// authorizations the operation links are retired in the same commit.
    Mint(Box<MintRequest>),
}

/// What [`OperationRecorder::begin_attempt`] opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptRequest {
    /// The envelope of a classic attempt; absent for x402.
    pub envelope: Option<AttemptEnvelope>,
    /// The authorization source.
    pub authorization: AttemptAuthorization,
    /// The latest send time the caller allows, in Unix milliseconds; the
    /// attempt's send-by is at most the authorization's expiry.
    pub send_by_ms: u64,
}

/// The committed start of an attempt.
#[derive(Debug)]
pub struct AttemptStarted {
    /// The attempt's index, starting at 1.
    pub attempt_index: u32,
    /// The authorization the attempt runs under.
    pub authorization_id: AuthorizationId,
    /// The mint's record, when the attempt minted.
    pub minted: Option<MintedRecord>,
    /// The attempt's send-by time, in Unix milliseconds.
    pub send_by_ms: u64,
    /// The commit that opened the attempt.
    pub commit_id: CommitId,
}

/// What a transition records beside the state change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransitionEvidence {
    /// The history entry's evidence text; at most 128 serialized bytes are
    /// kept, a longer text keeps its digest.
    pub note: Option<String>,
    /// The operation's result.
    pub result: Option<OperationResult>,
    /// The agreed outcome of the current attempt.
    pub agreed_outcome: Option<AgreedOutcome>,
    /// The non-inclusion proof `NotIncluded` requires.
    pub not_included: Option<NotIncludedProof>,
    /// The current attempt's recovery state.
    pub recovery: Option<RecoveryUpdate>,
    /// The acknowledged operator clear that `SentOutcomeUnknown` to
    /// `Cancelled` requires.
    pub clear: Option<ClearForm>,
    /// The submitter proved that no send of the attempt's payload started.
    /// A `Sending` to `NotSent` transition then writes the attempt's `Always`
    /// row of class `proved_unspent` also after a committed exposure; every
    /// other transition ignores it.
    pub send_never_started: bool,
}

/// How an operator clear of an unknown outcome releases the native
/// reservation of the last exposed attempt, in the clear's commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearForm {
    /// The operator acknowledged an exposure without a time bound: an
    /// `Always` row of class `unknown`.
    Untimed,
    /// The exposure carries a `max_time`: a `CloseTime` row of class
    /// `unknown` at that time in milliseconds.
    Timed,
}

impl ClearForm {
    /// Returns `Timed` for a positive `max_time` and `Untimed` for zero.
    #[must_use]
    pub fn for_max_time(max_time: u64) -> Self {
        if max_time > 0 {
            Self::Timed
        } else {
            Self::Untimed
        }
    }
}

/// One evidence row a recovery pass offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRowInput {
    /// The answering endpoint.
    pub endpoint: EvidenceEndpoint,
    /// The ledger the endpoint reported.
    pub observed_ledger: u32,
    /// The answer.
    pub answer: EvidenceAnswer,
    /// The answer's digest.
    pub digest: [u8; 32],
}

/// The first proof that an attempt's sequence was released.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequenceReleaseInput {
    /// The primary endpoint's release ledger.
    pub primary_ledger: u32,
    /// The witness endpoint's release ledger.
    pub witness_ledger: u32,
    /// The release's minimum close time, in Unix milliseconds.
    pub min_close_time_ms: u64,
}

/// Authenticated recovery material for a claim or exposure without a recoverable operation attempt.
/// Its key is the authorization or original signed identity, never an invented operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DetachedRecovery {
    #[serde(with = "hex32")]
    pub(super) key: [u8; 32],
    pub(super) authorization: Option<AuthorizationId>,
    pub(super) operation: Option<OperationLink>,
    pub(super) binding: Option<DomainBinding>,
    pub(super) source: String,
    pub(super) sequence: i64,
    pub(super) max_time: Option<u64>,
    #[serde(with = "hex32")]
    pub(super) tx_hash: [u8; 32],
    #[serde(with = "super::ledger::opt_hex32")]
    pub(super) signed: Option<[u8; 32]>,
    pub(super) send_by_ms: u64,
    pub(super) pre_exposure_ledger: Option<u32>,
    pub(super) approval_nonce: Option<String>,
    pub(super) run: Option<super::WireRecoveryRun>,
    pub(super) decision: Option<DetachedDecision>,
    pub(super) sequence_release: Option<SequenceReleaseInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DetachedDecision {
    pub(super) checked: WireDecision,
    pub(super) state: OperationState,
    pub(super) outcome: WireAgreedOutcome,
}

/// Receipt repair for a subject that has no business operation.
#[derive(Debug, Clone)]
pub(crate) struct DetachedProjection {
    pub(crate) subject: [u8; 32],
    pub(crate) commit: CommitId,
    pub(crate) projection: CheckedReceiptProjection,
    pub(crate) state: OperationState,
    pub(crate) ledger: u32,
}

impl DetachedRecovery {
    pub(super) fn identity(
        &self,
    ) -> Option<stellar_agent_core::profile::receipt::EnvelopeIdentity> {
        use stellar_agent_core::profile::receipt::EnvelopeIdentity;
        match self.binding {
            Some(DomainBinding::Transaction {
                unsigned_envelope_sha256,
                ..
            }) => Some(EnvelopeIdentity::Unsigned(unsigned_envelope_sha256)),
            _ => self.signed.map(EnvelopeIdentity::LegacySigned),
        }
    }

    pub(super) fn recovery_binding(&self) -> Option<String> {
        let encoded = serde_json::to_vec(&(
            self.key,
            &self.source,
            self.sequence,
            self.max_time,
            self.tx_hash,
            self.identity(),
        ))
        .ok()?;
        Some(stellar_agent_core::hex::encode(&Sha256::digest(encoded)))
    }

    fn projection(&self) -> Option<DetachedProjection> {
        let decision = self.decision.as_ref()?;
        let signed = self.signed?;
        let status = match decision.state {
            OperationState::Succeeded => ReceiptStatus::Success,
            OperationState::Failed => ReceiptStatus::Failed {
                code: decision.checked.failure_code.clone()?,
            },
            _ => return None,
        };
        let unsigned = match self.identity()? {
            stellar_agent_core::profile::receipt::EnvelopeIdentity::Unsigned(hash) => Some(hash),
            stellar_agent_core::profile::receipt::EnvelopeIdentity::LegacySigned(_) => None,
        };
        Some(DetachedProjection {
            subject: self.key,
            commit: decision.checked.commit_id,
            state: decision.state,
            ledger: decision.outcome.ledger,
            projection: CheckedReceiptProjection::new(
                stellar_agent_core::hex::encode(&signed),
                stellar_agent_core::hex::encode(&self.tx_hash),
                self.source.clone(),
                self.sequence,
                self.max_time.unwrap_or(0),
                decision.outcome.ledger,
                status,
                Some(decision.outcome.ledger),
                self.approval_nonce.clone(),
                decision.checked.commit_id.to_hex(),
            )
            .with_envelope_identity(unsigned, signed),
        })
    }
}

/// Reconstructs only subjects supported by authenticated authorization or reservation material.
/// An authorization whose authenticated time bounds conflict with its consumption or a window
/// row also blocks the row-only fallback for the same transaction hash.
pub(super) fn detached_subjects(wire: &WireFile, tx: Option<&[u8; 32]>) -> Vec<DetachedRecovery> {
    use stellar_agent_core::profile::receipt::EnvelopeIdentity;
    let outcome_checked =
        |chain: ChainScope, source: &str, sequence: i64, identity: EnvelopeIdentity| {
            wire.pair_releases.iter().any(|release| {
                release.outcome_checked
                    && release.chain == chain
                    && release.source == source
                    && release.sequence == sequence
                    && release.identity == identity
            })
        };
    let mut subjects = wire.detached_recovery.clone();
    let mut conflicted_tx: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    for auth in &wire.authorizations {
        if !auth.chain.is_mainnet() {
            continue;
        }
        let DomainBinding::Transaction {
            tx_hash,
            source,
            sequence,
            max_time,
            unsigned_envelope_sha256,
        } = &auth.binding
        else {
            continue;
        };
        if auth.claimed_ms.is_none() && auth.consumption.is_none() {
            continue;
        }
        if outcome_checked(
            ChainScope::for_chain(auth.chain),
            source,
            *sequence,
            EnvelopeIdentity::Unsigned(*unsigned_envelope_sha256),
        ) {
            continue;
        }
        if records(wire)
            .iter()
            .flat_map(|record| &record.attempts)
            .any(|attempt| attempt.authorization_id == auth.id && attempt.exposure.is_some())
        {
            continue;
        }
        let key = *auth.id.as_bytes();
        if subjects.iter().any(|subject| subject.key == key) {
            continue;
        }
        let auth_chain = ChainScope::for_chain(auth.chain);
        let consumption = match &auth.consumption {
            Some(super::ledger::ConsumptionBinding::Transaction(value)) => Some(value),
            _ => None,
        };
        let mut bound = *max_time;
        if let Some(value) = consumption {
            if value.source != *source
                || value.sequence != *sequence
                || value.tx_hash != *tx_hash
                || value.chain_scope.is_some_and(|scope| scope != auth_chain)
                || bound.is_some_and(|stored| stored != value.max_time)
            {
                conflicted_tx.insert(*tx_hash);
                continue;
            }
            bound = Some(value.max_time);
        }
        let old_id = auth.reservation.map(|id| id.to_hex());
        let signed = consumption.map(|value| value.envelope_hash);
        let signed_hex = signed
            .as_ref()
            .map(|bytes| stellar_agent_core::hex::encode(bytes));
        let tx_hex = stellar_agent_core::hex::encode(tx_hash);
        let mut bound_conflict = false;
        for row in wire.entries.iter().flat_map(|bucket| &bucket.records) {
            if row.chain_scope.or(wire.chain_scope) != Some(auth_chain)
                || row.source != *source
                || row.sequence != *sequence
                || row.tx_hash != tx_hex
                || row.id.is_empty()
                || old_id.as_deref() == Some(row.id.as_str())
                || row.authorization_id.is_some_and(|linked| linked != auth.id)
                || row
                    .unsigned_envelope_sha256
                    .is_some_and(|stored| stored != *unsigned_envelope_sha256)
                || signed_hex.as_deref().is_some_and(|hex| row.id != hex)
                || signed.is_some_and(|digest| {
                    row.signed_envelope_sha256
                        .is_some_and(|stored| stored != digest)
                })
            {
                continue;
            }
            if bound.is_some_and(|stored| stored != row.max_time) {
                bound_conflict = true;
                break;
            }
            bound = Some(row.max_time);
        }
        if bound_conflict {
            conflicted_tx.insert(*tx_hash);
            continue;
        }
        let send_by_ms = auth
            .operation
            .and_then(|link| {
                records(wire)
                    .iter()
                    .find(|record| record.id == link.operation_id)
                    .and_then(|record| {
                        record
                            .attempts
                            .iter()
                            .find(|attempt| attempt.index == link.attempt_index)
                    })
                    .map(|attempt| attempt.send_by_ms)
            })
            .unwrap_or(auth.expires_ms);
        subjects.push(DetachedRecovery {
            key,
            authorization: Some(auth.id),
            operation: auth.operation,
            binding: Some(auth.binding.clone()),
            source: source.clone(),
            sequence: *sequence,
            max_time: bound,
            tx_hash: *tx_hash,
            signed,
            send_by_ms,
            pre_exposure_ledger: None,
            approval_nonce: auth.approval_nonce.clone(),
            run: None,
            decision: None,
            sequence_release: None,
        });
    }
    if let Some(chain) = wire.chain_scope.filter(|scope| scope.chain().is_mainnet()) {
        for row in wire.entries.iter().flat_map(|bucket| &bucket.records) {
            let (Ok(signed), Ok(tx_hash)) = (
                stellar_agent_core::hex::decode_hex32(&row.id),
                stellar_agent_core::hex::decode_hex32(&row.tx_hash),
            ) else {
                continue;
            };
            let identity = row.unsigned_envelope_sha256.map_or(
                EnvelopeIdentity::LegacySigned(signed),
                EnvelopeIdentity::Unsigned,
            );
            if row.source.is_empty()
                || row.chain_scope.or(wire.chain_scope) != Some(chain)
                || row.signed_envelope_sha256.is_some_and(|stored| stored != signed)
                || conflicted_tx.contains(&tx_hash)
                || outcome_checked(chain, &row.source, row.sequence, identity)
                || subjects
                    .iter()
                    .any(|subject| subject.tx_hash == tx_hash || subject.signed == Some(signed))
                || records(wire)
                    .iter()
                    .flat_map(|record| &record.attempts)
                    .any(|attempt| {
                        matches!(
                            attempt.exposure.as_ref().map(|exposure| &exposure.identity),
                            Some(ExposureIdentity::Classic { tx_hash: hash, .. }) if *hash == tx_hash
                        )
                    })
            {
                continue;
            }
            subjects.push(DetachedRecovery {
                key: signed,
                authorization: row.authorization_id,
                operation: None,
                binding: row
                    .unsigned_envelope_sha256
                    .map(|unsigned_envelope_sha256| DomainBinding::Transaction {
                        unsigned_envelope_sha256,
                        tx_hash,
                        source: row.source.clone(),
                        sequence: row.sequence,
                        max_time: Some(row.max_time),
                    }),
                source: row.source.clone(),
                sequence: row.sequence,
                max_time: Some(row.max_time),
                tx_hash,
                signed: Some(signed),
                send_by_ms: row.pending_since_ms,
                pre_exposure_ledger: None,
                approval_nonce: None,
                run: None,
                decision: None,
                sequence_release: None,
            });
        }
    }
    subjects.retain(|subject| tx.is_none_or(|hash| *hash == subject.tx_hash));
    subjects
}

/// What [`OperationRecorder::record_evidence`] commits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceInput {
    /// The attempt snapshot required before applying a network evaluation.
    pub expected_attempt: Option<RecoveryAttempt>,
    /// New rows, at most [`MAX_EVIDENCE_ROWS`]; a duplicate is a no-op.
    pub rows: Vec<EvidenceRowInput>,
    /// The first sequence release; a later one is ignored.
    pub sequence_released: Option<SequenceReleaseInput>,
    /// The attempt's replaceable recovery state.
    pub recovery: Option<RecoveryUpdate>,
    /// The pass's chain observation.
    pub observation: Option<WindowObservation>,
}

/// A capability to continue one operation, from [`OperationRecorder::open`].
#[derive(Debug, Clone)]
pub struct OperationHandle {
    id: OperationId,
    business_id: Option<BusinessId>,
    provenance: OperationProvenance,
    state: OperationState,
    kind: OperationKind,
    intent: IntentSlot,
    envelope_xdr: Option<String>,
    attempts: u32,
    waiting_expires_at_ms: u64,
    execution_expires_at_ms: Option<u64>,
}

impl OperationHandle {
    fn of(record: &WireOperation) -> Self {
        Self {
            id: record.id,
            business_id: record.business_id.clone(),
            provenance: provenance::normalized(record.provenance),
            state: record.state,
            kind: record.kind,
            intent: record.intent.clone(),
            envelope_xdr: record.envelope_xdr.clone(),
            attempts: u32::try_from(record.attempts.len()).unwrap_or(u32::MAX),
            waiting_expires_at_ms: record.waiting_expires_at_ms,
            execution_expires_at_ms: record.execution_expires_at_ms,
        }
    }

    /// The operation's identity.
    #[must_use]
    pub fn id(&self) -> OperationId {
        self.id
    }

    /// The business id, or `None` for an ephemeral operation.
    #[must_use]
    pub fn business_id(&self) -> Option<&BusinessId> {
        self.business_id.as_ref()
    }

    /// Normalized opening chain and protection provenance.
    #[must_use]
    pub const fn provenance(&self) -> OperationProvenance {
        self.provenance
    }

    /// Refuses a commit presenting another id or targeting an ephemeral record.
    ///
    /// # Errors
    /// [`WindowStoreError::BusinessIdMismatch`] when `presented` does not match.
    pub fn require_business_id(&self, presented: &BusinessId) -> Result<(), WindowStoreError> {
        if self.business_id.as_ref() == Some(presented) {
            Ok(())
        } else {
            Err(WindowStoreError::BusinessIdMismatch)
        }
    }

    /// The state when the handle was issued.
    #[must_use]
    pub fn state(&self) -> OperationState {
        self.state
    }

    /// The value call.
    #[must_use]
    pub fn kind(&self) -> OperationKind {
        self.kind
    }

    /// The stored intent slot.
    #[must_use]
    pub fn intent(&self) -> &IntentSlot {
        &self.intent
    }

    /// The stored envelope text, which a resumed `Envelope` record reuses.
    #[must_use]
    pub fn envelope_xdr(&self) -> Option<&str> {
        self.envelope_xdr.as_deref()
    }

    /// The stored unsigned envelope digest of an `Envelope` record.
    #[must_use]
    pub fn unsigned_envelope_sha256(&self) -> Option<[u8; 32]> {
        match &self.intent {
            IntentSlot::Envelope {
                unsigned_envelope_sha256,
                ..
            } => Some(*unsigned_envelope_sha256),
            IntentSlot::Canonical { .. } | IntentSlot::X402 { .. } => None,
        }
    }

    /// The number of attempts made.
    #[must_use]
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// The end of the waiting window, in Unix milliseconds.
    #[must_use]
    pub fn waiting_expires_at_ms(&self) -> u64 {
        self.waiting_expires_at_ms
    }

    /// The end of the execution window, in Unix milliseconds, once an
    /// authority stands.
    #[must_use]
    pub fn execution_expires_at_ms(&self) -> Option<u64> {
        self.execution_expires_at_ms
    }
}

/// What a classic commit's business id names, read with the envelope's
/// owners in [`OperationStatus::commit_binding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitTarget {
    /// A retained record and the digest of the unsigned envelope it binds;
    /// `None` for an x402 record, which binds no envelope.
    Record {
        /// The record.
        view: OperationView,
        /// The digest of the unsigned envelope the record binds.
        envelope_sha256: Option<[u8; 32]>,
    },
    /// A tombstone, which keeps its slot kind and intent digest but no
    /// envelope binding.
    Tombstone(OperationView),
}

/// The facts of one window read a classic commit compares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitBinding {
    /// The record or tombstone under the commit's business id.
    pub target: Option<CommitTarget>,
    /// Every retained record that binds the commit's envelope. Two records
    /// under different ids bind the same bytes when two preparations of one
    /// intent build at the same sequence and second.
    pub owners: Vec<OperationView>,
}

/// A read-only view of one retained or ephemeral record or tombstone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationView {
    /// The operation's identity.
    pub operation_id: OperationId,
    /// The business id, or `None` for an ephemeral operation.
    pub business_id: Option<BusinessId>,
    /// Normalized stored provenance under which the operation opened.
    pub provenance: OperationProvenance,
    /// The state.
    pub state: OperationState,
    /// The entry point; absent for a tombstone.
    pub tool: Option<OperationTool>,
    /// The value call; absent for a tombstone.
    pub kind: Option<OperationKind>,
    /// The intent slot's kind.
    pub slot_kind: SlotKind,
    /// The intent digest.
    pub intent_digest: [u8; 32],
    /// The number of attempts made; zero for a tombstone.
    pub attempts: u32,
    /// The result.
    pub result: Option<OperationResult>,
    /// When the record opened; absent for a tombstone.
    pub created_at_ms: Option<u64>,
    /// When the record closed.
    pub closed_at_ms: Option<u64>,
    /// The end of the waiting window; absent for a tombstone.
    pub waiting_expires_at_ms: Option<u64>,
    /// The end of the execution window, once an authority stands.
    pub execution_expires_at_ms: Option<u64>,
    /// Whether the record was compacted to a tombstone.
    pub compacted: bool,
    /// Whether recovery recorded history loss for an attempt.
    pub history_incomplete: bool,
    /// The payment destinations of a pay record; `None` for other kinds and
    /// for a tombstone.
    pub destinations: PaymentDestinations,
}

/// Authenticated progress of one retained classic exposure, from one window image.
/// Receipt contents and current display repair do not grant successor authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionProgress {
    /// The owning operation, whose current attempt may be later than `attempt`.
    pub operation: OperationView,
    /// The exposed attempt selected by the hash.
    pub attempt: u32,
    /// The authenticated transaction hash.
    pub tx_hash: [u8; 32],
    /// The exposed transaction's `max_time` in Unix seconds; zero for none.
    pub max_time: u64,
    /// Whether the selected attempt retains its exposure.
    pub exposure_present: bool,
    /// Whether ordinary evidence recovery is runnable at this read's time and configuration.
    pub outcome_recoverable: bool,
    /// Whether the checked decision needs projection, including a current status repair refusal.
    pub projection_pending: bool,
    /// The first missing authenticated receipt fact, when projection cannot be reconstructed.
    pub projection_missing_fact: Option<String>,
    /// Whether stored predecessor constraints permit trying a properly authorized successor.
    /// A suitable prospective authorization, current policy and envelope are still required;
    /// admission revalidates them and the predecessor under its mutation lock.
    /// A fresh Approval successor remains possible after a spent predecessor approval.
    pub retry_eligible: bool,
    /// The applicable existing refusal code when the predecessor does not permit a successor.
    pub retry_refusal: Option<String>,
    /// The selected attempt's retained endpoint disagreement count.
    pub disagreements: u8,
    /// The exact decision a current repair result can overlay.
    pub(crate) decision: Option<CommitId>,
    /// The authenticated exposure's envelope digest.
    pub(crate) envelope_sha256: [u8; 32],
    /// The authenticated exposure's receipt key.
    pub(crate) receipt: String,
}

impl SubmissionProgress {
    /// Whether the authenticated exposure names `envelope_hash`, the receipt
    /// key or envelope digest in 64 lowercase hex characters. A transaction
    /// hash alone does not bind an operation to a receipt.
    #[must_use]
    pub fn names_envelope(&self, envelope_hash: &str) -> bool {
        classic_names_envelope(&self.receipt, &self.envelope_sha256, envelope_hash)
    }
}

/// Whether a classic exposure's receipt key or envelope digest names
/// `envelope_hash`, 64 lowercase hex characters.
fn classic_names_envelope(receipt: &str, envelope_sha256: &[u8; 32], envelope_hash: &str) -> bool {
    receipt == envelope_hash || stellar_agent_core::hex::encode(envelope_sha256) == envelope_hash
}

/// The normalized stored provenance of the retained operation one of whose
/// attempts exposed `tx_hash` and names `envelope_hash`; `None` when no
/// attempt does. A tombstone keeps no exposure, so it links nothing.
pub(super) fn linked_provenance(
    wire: &WireFile,
    tx_hash: &[u8; 32],
    envelope_hash: &str,
) -> Option<OperationProvenance> {
    records(wire)
        .iter()
        .find(|record| {
            record.attempts.iter().any(|attempt| {
                matches!(
                    attempt.exposure.as_ref().map(|exposure| &exposure.identity),
                    Some(ExposureIdentity::Classic {
                        tx_hash: stored,
                        envelope_sha256,
                        receipt,
                        ..
                    }) if stored == tx_hash
                        && classic_names_envelope(receipt, envelope_sha256, envelope_hash)
                )
            })
        })
        .map(|record| provenance::normalized(record.provenance))
}

/// Whether the image retains protection evidence an unlinked exposure
/// cannot rule out: an operation record, tombstone or approval whose
/// normalized provenance is protected or invalid.
pub(super) fn retains_protected_provenance(wire: &WireFile) -> bool {
    let protected = |stored: Option<OperationProvenance>| {
        provenance::normalized(stored)
            .requirements()
            .map_or(true, |requirements| requirements.is_protected())
    };
    records(wire)
        .iter()
        .any(|record| protected(record.provenance))
        || tombstones(wire)
            .iter()
            .any(|tombstone| protected(tombstone.provenance))
        || wire.approvals.as_ref().is_some_and(|section| {
            section
                .records
                .iter()
                .any(|approval| protected(approval.provenance))
        })
}

/// The destinations of a pay record, from its validated canonical intent or
/// its stored envelope; `None` when neither holds payment terms.
fn record_destinations(record: &WireOperation) -> PaymentDestinations {
    use stellar_agent_core::approval::{ClassicIntent, IntentPayload};
    if record.kind != OperationKind::Pay {
        return PaymentDestinations::None;
    }
    match &record.intent {
        IntentSlot::Canonical { intent, .. } => {
            match serde_json::from_value::<ClassicIntent>(intent.clone()) {
                Ok(intent) => match intent.payload() {
                    IntentPayload::Pay { destination, .. } => {
                        PaymentDestinations::Single(destination.clone())
                    }
                    _ => PaymentDestinations::None,
                },
                Err(_) => PaymentDestinations::None,
            }
        }
        IntentSlot::Envelope { .. } => record.envelope_xdr.as_deref().map_or(
            PaymentDestinations::None,
            crate::operation_entry::envelope_result_destinations,
        ),
        IntentSlot::X402 { .. } => PaymentDestinations::None,
    }
}

impl OperationView {
    fn of_record(record: &WireOperation) -> Self {
        Self {
            operation_id: record.id,
            business_id: record.business_id.clone(),
            provenance: provenance::normalized(record.provenance),
            state: record.state,
            tool: Some(record.tool),
            kind: Some(record.kind),
            slot_kind: record.intent.kind(),
            intent_digest: record.intent.intent_digest(),
            attempts: u32::try_from(record.attempts.len()).unwrap_or(u32::MAX),
            result: record.result.clone(),
            created_at_ms: Some(record.created_at_ms),
            closed_at_ms: record.closed_at_ms,
            waiting_expires_at_ms: Some(record.waiting_expires_at_ms),
            execution_expires_at_ms: record.execution_expires_at_ms,
            compacted: false,
            history_incomplete: record.history_incomplete(),
            destinations: record_destinations(record),
        }
    }

    fn of_tombstone(tombstone: &WireTombstone) -> Self {
        Self {
            operation_id: tombstone.id,
            business_id: tombstone.business_id.clone(),
            provenance: provenance::normalized(tombstone.provenance),
            state: tombstone.state,
            tool: None,
            kind: None,
            slot_kind: tombstone.slot_kind,
            intent_digest: tombstone.intent_digest,
            attempts: 0,
            result: tombstone.result.clone(),
            created_at_ms: None,
            closed_at_ms: Some(tombstone.closed_at_ms),
            waiting_expires_at_ms: None,
            execution_expires_at_ms: None,
            compacted: true,
            history_incomplete: false,
            destinations: PaymentDestinations::None,
        }
    }
}

/// Appends an operation step's audit row durably, before the window write.
pub trait OperationAudit {
    /// Appends `entry`.
    ///
    /// # Errors
    ///
    /// The writer's failure as text, without key material. The step is then
    /// not committed.
    fn append(&mut self, entry: AuditEntry) -> Result<(), String>;
}

impl OperationAudit for stellar_agent_core::audit_log::AuditWriter {
    fn append(&mut self, entry: AuditEntry) -> Result<(), String> {
        self.write_entry(entry).map_err(|error| error.to_string())?;
        self.require_anchor_current()
            .map_err(|error| error.to_string())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The recorder
// ─────────────────────────────────────────────────────────────────────────────

enum RecorderBackend<'a> {
    Persisted(&'a PersistedWindowStore),
    Ephemeral(&'a mut EphemeralOperations),
}

/// Records the steps of a profile's operations in its window file or
/// process-local [`EphemeralOperations`].
///
/// Each persisted method takes the window lock once and commits at most one
/// generation. Audit rows are appended before the window write or publish; an
/// append failure returns `audit.append_failed` and commits nothing. A caller
/// that holds an audit writer acquired it before calling, because the writer
/// lock precedes the window lock.
///
/// The recorder keeps the state edges of every successful commit until
/// [`Self::take_committed`] moves them out.
pub struct OperationRecorder<'a> {
    backend: RecorderBackend<'a>,
    profile: &'a Profile,
    audit: &'a mut dyn OperationAudit,
    request_id: String,
    committed: CommittedBatch,
}

impl std::fmt::Debug for OperationRecorder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationRecorder")
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

/// One locked step: the store clock, the verified snapshot, its successor
/// and the step's audit rows.
pub(super) struct Session<'s> {
    pub(super) profile: &'s Profile,
    pub(super) now: u64,
    pub(super) original: &'s WireFile,
    pub(super) wire: WireFile,
    mint_expires: Option<u64>,
    /// The window-state lock the step runs under and its store, for the
    /// policy-pin comparison of a linked successor; `None` inside a
    /// consumption commit.
    held: Option<(&'s WindowStoreLock, &'s PersistedWindowStore)>,
    audit: AuditBatch<'s>,
    pub(super) changed: bool,
}

impl Session<'_> {
    /// Links the approval and records its waiting edge in this session.
    ///
    /// The waiting window ends at the earlier of the signed waiting expiry
    /// and the envelope's end, and `decision` becomes the prepare decision.
    pub(super) fn await_approval(
        &mut self,
        id: OperationId,
        approval_id: [u8; 32],
        facts: &super::approvals::PendingApprovalFacts,
        decision: PolicyDecision,
    ) -> Result<(), WindowStoreError> {
        let index = record_index(&self.wire, id)?;
        let record = &mut section_mut(&mut self.wire).records[index];
        if record.state != OperationState::Prepared
            || record
                .approval_record_id
                .is_some_and(|linked| linked != approval_id)
            || record.intent.intent_digest() != facts.intent_digest
        {
            return Err(approval_requires_prepared());
        }
        let decision = serde_json::to_value(decision)
            .map_err(|_| unexpected("the prepare decision does not serialize"))?;
        record.approval_record_id = Some(approval_id);
        record.prepared_decision = Some(decision);
        record.waiting_expires_at_ms = record
            .intent
            .envelope_end_ms()
            .map_or(facts.waiting_expires_at_ms, |end| {
                end.min(facts.waiting_expires_at_ms)
            });
        record.step(
            OperationState::AwaitingApproval,
            self.now,
            None,
            self.audit.commit,
        )?;
        self.audit.transition(
            record,
            None,
            Some(OperationState::Prepared),
            OperationState::AwaitingApproval.wire_name(),
        );
        self.changed = true;
        Ok(())
    }

    /// Sweeps expired authorizations, adopting the waiting records they
    /// link, then adopts waiting records whose linked authorization is
    /// open.
    fn sweep_and_adopt(&mut self) -> Result<(), WindowStoreError> {
        let swept = super::ledger::sweep_expired_with(&mut self.wire, self.now, self.audit.commit);
        for id in swept.adopted {
            if let Some(record) = records(&self.wire).iter().find(|record| record.id == id) {
                let from = record.history.last().and_then(|entry| entry.from);
                self.audit
                    .transition(record, None, from, OperationState::Authorized.wire_name());
            }
        }
        self.changed |= swept.swept;
        self.changed |= adopt_live(&mut self.wire, self.now, &mut self.audit)?;
        Ok(())
    }

    fn expire(&mut self, at_ms: u64) -> Result<usize, WindowStoreError> {
        let ended = expire_records(&mut self.wire, at_ms, &mut self.audit)?;
        self.changed |= ended > 0;
        Ok(ended)
    }

    /// Sweeps and adopts, applies the expiry edges at the store clock and
    /// prunes, so a lookup reads the states a write would act on.
    fn settle(&mut self) -> Result<(), WindowStoreError> {
        self.sweep_and_adopt()?;
        self.expire(self.now)?;
        prune_stale(&mut self.wire, self.now)
    }

    /// The record or tombstone `business_id` names, with its slot kind and
    /// intent digest.
    fn retained(&self, business_id: &BusinessId) -> Option<(SlotKind, [u8; 32], LookupOutcome)> {
        if let Some(record) = records(&self.wire)
            .iter()
            .find(|record| record.business_id.as_ref() == Some(business_id))
        {
            let found = if record.state.resumes() {
                LookupOutcome::Resumable(OperationHandle::of(record))
            } else {
                LookupOutcome::Replay(OperationView::of_record(record))
            };
            return Some((record.intent.kind(), record.intent.intent_digest(), found));
        }
        tombstones(&self.wire)
            .iter()
            .find(|tombstone| tombstone.business_id.as_ref() == Some(business_id))
            .map(|tombstone| {
                (
                    tombstone.slot_kind,
                    tombstone.intent_digest,
                    LookupOutcome::Replay(OperationView::of_tombstone(tombstone)),
                )
            })
    }

    fn open(&mut self, request: &OpenRequest) -> Result<OpenOutcome, WindowStoreError> {
        use OperationState as S;
        self.settle()?;
        if let Some(business_id) = &request.business_id
            && let Some((kind, digest, found)) = self.retained(business_id)
        {
            if kind != request.intent.kind() || digest != request.intent.intent_digest() {
                return Ok(OpenOutcome::Conflict);
            }
            return Ok(match found {
                LookupOutcome::Resumable(handle) => OpenOutcome::Resumable(handle),
                LookupOutcome::Replay(view) => OpenOutcome::Replay(view),
            });
        }
        let record = self.new_record(request)?;
        let handle = OperationHandle::of(&record);
        self.audit
            .transition(&record, None, None, S::Prepared.wire_name());
        section_mut(&mut self.wire).records.push(record);
        self.changed = true;
        Ok(OpenOutcome::New(handle))
    }

    fn new_record(&self, request: &OpenRequest) -> Result<WireOperation, WindowStoreError> {
        if request
            .envelope_xdr
            .as_ref()
            .is_some_and(|xdr| xdr.len() > ENVELOPE_XDR_MAX)
        {
            return Err(capacity(CapacityDetail::EnvelopeSize));
        }
        if serialized_len(&request.intent) > INTENT_SLOT_MAX {
            return Err(capacity(CapacityDetail::IntentSize));
        }
        if request
            .prepared_decision
            .as_ref()
            .is_some_and(|decision| serialized_len(decision) > PREPARED_DECISION_MAX)
        {
            return Err(invalid("a prepared decision exceeds its allowance"));
        }
        let waiting = records(&self.wire)
            .iter()
            .filter(|record| record.state.is_waiting())
            .count();
        if waiting >= MAX_WAITING_OPERATIONS {
            return Err(capacity(CapacityDetail::WaitingOperations));
        }
        // Measured after `settle` prunes the successor, so rows that aged out
        // in this step free their space.
        if serialized_len(&self.wire) >= FILE_THRESHOLD {
            return Err(capacity(CapacityDetail::FileSize));
        }
        let id = loop {
            let candidate = OperationId::random();
            if !records(&self.wire)
                .iter()
                .any(|record| record.id == candidate)
                && !tombstones(&self.wire)
                    .iter()
                    .any(|tombstone| tombstone.id == candidate)
            {
                break candidate;
            }
        };
        let ttl_ms = request.rule_ttl_ms.unwrap_or(
            stellar_agent_core::approval::MAINNET_POLICY_AUTHORITY_TTL_SECONDS.saturating_mul(1000),
        );
        let waiting_end = self.now.saturating_add(ttl_ms);
        if matches!(request.intent, IntentSlot::Canonical { .. })
            && self.now.checked_add(ttl_ms).is_none()
        {
            return Err(invalid("the canonical waiting interval overflows"));
        }
        let waiting_end = request
            .intent
            .envelope_end_ms()
            .map_or(waiting_end, |end| end.min(waiting_end));
        let profile = stellar_agent_core::profile::name::profile_name_for_approval(self.profile);
        if profile.is_empty() || profile.len() > NAME_MAX {
            return Err(invalid("the profile name exceeds its allowance"));
        }
        let requirements = self.profile.protection_requirements();
        let record = WireOperation {
            id,
            business_id: request.business_id.clone(),
            profile,
            chain_id: requirements.chain(),
            provenance: Some(OperationProvenance::for_requirements(requirements)),
            state: OperationState::Prepared,
            tool: request.tool,
            kind: request.kind,
            intent: request.intent.clone(),
            envelope_xdr: match request.intent {
                IntentSlot::X402 { .. } => None,
                IntentSlot::Envelope { .. } | IntentSlot::Canonical { .. } => {
                    request.envelope_xdr.clone()
                }
            },
            prepared_decision: request.prepared_decision.clone(),
            authority: None,
            approval_record_id: None,
            holds: Vec::new(),
            history: vec![HistoryEntry {
                from: None,
                to: OperationState::Prepared,
                at_ms: self.now,
                evidence: None,
            }],
            last_commit_id: Some(self.audit.commit),
            commit_ids: vec![self.audit.commit],
            evidence_committed_seq: 0,
            attempts: Vec::new(),
            result: None,
            created_at_ms: self.now,
            updated_at_ms: self.now,
            closed_at_ms: None,
            execution_expires_at_ms: None,
            waiting_expires_at_ms: waiting_end,
        };
        if serialized_len(&record) > RECORD_MAX {
            return Err(capacity(CapacityDetail::RecordSize));
        }
        Ok(record)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one locked step: the checks in their order, the mint and the commit of the attempt"
    )]
    fn begin(
        &mut self,
        handle: &OperationHandle,
        request: &AttemptRequest,
        request_id: &str,
    ) -> Result<AttemptStarted, WindowStoreError> {
        use OperationState as S;
        let id = handle.id;
        provenance::check_attempt(handle, Some(&self.wire), self.profile)?;
        self.sweep_and_adopt()?;
        let index = record_index(&self.wire, id)?;
        let record = &records(&self.wire)[index];
        if record.state.is_waiting()
            && record.waiting_expires_at_ms <= self.now
            && !super::approvals::keeps_waiting(
                &self.wire,
                record.id,
                record.approval_record_id,
                self.now,
            )
        {
            return Err(WindowStoreError::AuthorizationRefused {
                precondition: MainnetPrecondition::Expired,
            });
        }
        if let IntentSlot::Envelope {
            unsigned_envelope_sha256,
            ..
        } = &record.intent
            && let Some(envelope) = &request.envelope
            && envelope.unsigned_envelope_sha256 != *unsigned_envelope_sha256
        {
            return Err(WindowStoreError::BusinessIdConflict);
        }
        check_attempt_state(record, self.now)?;
        let from = record.state;
        if request_id.is_empty() || request_id.len() > REQUEST_ID_MAX {
            return Err(invalid("a request identifier exceeds its allowance"));
        }
        let successor = from == S::NotIncluded;
        let previous_auth = record
            .current_attempt()
            .map(|attempt| attempt.authorization_id);
        check_successor_proof(record)?;
        let permission = successor
            .then(|| {
                record
                    .current_attempt()
                    .and_then(|attempt| attempt.decision.clone())
            })
            .flatten();
        let next = u32::try_from(record.attempts.len() + 1)
            .map_err(|_| unexpected("an attempt index exceeds its range"))?;
        let link = OperationLink {
            operation_id: id,
            attempt_index: next,
        };
        let commit = self.audit.commit;
        let now = self.now;
        let mut minted = None;
        let auth_id = match &request.authorization {
            AttemptAuthorization::Linked => {
                let linked = self
                    .wire
                    .authorizations
                    .iter()
                    .find(|auth| {
                        auth.operation == Some(link)
                            && auth.state == AuthorizationState::Open
                            && super::ledger::effective(auth, now)
                    })
                    .ok_or_else(|| {
                        unexpected("the operation has no open authorization for its next attempt")
                    })?;
                if successor {
                    same_policy_as_predecessor(
                        &self.wire,
                        previous_auth,
                        linked.policy_digest,
                        linked.policy_sequence,
                    )?;
                    // A linked successor skips the mint prechecks, so its
                    // policy is compared with the current pin here, under
                    // the lock this step holds.
                    let (lock, store) = self
                        .held
                        .ok_or_else(|| unexpected("an admission ran without its lock"))?;
                    pin::compare(
                        lock,
                        &PinScope::for_profile(store.path(), self.profile),
                        linked.policy_sequence,
                        &linked.policy_digest,
                    )
                    .map_err(super::ledger::pin_refusal)?;
                }
                linked.id
            }
            AttemptAuthorization::Mint(mint) => {
                // The authority was resolved for the attempt its link names;
                // a link naming another attempt than the next one refuses
                // with the lineage refusal under the held lock, after the
                // attempt-state checks and before this step changes anything.
                if mint.operation.is_some_and(|supplied| supplied != link) {
                    return Err(WindowStoreError::AuthorizationRefused {
                        precondition: MainnetPrecondition::PredecessorMismatch,
                    });
                }
                if successor {
                    same_policy_as_predecessor(
                        &self.wire,
                        previous_auth,
                        mint.policy_digest,
                        mint.policy_sequence,
                    )?;
                }
                let linked_open: Vec<AuthorizationId> = self
                    .wire
                    .authorizations
                    .iter()
                    .filter(|auth| {
                        auth.operation.is_some_and(|link| link.operation_id == id)
                            && auth.state == AuthorizationState::Open
                    })
                    .map(|auth| auth.id)
                    .collect();
                for retired in linked_open {
                    if exposed(&self.wire, retired) {
                        return Err(unexpected("an exposed authorization cannot be retired"));
                    }
                    release_unused(
                        &mut self.wire,
                        retired,
                        ReleaseClass::RetiredUnused,
                        RETIRED_REASON,
                        now,
                        commit,
                    );
                }
                let mut mint = (**mint).clone();
                // A supplied link equals the next attempt (checked above) and
                // is never rewritten; an absent link takes the next attempt.
                mint.operation.get_or_insert(link);
                let record = &records(&self.wire)[index];
                let mut expires = self
                    .mint_expires
                    .ok_or_else(|| unexpected("a mint ran without its checks"))?;
                if let Some(end) = record.execution_expires_at_ms {
                    expires = expires.min(end);
                }
                if let Some(end) = record.intent.envelope_end_ms() {
                    expires = expires.min(end);
                }
                if expires <= now {
                    return Err(WindowStoreError::AuthorizationRefused {
                        precondition: MainnetPrecondition::LifetimeInvalid,
                    });
                }
                let record = super::ledger::mint_into(
                    &mut self.wire,
                    self.profile,
                    self.held.map(|(_, store)| store),
                    &mint,
                    now,
                    expires,
                    MintOptions {
                        exempt_cap: successor,
                        lineage: Some(id),
                    },
                )?;
                let auth_id = record.id;
                minted = Some(record);
                auth_id
            }
        };
        let auth = self
            .wire
            .authorizations
            .iter()
            .find(|auth| auth.id == auth_id)
            .cloned()
            .ok_or_else(|| unexpected("an attempt's authorization is gone"))?;
        let holds: Vec<HoldRef> = self
            .wire
            .holds
            .iter()
            .filter(|hold| hold.authorization_id == auth_id)
            .map(|hold| HoldRef {
                authorization_id: hold.authorization_id,
                ordinal: hold.ordinal,
            })
            .collect();
        if serialized_len(&holds) > HOLDS_MAX {
            return Err(invalid("an attempt's holds exceed their allowance"));
        }
        let mut record = records(&self.wire)[index].clone();
        let cap = auth
            .approval_nonce
            .as_deref()
            .and_then(|nonce| super::approvals::record_cap(&self.wire.approvals, nonce));
        if from.is_waiting() {
            take_authority(&mut record, &auth, cap)?;
            record.step(S::Authorized, now, None, commit)?;
            self.audit
                .transition(&record, None, Some(from), S::Authorized.wire_name());
        } else if record.execution_expires_at_ms.is_none() {
            take_authority(&mut record, &auth, cap)?;
        }
        let authority = authority_of(&record, &auth)?;
        match (&record.intent, &request.envelope) {
            (IntentSlot::Envelope { .. }, Some(envelope)) if record.envelope_xdr.is_none() => {
                record.envelope_xdr = Some(envelope.xdr.clone());
            }
            (IntentSlot::Canonical { .. }, envelope) => {
                record.envelope_xdr = envelope.as_ref().map(|envelope| envelope.xdr.clone());
            }
            (IntentSlot::X402 { .. }, _) => record.envelope_xdr = None,
            (IntentSlot::Envelope { .. }, _) => {}
        }
        let send_by_ms = request.send_by_ms.min(auth.expires_ms);
        record.holds = holds;
        record.attempts.push(WireAttempt {
            index: next,
            authorization_id: auth_id,
            authority,
            send_by_ms,
            request_id: request_id.to_owned(),
            started_at_ms: now,
            outcome: None,
            pre_exposure_ledger: None,
            exposure: None,
            sequence_released: None,
            not_included: None,
            agreed_outcome: None,
            evidence: Vec::new(),
            recovery: None,
            recovery_run: None,
            decision: None,
        });
        let before = record.state;
        record.step(S::Sending, now, None, commit)?;
        self.audit
            .transition(&record, Some(next), Some(before), S::Sending.wire_name());
        // The `not_included -> sending` row is the retry permission: it names
        // the checked decision that permits the successor.
        if let Some(decision) = permission
            && let Some(entry) = self.audit.entries.pop()
        {
            self.audit.entries.push(entry.with_recovery_decision(
                stellar_agent_core::hex::encode(&decision.evidence_digest),
                (decision.primary_ledger, decision.witness_ledger),
                None,
            ));
        }
        section_mut(&mut self.wire).records[index] = record;
        self.changed = true;
        Ok(AttemptStarted {
            attempt_index: next,
            authorization_id: auth_id,
            minted,
            send_by_ms,
            commit_id: commit,
        })
    }

    fn expose(
        &mut self,
        id: OperationId,
        attempt_index: u32,
        identity: &ExposureIdentity,
        pre_exposure_ledger: Option<u32>,
    ) -> Result<CommitId, WindowStoreError> {
        self.sweep_and_adopt()?;
        self.expose_swept(
            id,
            attempt_index,
            identity,
            pre_exposure_ledger,
            ProjectionFacts::default(),
        )
    }

    /// The exposure step after the caller's own sweep. `facts` are the
    /// receipt projection facts the exposure records beside its identity.
    fn expose_swept(
        &mut self,
        id: OperationId,
        attempt_index: u32,
        identity: &ExposureIdentity,
        pre_exposure_ledger: Option<u32>,
        facts: ProjectionFacts,
    ) -> Result<CommitId, WindowStoreError> {
        if !identity.well_formed() {
            return Err(invalid(
                "an exposure's receipt reference is not a reference",
            ));
        }
        if facts
            .source
            .as_deref()
            .is_some_and(|source| !account_id_shaped(source))
        {
            return Err(invalid("an exposure's source is not an account identity"));
        }
        let index = record_index(&self.wire, id)?;
        let commit = self.audit.commit;
        let mut record = records(&self.wire)[index].clone();
        let open = record.state == OperationState::Sending
            && record.current_attempt().is_some_and(|attempt| {
                attempt.index == attempt_index && attempt.exposure.is_none()
            });
        if !open {
            return Err(unexpected(format!(
                "an exposure needs an open attempt {attempt_index} in sending, not {}",
                record.state.wire_name()
            )));
        }
        let auth_id = record
            .current_attempt()
            .map(|attempt| attempt.authorization_id);
        if let Some(auth) = self
            .wire
            .authorizations
            .iter()
            .find(|auth| Some(auth.id) == auth_id)
            && !matches!(
                auth.state,
                AuthorizationState::Claimed | AuthorizationState::Used
            )
        {
            return Err(unexpected(
                "an exposure needs its authorization claimed or used",
            ));
        }
        record.note_commit(commit)?;
        let attempt = record.attempt_mut(attempt_index)?;
        attempt.exposure = Some(WireExposure {
            identity: identity.clone(),
            commit_id: commit,
            exposed_at_ms: self.now,
            source: facts.source,
            submission_ledger: facts.submission_ledger,
        });
        attempt.pre_exposure_ledger = pre_exposure_ledger;
        record.updated_at_ms = self.now;
        self.audit.transition(
            &record,
            Some(attempt_index),
            Some(OperationState::Sending),
            "expose",
        );
        section_mut(&mut self.wire).records[index] = record;
        self.changed = true;
        Ok(commit)
    }

    fn transition(
        &mut self,
        id: OperationId,
        attempt_index: Option<u32>,
        to: OperationState,
        evidence: &TransitionEvidence,
    ) -> Result<CommitId, WindowStoreError> {
        use OperationState as S;
        self.sweep_and_adopt()?;
        let index = record_index(&self.wire, id)?;
        let commit = self.audit.commit;
        let now = self.now;
        let mut record = records(&self.wire)[index].clone();
        let current = record.current_attempt().map(|attempt| attempt.index);
        if record.state == to && current == attempt_index {
            return Ok(record.commit_ids.last().copied().unwrap_or(commit));
        }
        if matches!(to, S::Prepared | S::Authorized | S::Sending) {
            return Err(unexpected(format!(
                "the edge to {} belongs to open, adoption and begin_attempt",
                to.wire_name()
            )));
        }
        check_edge(Some(record.state), to)?;
        if attempt_index != current {
            return Err(unexpected(
                "a transition names an attempt other than the operation's current one",
            ));
        }
        let exposed_now = record
            .current_attempt()
            .is_some_and(|attempt| attempt.exposure.is_some());
        if record.state == S::Sending
            && matches!(to, S::SentOutcomeUnknown | S::PayloadReleased)
            && !exposed_now
        {
            return Err(unexpected(format!(
                "the edge to {} needs the attempt's committed exposure",
                to.wire_name()
            )));
        }
        // A non-inclusion permits a successor attempt, so only a checked,
        // committed recovery decision records one.
        if to == S::NotIncluded || evidence.not_included.is_some() {
            return Err(unexpected(
                "a non-inclusion commits only through a checked recovery decision",
            ));
        }
        if evidence.agreed_outcome.is_some() {
            return Err(unexpected(
                "an agreed outcome commits only through a checked recovery decision",
            ));
        }
        if record.state == S::SentOutcomeUnknown && to != S::Cancelled {
            return Err(unexpected(format!(
                "leaving {} to {} requires checked recovery evidence",
                S::SentOutcomeUnknown.wire_name(),
                to.wire_name()
            )));
        }
        let clear = if to == S::Cancelled {
            Some(clear_release(&self.wire, &record, evidence.clear, commit)?)
        } else {
            None
        };
        if let Some(result) = &evidence.result
            && !result.well_formed()
        {
            return Err(invalid(
                "an operation result's error code exceeds its allowance",
            ));
        }
        let from = record.state;
        if let Some(index) = current
            && matches!(from, S::Sending | S::SentOutcomeUnknown)
        {
            let attempt = record.attempt_mut(index)?;
            attempt.outcome = Some(to);
            if let Some(update) = &evidence.recovery {
                attempt.recovery.get_or_insert_default().apply(update)?;
            }
        }
        if let Some(result) = &evidence.result {
            record.result = Some(result.clone());
        }
        if to == S::PayloadReleased {
            record.result.get_or_insert_default().payload_released = true;
        }
        record.step(to, now, evidence.note.as_deref(), commit)?;
        self.audit
            .transition(&record, current, Some(from), to.wire_name());
        let attempt_auth = record
            .current_attempt()
            .map(|attempt| attempt.authorization_id);
        section_mut(&mut self.wire).records[index] = record;
        if let Some((auth_id, row)) = clear
            && let Some(auth) = self
                .wire
                .authorizations
                .iter_mut()
                .find(|auth| auth.id == auth_id)
            && auth.native_release.is_none()
        {
            auth.native_release = Some(row);
        }
        if to.is_terminal() {
            release_linked_unused(&mut self.wire, id, now, commit);
        }
        if matches!(to, S::NotSent | S::Expired)
            && let Some(auth_id) = attempt_auth
        {
            let unsent = from == S::Sending && to == S::NotSent && evidence.send_never_started;
            release_unsent_attempt(&mut self.wire, auth_id, commit, unsent);
        }
        self.changed = true;
        Ok(commit)
    }

    fn record_evidence(
        &mut self,
        id: OperationId,
        attempt_index: u32,
        input: &EvidenceInput,
    ) -> Result<Option<CommitId>, WindowStoreError> {
        if input.rows.len() > MAX_EVIDENCE_ROWS {
            return Err(invalid(
                "an evidence commit offers more rows than an attempt keeps",
            ));
        }
        self.sweep_and_adopt()?;
        let index = record_index(&self.wire, id)?;
        if let Some(expected) = &input.expected_attempt {
            let record = &records(&self.wire)[index];
            let attempt = record
                .attempts
                .iter()
                .find(|attempt| attempt.index == attempt_index)
                .ok_or_else(|| invalid("recovery snapshot names an unknown attempt"))?;
            if expected.operation_id != id
                || expected.attempt_index != attempt_index
                || !classic_selectable(record, attempt)
                || attempt.exposure.as_ref().map(|exposure| &exposure.identity)
                    != Some(&expected.exposure)
                || attempt.pre_exposure_ledger != expected.pre_exposure_ledger
                || attempt.sequence_released.is_some() != expected.sequence_released
                || attempt.recovery.clone().unwrap_or_default().snapshot() != expected.recovery
                || RecoveryRunSnapshot::of(
                    id,
                    attempt,
                    attempt_account(&self.wire, attempt).as_deref(),
                ) != expected.recovery_run
            {
                return Err(invalid("recovery snapshot is stale"));
            }
        }
        let commit = self.audit.commit;
        let now = self.now;
        let mut record = records(&self.wire)[index].clone();
        let mut mutable = promote_exposed_sending_record(
            &mut record,
            attempt_index,
            now,
            commit,
            &mut self.audit,
        )?;
        let mut seq = record.evidence_committed_seq;
        let mut added = Vec::new();
        let attempt = record.attempt_mut(attempt_index)?;
        let mut keys: std::collections::HashSet<_> =
            attempt.evidence.iter().map(WireEvidenceRow::key).collect();
        for row in &input.rows {
            let wire_row = WireEvidenceRow {
                endpoint: row.endpoint,
                observed_ledger: row.observed_ledger,
                answer: WireEvidenceAnswer::from_input(&row.answer),
                digest: row.digest,
                commit_id: commit,
                evidence_seq: seq + 1,
            };
            if !keys.insert(wire_row.key()) {
                continue;
            }
            seq += 1;
            added.push(OperationEvidenceRow {
                evidence_seq: seq,
                digest: stellar_agent_core::hex::encode(&row.digest),
                observed_ledger: row.observed_ledger,
                kind: Some(wire_row.audit_kind()),
            });
            attempt.evidence.push(wire_row);
        }
        while attempt.evidence.len() > MAX_EVIDENCE_ROWS {
            if let Some(lowest) = attempt
                .evidence
                .iter()
                .enumerate()
                .min_by_key(|(_, row)| (row.observed_ledger, row.evidence_seq))
                .map(|(position, _)| position)
            {
                attempt.evidence.remove(lowest);
            }
        }
        let mut release = None;
        if let Some(proof) = input.sequence_released
            && attempt.sequence_released.as_ref().is_none_or(|release| {
                !release.is_matched() && proof.primary_ledger == proof.witness_ledger
            })
        {
            attempt.sequence_released = Some(SequenceReleased {
                primary_ledger: proof.primary_ledger,
                witness_ledger: proof.witness_ledger,
                min_close_time_ms: proof.min_close_time_ms,
                commit_id: commit,
                released_at_ms: now,
            });
            release = Some((
                proof.primary_ledger,
                proof.witness_ledger,
                proof.min_close_time_ms,
            ));
        }
        if let Some(update) = &input.recovery {
            let before = attempt.recovery.clone();
            attempt.recovery.get_or_insert_default().apply(update)?;
            mutable |= attempt.recovery != before;
        }
        // Each successfully read transaction answer whose retention starts
        // after the pre-exposure ledger proves history loss, with or without
        // the other endpoint's answer.
        let pre_exposure = attempt.pre_exposure_ledger;
        let pruned = input.rows.iter().any(|row| {
            matches!(
                row.answer,
                EvidenceAnswer::Outcome { oldest_ledger: Some(oldest), .. }
                    if pre_exposure.is_none_or(|ledger| oldest > ledger)
            )
        });
        if pruned {
            let recovery = attempt.recovery.get_or_insert_default();
            mutable |= !recovery.history_incomplete;
            recovery.history_incomplete = true;
        }
        let audited = !added.is_empty() || release.is_some();
        if audited {
            record.evidence_committed_seq = seq;
            record.last_commit_id = Some(commit);
            record.updated_at_ms = now;
            self.audit.entries.push(AuditEntry::new_operation_evidence(
                record.tool.wire_name(),
                self.audit.chain_id,
                record.id.to_hex(),
                attempt_index,
                added,
                release,
                commit.to_hex(),
                self.audit.request_id,
            ));
        }
        if release.is_some()
            && let Some(proof) = input.sequence_released
            && proof.primary_ledger > 0
            && proof.primary_ledger == proof.witness_ledger
        {
            let attempt = record
                .attempts
                .iter()
                .find(|attempt| attempt.index == attempt_index)
                .ok_or_else(|| invalid("a release names no attempt"))?;
            let mut digest = Sha256::new();
            for row in &input.rows {
                digest.update(row.digest);
            }
            digest.update(proof.primary_ledger.to_be_bytes());
            digest.update(proof.witness_ledger.to_be_bytes());
            digest.update(proof.min_close_time_ms.to_be_bytes());
            retain_pair_release(
                &mut self.wire,
                attempt,
                commit,
                digest.finalize().into(),
                (proof.primary_ledger, proof.witness_ledger),
                false,
            )?;
        }
        section_mut(&mut self.wire).records[index] = record;
        if let Some(observation) = input.observation {
            mutable |= store_observation(&mut self.wire, observation);
        }
        self.changed |= audited || mutable;
        Ok(audited.then_some(commit))
    }

    /// Commits a checked recovery decision with its accounting in this
    /// generation. A decision the attempt already holds returns that
    /// commit and writes nothing, so the first proof stands.
    #[allow(
        clippy::too_many_lines,
        reason = "one commit binds the state, proof, accounting, release row and audit row"
    )]
    fn commit_decision(
        &mut self,
        decision: &CheckedRecoveryDecision,
    ) -> Result<CommitId, WindowStoreError> {
        use OperationState as S;
        self.sweep_and_adopt()?;
        let id = decision.operation_id();
        let attempt_index = decision.attempt_index();
        let index = record_index(&self.wire, id)?;
        let mut record = records(&self.wire)[index].clone();
        let attempt = record
            .attempts
            .iter()
            .find(|attempt| attempt.index == attempt_index)
            .ok_or_else(|| invalid("a recovery decision names an unknown attempt"))?;
        if let Some(existing) = &attempt.decision {
            return Ok(existing.commit_id);
        }
        if self.original.generation != decision.generation() {
            return Err(invalid("recovery snapshot is stale"));
        }
        let Some(ExposureIdentity::Classic {
            envelope_sha256,
            tx_hash,
            ..
        }) = attempt.exposure.as_ref().map(|exposure| &exposure.identity)
        else {
            return Err(invalid("a recovery decision needs a classic exposure"));
        };
        let (envelope_sha256, tx_hash) = (*envelope_sha256, *tx_hash);
        if record.kind.is_x402()
            || envelope_sha256 != decision.envelope_sha256()
            || !classic_selectable(&record, attempt)
            || record.current_attempt().map(|current| current.index) != Some(attempt_index)
        {
            return Err(invalid("recovery snapshot is stale"));
        }
        let (to, outcome, chain, fee_charged) = match decision.transition() {
            DecidedTransition::Succeeded(outcome) => (
                S::Succeeded,
                Some(outcome),
                ChainTransition::Succeeded,
                None,
            ),
            DecidedTransition::Failed {
                outcome,
                fee_charged,
            } => (
                S::Failed,
                Some(outcome),
                ChainTransition::Failed {
                    fee_charged: *fee_charged,
                    close_time: outcome.created_at,
                },
                Some(*fee_charged),
            ),
            DecidedTransition::NotIncluded(_) => {
                (S::NotIncluded, None, ChainTransition::NotIncluded, None)
            }
        };
        if outcome.is_some_and(|outcome| outcome.envelope_xdr_sha256 != envelope_sha256) {
            return Err(invalid("an agreed outcome names another envelope"));
        }
        if fee_charged.is_some_and(|fee| fee < 0) {
            return Err(invalid("a failed outcome charges a negative fee"));
        }
        if to == S::NotIncluded
            && !attempt
                .sequence_released
                .as_ref()
                .is_some_and(SequenceReleased::is_matched)
        {
            return Err(invalid(
                "a non-inclusion needs the attempt's committed sequence release",
            ));
        }
        let commit = self.audit.commit;
        let now = self.now;
        let cancelled = record.state == S::Cancelled;
        if !cancelled {
            let effective_state = if record.state == S::Sending {
                S::SentOutcomeUnknown
            } else {
                record.state
            };
            check_edge(Some(effective_state), to)?;
        }
        let _ = promote_exposed_sending_record(
            &mut record,
            attempt_index,
            now,
            commit,
            &mut self.audit,
        )?;
        let (primary_ledger, witness_ledger) = decision.ledgers();
        // The complete result decides the stable code before the stored
        // copy is bounded; an undecodable result stores no code.
        let failure_code = match decision.transition() {
            DecidedTransition::Failed { outcome, .. } => failure_code_of(&outcome.result_xdr),
            DecidedTransition::Succeeded(_) | DecidedTransition::NotIncluded(_) => None,
        };
        let attempt = record.attempt_mut(attempt_index)?;
        attempt.outcome = Some(to);
        match decision.transition() {
            DecidedTransition::Succeeded(outcome) | DecidedTransition::Failed { outcome, .. } => {
                attempt.agreed_outcome = Some(WireAgreedOutcome::from_input(outcome));
            }
            DecidedTransition::NotIncluded(proof) => attempt.not_included = Some(*proof),
        }
        let update = RecoveryUpdate {
            disagreements: 0,
            ..decision.recovery().clone()
        };
        attempt.recovery.get_or_insert_default().apply(&update)?;
        attempt.decision = Some(WireDecision {
            commit_id: commit,
            evidence_digest: decision.evidence_digest(),
            primary_ledger,
            witness_ledger,
            fee_charged,
            projected: false,
            failure_code,
        });
        let auth_id = attempt.authorization_id;
        let result = record.result.get_or_insert_default();
        result.tx_hash = Some(tx_hash);
        result.ledger = outcome.map(|outcome| outcome.ledger);
        if cancelled {
            record.note_commit(commit)?;
            self.audit.entries.push(checked_subject_audit(
                self.audit.chain_id,
                self.audit.request_id,
                &record.id.to_hex(),
                commit,
                decision.evidence_digest(),
                (primary_ledger, witness_ledger),
            ));
        } else {
            let from = record.state;
            record.step(to, now, None, commit)?;
            self.audit
                .transition(&record, Some(attempt_index), Some(from), to.wire_name());
        }
        if !cancelled && let Some(entry) = self.audit.entries.pop() {
            let code = (to == S::NotIncluded)
                .then_some(stellar_agent_core::profile::receipt::RELEASED_ON_EVIDENCE_CODE);
            self.audit.entries.push(entry.with_recovery_decision(
                stellar_agent_core::hex::encode(&decision.evidence_digest()),
                (primary_ledger, witness_ledger),
                code,
            ));
        }
        let attempt = record
            .attempts
            .iter()
            .find(|attempt| attempt.index == attempt_index)
            .ok_or_else(|| invalid("a decision names no attempt"))?;
        retain_pair_release(
            &mut self.wire,
            attempt,
            commit,
            decision.evidence_digest(),
            (primary_ledger, witness_ledger),
            true,
        )?;
        section_mut(&mut self.wire).records[index] = record;
        super::store::apply_chain_accounting(
            &mut self.wire,
            &stellar_agent_core::hex::encode(&envelope_sha256),
            chain,
            decision.evidence_digest(),
        )?;
        // A checked failure moved no payment value and a checked
        // non-inclusion moved none, so this attempt's total-budget debits
        // leave the allocation. The charged fee stays in the native window
        // rows above.
        if matches!(
            decision.transition(),
            DecidedTransition::Failed { .. } | DecidedTransition::NotIncluded(_)
        ) {
            super::ledger::release_total_debits(&mut self.wire, auth_id, now);
        }
        // A checked success keeps this attempt's total debits charged. The
        // decision stored above is the evidence the commit's pruning reads to
        // mark them final, including holds a later sweep converts.
        let row = match outcome {
            Some(outcome) => ReleaseRow {
                class: ReleaseClass::Settled,
                bound: ReleaseBound::Ledger(outcome.ledger),
                observed_ledger: Some(primary_ledger.max(witness_ledger)),
                commit_id: commit,
            },
            None => ReleaseRow::always(ReleaseClass::ProvedUnspent, commit),
        };
        // A consumed authorization's holds are already bucket records,
        // which the chain accounting above settles. A still-held one keeps
        // its holds, which its own lifetime bounds.
        if let Some(auth) = self
            .wire
            .authorizations
            .iter_mut()
            .find(|auth| auth.id == auth_id)
            && auth.native_release.is_none()
        {
            auth.native_release = Some(row);
        }
        if to.is_terminal() {
            release_linked_unused(&mut self.wire, id, now, commit);
        }
        self.changed = true;
        Ok(commit)
    }

    /// Commits the release of one obligation the verified window holds at
    /// `observation`, with its proof, in one generation. A live x402 record
    /// also becomes `Expired` with its transition audit row; a terminal
    /// record keeps its state.
    fn release_obligation(
        &mut self,
        operation_id: OperationId,
        attempt_index: u32,
        observation: WindowObservation,
        acknowledged_clear: bool,
    ) -> Result<CommitId, WindowStoreError> {
        use OperationState as S;
        self.sweep_and_adopt()?;
        let index = record_index(&self.wire, operation_id)?;
        let mut record = records(&self.wire)[index].clone();
        let attempt = record
            .attempts
            .iter()
            .find(|attempt| attempt.index == attempt_index)
            .ok_or_else(|| invalid("a release obligation names an unknown attempt"))?;
        let obligation = obligation_of(&self.wire, &record, attempt, Some(&observation))
            .ok_or_else(|| invalid("the attempt owes no release its proof allows"))?;
        let auth_id = attempt.authorization_id;
        let commit = self.audit.commit;
        let bound = match obligation.kind {
            ObligationKind::X402Expired {
                signature_expiration_ledger,
            } => ReleaseBound::Ledger(signature_expiration_ledger),
            ObligationKind::TerminalTimed { release_after_ms } => {
                ReleaseBound::CloseTime(release_after_ms)
            }
            ObligationKind::TerminalUntimed if acknowledged_clear => ReleaseBound::Always,
            ObligationKind::TerminalUntimed => {
                return Err(invalid(
                    "an untimed release needs the operator's acknowledged clear",
                ));
            }
        };
        if matches!(obligation.kind, ObligationKind::X402Expired { .. })
            && !record.state.is_terminal()
        {
            let from = record.state;
            check_edge(Some(from), S::Expired)?;
            if record.current_attempt().map(|current| current.index) == Some(attempt_index) {
                record.attempt_mut(attempt_index)?.outcome = Some(S::Expired);
            }
            record.step(S::Expired, self.now, None, commit)?;
            self.audit.transition(
                &record,
                Some(attempt_index),
                Some(from),
                S::Expired.wire_name(),
            );
            section_mut(&mut self.wire).records[index] = record;
        }
        let auth = self
            .wire
            .authorizations
            .iter_mut()
            .find(|auth| auth.id == auth_id)
            .ok_or_else(|| unexpected("an exposed attempt's authorization is gone"))?;
        auth.native_release = Some(ReleaseRow {
            class: ReleaseClass::Unknown,
            bound,
            observed_ledger: Some(observation.ledger),
            commit_id: commit,
        });
        store_observation(&mut self.wire, observation);
        self.changed = true;
        Ok(commit)
    }
}

/// Admission's ordered state guards, independent of the prospective authorization.
fn check_attempt_state(record: &WireOperation, now: u64) -> Result<(), WindowStoreError> {
    use OperationState as S;
    if matches!(record.state, S::Sending | S::SentOutcomeUnknown) {
        return Err(WindowStoreError::AttemptOpen);
    }
    if record.attempts.len() >= MAX_ATTEMPTS {
        return Err(WindowStoreError::AttemptLimit);
    }
    if !record.state.is_waiting() {
        check_edge(Some(record.state), S::Sending)?;
    }
    if record.execution_expires_at_ms.is_some_and(|end| end <= now) {
        return Err(WindowStoreError::AuthorizationRefused {
            precondition: MainnetPrecondition::Expired,
        });
    }
    Ok(())
}

/// A successor uses its current predecessor's checked, acknowledged non-inclusion.
fn check_successor_proof(record: &WireOperation) -> Result<(), WindowStoreError> {
    if record.state == OperationState::NotIncluded {
        if record.kind.is_x402() {
            return Err(unexpected("an x402 operation makes one attempt"));
        }
        if record
            .current_attempt()
            .is_none_or(|attempt| !checked_not_included(attempt))
        {
            return Err(WindowStoreError::RetryRefused);
        }
    }
    Ok(())
}

/// Whether `attempt` holds a non-inclusion proof and the projection marker of
/// the checked decision that committed it.
fn checked_not_included(attempt: &WireAttempt) -> bool {
    attempt.not_included.is_some()
        && attempt
            .decision
            .as_ref()
            .is_some_and(|decision| decision.projected)
}

/// The retained record of `operation` when it holds a canonical intent, the
/// only slot whose successors may reuse an approval nonce.
fn canonical_record(wire: &WireFile, operation: OperationId) -> Option<&WireOperation> {
    records(wire).iter().find(|record| {
        record.id == operation && matches!(record.intent, IntentSlot::Canonical { .. })
    })
}

/// Whether `auth` is the settled authorization of an attempt of `lineage`'s
/// canonical operation that ended in a checked non-inclusion, so its
/// approval nonce may carry a successor attempt of the same operation.
pub(super) fn checked_lineage_member(
    wire: &WireFile,
    auth: &WireAuthorization,
    lineage: Option<OperationId>,
) -> bool {
    lineage.is_some_and(|operation| {
        !auth.state.holds()
            && canonical_record(wire, operation).is_some_and(|record| {
                record.attempts.iter().any(|attempt| {
                    attempt.authorization_id == auth.id && checked_not_included(attempt)
                })
            })
    })
}

/// The canonical record and attempt whose committed exposure names the
/// signed envelope `signed`.
fn canonical_attempt<'w>(
    wire: &'w WireFile,
    signed: &[u8; 32],
) -> Option<(&'w WireOperation, &'w WireAttempt)> {
    records(wire)
        .iter()
        .filter(|record| matches!(record.intent, IntentSlot::Canonical { .. }))
        .find_map(|record| {
            record
                .attempts
                .iter()
                .find(|attempt| {
                    matches!(
                        attempt.exposure.as_ref().map(|exposure| &exposure.identity),
                        Some(ExposureIdentity::Classic { envelope_sha256, .. })
                            if envelope_sha256 == signed
                    )
                })
                .map(|attempt| (record, attempt))
        })
}

/// Refuses a successor attempt whose authorization names another policy
/// digest or sequence than the predecessor attempt's authorization.
fn same_policy_as_predecessor(
    wire: &WireFile,
    previous_auth: Option<AuthorizationId>,
    policy_digest: [u8; 32],
    policy_sequence: i64,
) -> Result<(), WindowStoreError> {
    let previous = predecessor_authorization(wire, previous_auth)?;
    if previous.policy_digest != policy_digest || previous.policy_sequence != policy_sequence {
        return Err(unexpected(
            "a successor attempt names another policy than its predecessor",
        ));
    }
    Ok(())
}

fn predecessor_authorization(
    wire: &WireFile,
    previous_auth: Option<AuthorizationId>,
) -> Result<&WireAuthorization, WindowStoreError> {
    previous_auth
        .and_then(|previous| wire.authorizations.iter().find(|auth| auth.id == previous))
        .ok_or_else(|| unexpected("a successor attempt's predecessor authorization is gone"))
}

/// What one exposed authorization still owes its native release row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObligationKind {
    /// Signed x402 entries, due strictly past their expiration ledger.
    X402Expired {
        /// The ledger after which the signatures expire.
        signature_expiration_ledger: u32,
    },
    /// A terminal classic attempt, due once the close-time floor strictly
    /// passes its `max_time`.
    TerminalTimed {
        /// The release bound: the attempt's `max_time` in milliseconds.
        release_after_ms: u64,
    },
    /// A terminal untimed classic attempt; its release needs the operator's
    /// acknowledged clear.
    TerminalUntimed,
}

/// An exposed authorization of a retained record without a release row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseObligation {
    /// The owning operation.
    pub operation_id: OperationId,
    /// The exposed attempt.
    pub attempt_index: u32,
    /// What the obligation needs.
    pub kind: ObligationKind,
}

/// The obligation `attempt` in `record` owes before any proof: the attempt
/// is exposed, its authorization has no release row, no checked decision
/// owns its release, and it is x402 or on a terminal classic record. A
/// classic `max_time` whose milliseconds overflow owes no release.
fn obligation_candidate(
    wire: &WireFile,
    record: &WireOperation,
    attempt: &WireAttempt,
) -> Option<ReleaseObligation> {
    let exposure = attempt.exposure.as_ref()?;
    let unreleased = wire
        .authorizations
        .iter()
        .any(|auth| auth.id == attempt.authorization_id && auth.native_release.is_none());
    if !unreleased || attempt.decision.is_some() {
        return None;
    }
    let kind = match exposure.identity {
        ExposureIdentity::X402 {
            signature_expiration_ledger,
            ..
        } => ObligationKind::X402Expired {
            signature_expiration_ledger,
        },
        ExposureIdentity::Classic { max_time: 0, .. } if record.state.is_terminal() => {
            ObligationKind::TerminalUntimed
        }
        ExposureIdentity::Classic { max_time, .. } if record.state.is_terminal() => {
            ObligationKind::TerminalTimed {
                release_after_ms: max_time.checked_mul(1000)?,
            }
        }
        ExposureIdentity::Classic { .. } => return None,
    };
    Some(ReleaseObligation {
        operation_id: record.id,
        attempt_index: attempt.index,
        kind,
    })
}

/// The obligation of `attempt` in `record` that `observation` proves due.
/// An x402 obligation is due only strictly past its expiration ledger, a
/// timed classic one only when the close-time floor is strictly past
/// `max_time`. An untimed one is always due; its release needs the
/// operator's acknowledged clear.
fn obligation_of(
    wire: &WireFile,
    record: &WireOperation,
    attempt: &WireAttempt,
    observation: Option<&WindowObservation>,
) -> Option<ReleaseObligation> {
    let obligation = obligation_candidate(wire, record, attempt)?;
    let due = match obligation.kind {
        ObligationKind::X402Expired {
            signature_expiration_ledger,
        } => observation?.ledger > signature_expiration_ledger,
        ObligationKind::TerminalTimed { release_after_ms } => {
            observation?.close_time_floor_ms > release_after_ms
        }
        ObligationKind::TerminalUntimed => true,
    };
    due.then_some(obligation)
}

/// The account a classic attempt's authorization binds: the transaction
/// binding's source, never a receipt's.
fn attempt_account(wire: &WireFile, attempt: &WireAttempt) -> Option<String> {
    wire.authorizations
        .iter()
        .find(|auth| auth.id == attempt.authorization_id)
        .and_then(|auth| match &auth.binding {
            DomainBinding::Transaction { source, .. } => Some(source.clone()),
            _ => None,
        })
}

/// What a consumption commit exposes beside the consumption: one attempt's
/// signed identity, and the writer its row is appended to.
pub struct ConsumptionExposure<'a> {
    /// The operation the consumed authorization serves.
    pub operation_id: OperationId,
    /// The attempt the consumed authorization serves.
    pub attempt_index: u32,
    /// The signed identity the attempt is about to send.
    pub identity: ExposureIdentity,
    /// The independently observed lower bound before exposure.
    pub pre_exposure_ledger: Option<u32>,
    /// The account whose sequence the transaction consumes, recorded on the
    /// exposure as a receipt projection fact.
    pub source: Option<String>,
    /// The ledger the submission recorded, stored on the exposure as a
    /// receipt projection fact.
    pub submission_ledger: Option<u32>,
    /// The writer the exposure row is appended to, before the window write.
    pub audit: &'a mut dyn OperationAudit,
    /// The caller's request identifier on the exposure row.
    pub request_id: &'a str,
}

/// The receipt projection facts an exposure records beside its identity.
#[derive(Debug, Clone, Default)]
struct ProjectionFacts {
    source: Option<String>,
    submission_ledger: Option<u32>,
}

impl std::fmt::Debug for ConsumptionExposure<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsumptionExposure")
            .field("operation_id", &self.operation_id)
            .field("attempt_index", &self.attempt_index)
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

/// Commits `exposure` into `wire`, the successor of `original` that one
/// consumption commit writes after its own sweep, and returns the rows to
/// append before that commit. The exposure checks are those of
/// [`OperationRecorder::expose`]: the attempt is open and unexposed in
/// `Sending`, and its authorization is claimed or used.
pub(super) fn expose_in_consumption(
    wire: &mut WireFile,
    profile: &Profile,
    original: &WireFile,
    now_ms: u64,
    exposure: &ConsumptionExposure<'_>,
) -> Result<Vec<AuditEntry>, WindowStoreError> {
    let mut session = Session::for_step(
        profile,
        exposure.request_id,
        now_ms,
        original,
        std::mem::take(wire),
        None,
        None,
    );
    let exposed = session.expose_swept(
        exposure.operation_id,
        exposure.attempt_index,
        &exposure.identity,
        exposure.pre_exposure_ledger,
        ProjectionFacts {
            source: exposure.source.clone(),
            submission_ledger: exposure.submission_ledger,
        },
    );
    *wire = session.wire;
    exposed?;
    Ok(session.audit.entries)
}

/// Stores `observation` unless the window holds one of a later ledger.
/// Returns whether the stored observation changed.
fn store_observation(wire: &mut WireFile, observation: WindowObservation) -> bool {
    let newer = wire
        .last_observation
        .is_none_or(|stored| observation.ledger >= stored.ledger && observation != stored);
    if newer {
        wire.last_observation = Some(observation);
    }
    newer
}

/// What one step returns: its value, the changed image, its audit rows and
/// its edges.
type StepOutput<T> = (T, Option<WireFile>, Vec<AuditEntry>, CommittedBatch);

impl<'s> Session<'s> {
    /// A step over `successor` that both the persisted and the memory
    /// adapter run.
    fn for_step(
        profile: &'s Profile,
        request_id: &'s str,
        now: u64,
        original: &'s WireFile,
        successor: WireFile,
        mint_expires: Option<u64>,
        held: Option<(&'s WindowStoreLock, &'s PersistedWindowStore)>,
    ) -> Self {
        Self {
            profile,
            now,
            original,
            wire: successor,
            mint_expires,
            held,
            audit: AuditBatch {
                request_id,
                chain_id: profile.chain_id.caip2_str(),
                commit: CommitId::random(),
                entries: Vec::new(),
                committed: CommittedBatch::default(),
            },
            changed: false,
        }
    }

    fn execute<T>(
        mut self,
        step: impl FnOnce(&mut Session<'_>) -> Result<T, WindowStoreError>,
    ) -> Result<StepOutput<T>, WindowStoreError> {
        let value = step(&mut self)?;
        let next = self.changed.then_some(self.wire);
        Ok((value, next, self.audit.entries, self.audit.committed))
    }
}

fn append_audit(
    audit: &mut dyn OperationAudit,
    entries: Vec<AuditEntry>,
) -> Result<(), WindowStoreError> {
    for entry in entries {
        audit
            .append(entry)
            .map_err(|detail| WindowStoreError::AuditAppendFailed { detail })?;
    }
    Ok(())
}

/// [`OperationRecorder::run`] on process-local state: the step runs on a
/// copy, and `memory` takes the successor only after validation and every
/// audit row succeeded.
fn run_ephemeral<T>(
    memory: &mut EphemeralOperations,
    profile: &Profile,
    audit: &mut dyn OperationAudit,
    request_id: &str,
    committed: &mut CommittedBatch,
    mint: Option<(&MintRequest, &OperationHandle)>,
    step: impl FnOnce(&mut Session<'_>) -> Result<T, WindowStoreError>,
) -> Result<T, WindowStoreError> {
    if mint.is_some() {
        return Err(unexpected(
            "an ephemeral operation cannot mint an authorization",
        ));
    }
    // `OperationRecorder::ephemeral` checked the profile against the memory
    // owner's identity, and every memory record opened under it.
    let original = memory.snapshot().clone();
    let now = now_ms()?;
    let (value, next, entries, edges) = Session::for_step(
        profile,
        request_id,
        now,
        &original,
        original.clone(),
        None,
        None,
    )
    .execute(step)?;
    if let Some(mut next) = next {
        next.generation = original
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid("ephemeral operation revision counter overflow"))?;
        prune_stale(&mut next, now)?;
        validate_section(&next, RetentionMode::Ephemeral)?;
        append_audit(audit, entries)?;
        memory.commit(next);
        committed.append(edges);
    }
    Ok(value)
}

impl<'a> OperationRecorder<'a> {
    /// A recorder for `profile`'s window in `store`. `request_id` names the
    /// caller's request on every audit row.
    #[must_use]
    pub fn new(
        store: &'a PersistedWindowStore,
        profile: &'a Profile,
        audit: &'a mut dyn OperationAudit,
        request_id: impl Into<String>,
    ) -> Self {
        Self {
            backend: RecorderBackend::Persisted(store),
            profile,
            audit,
            request_id: request_id.into(),
            committed: CommittedBatch::default(),
        }
    }

    /// A recorder for standard-testnet operations without a business id in `store`.
    ///
    /// Minting and `run_held` refuse with [`WindowStoreError::UnexpectedState`].
    ///
    /// # Errors
    /// Refuses when `profile` disagrees with `store`'s identity or requirements.
    pub fn ephemeral(
        store: &'a mut EphemeralOperations,
        profile: &'a Profile,
        audit: &'a mut dyn OperationAudit,
        request_id: impl Into<String>,
    ) -> Result<Self, WindowStoreError> {
        store.check_profile(profile)?;
        Ok(Self {
            backend: RecorderBackend::Ephemeral(store),
            profile,
            audit,
            request_id: request_id.into(),
            committed: CommittedBatch::default(),
        })
    }

    /// The authenticated full slot, including terminal records before compaction.
    ///
    /// # Errors
    ///
    /// The store's read refusals.
    pub fn retained_intent(&self, id: OperationId) -> Result<Option<IntentSlot>, WindowStoreError> {
        let status = match &self.backend {
            RecorderBackend::Persisted(store) => OperationStatus::new(store, self.profile),
            RecorderBackend::Ephemeral(store) => OperationStatus::ephemeral(store, self.profile)?,
        };
        Ok(status.read()?.and_then(|wire| {
            records(&wire)
                .iter()
                .find(|r| r.id == id)
                .map(|r| r.intent.clone())
        }))
    }

    /// Runs one locked step and commits it when it changed the window. A
    /// mint checks its retained approval and other preconditions under the
    /// lock before creating a key or reading the successor image.
    pub(super) fn run<T>(
        &mut self,
        mint: Option<(&MintRequest, &OperationHandle)>,
        step: impl FnOnce(&mut Session<'_>) -> Result<T, WindowStoreError>,
    ) -> Result<T, WindowStoreError> {
        // A malformed mint entry refuses before the lock, the key, and any
        // read.
        if let Some((request, handle)) = mint {
            handle_identity_only(request, handle.id())?;
            super::store::check_total_shape(&request.holds)?;
        }
        match &mut self.backend {
            RecorderBackend::Persisted(store) => {
                let store = *store;
                ChainScope::for_profile(self.profile)?;
                store.ensure_parent_dir()?;
                let lock = WindowStoreLock::acquire_for_with_retry(
                    store.path(),
                    &self.profile.policy_window_state_key_id,
                )?;
                self.run_held(&lock, mint, None, step)
            }
            RecorderBackend::Ephemeral(memory) => run_ephemeral(
                memory,
                self.profile,
                &mut *self.audit,
                &self.request_id,
                &mut self.committed,
                mint,
                step,
            ),
        }
    }

    /// [`Self::run`] under `lock`, a guard the caller already holds and
    /// keeps after the step, so the lock is taken once per request.
    /// `original`, when supplied, was authenticated under this same lock.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::run`]; a guard of another window-state entry
    /// refuses as `Invalid` and changes nothing. Ephemeral recorders refuse
    /// with [`WindowStoreError::UnexpectedState`].
    pub(super) fn run_held<T>(
        &mut self,
        lock: &WindowStoreLock,
        mint: Option<(&MintRequest, &OperationHandle)>,
        original: Option<WireFile>,
        step: impl FnOnce(&mut Session<'_>) -> Result<T, WindowStoreError>,
    ) -> Result<T, WindowStoreError> {
        let RecorderBackend::Persisted(store) = self.backend else {
            return Err(unexpected(
                "ephemeral operations cannot run under a persisted window lock",
            ));
        };
        if let Some((request, handle)) = mint {
            handle_identity_only(request, handle.id())?;
        }
        let profile = self.profile;
        ChainScope::for_profile(profile)?;
        if !lock.guards(store.path(), &profile.policy_window_state_key_id) {
            return Err(WindowStoreError::Invalid {
                detail: "the held guard does not cover this window state".to_owned(),
            });
        }
        let now = now_ms()?;
        let mint_expires = match mint {
            Some((request, handle)) => {
                let wire = store.read_for_inspection(profile)?;
                provenance::check_attempt(handle, wire.as_ref(), profile)?;
                let cap = store.mint_record_checks(profile, request, Some(handle.id()), now)?;
                Some(store.mint_prechecks(lock, profile, request, now, cap)?)
            }
            None => None,
        };
        let (key, _minted) = store.load_or_mint_key(profile)?;
        let gen_entry = generation_entry_ref(profile);
        let original = match original {
            Some(original) => original,
            None => store.read_verified(profile, &key, &gen_entry)?,
        };
        provenance::check_records_profile(&original, profile)?;
        super::approvals::check_records_profile(&original, profile)?;
        let successor = store.retired_successor(lock, profile, &original)?;
        let (value, next, entries, committed) = Session::for_step(
            profile,
            &self.request_id,
            now,
            &original,
            successor,
            mint_expires,
            Some((lock, store)),
        )
        .execute(step)?;
        if let Some(mut next) = next {
            // Maintenance completes before the audit rows, so a refused fold
            // appends no row for a step that commits nothing.
            prune_stale(&mut next, now)?;
            append_audit(&mut *self.audit, entries)?;
            store.commit_generation(&key, &gen_entry, original, next)?;
            // Only edges whose commit returned success reach the recorder.
            self.committed.append(committed);
        }
        Ok(value)
    }

    /// Moves out the transitions this recorder's steps committed since the
    /// last call, in commit order, and leaves its batch empty.
    pub fn take_committed(&mut self) -> CommittedBatch {
        std::mem::take(&mut self.committed)
    }

    /// Opens or looks up the record `request.business_id` names.
    ///
    /// Persisted recorders require `Some` and refuse `None` before store
    /// effects; ephemeral recorders require `None` and open a fresh record
    /// without lookup. Under the step boundary it sweeps expired
    /// authorizations, adopts every waiting record whose linked authorization
    /// is open, and applies the expiry edges; then it compares the stored slot
    /// kind and intent digest.
    ///
    /// # Errors
    ///
    /// - `Invalid` when `request.business_id` disagrees with retention mode.
    /// - `operation.capacity` for a new record: detail `envelope_size`,
    ///   `intent_size`, `waiting_operations`, `file_size` or `record_size`.
    /// - `audit.append_failed` when an audit row cannot be appended; nothing
    ///   is committed.
    /// - Every integrity, keyring, lock and I/O error of the store.
    pub fn open(&mut self, request: &OpenRequest) -> Result<OpenOutcome, WindowStoreError> {
        match (&self.backend, &request.business_id) {
            (RecorderBackend::Persisted(_), None) => {
                return Err(invalid("a retained operation requires a business id"));
            }
            (RecorderBackend::Ephemeral(_), Some(_)) => {
                return Err(invalid(
                    "an ephemeral operation cannot retain a business id",
                ));
            }
            _ => {}
        }
        self.run(None, |session| session.open(request))
    }

    /// Looks up the record or tombstone `business_id` names without opening
    /// one.
    ///
    /// Under the lock it runs the sweep, the adoption and the expiry edges
    /// [`Self::open`] runs. The state it reports is thus the state an open or
    /// an attempt would act on. It compares no intent: the caller compares
    /// [`LookupOutcome::binding`] with its own. `None` for an unknown id.
    ///
    /// # Errors
    ///
    /// - `audit.append_failed` when an adoption or expiry row cannot be
    ///   appended; nothing is committed.
    /// - Every integrity, keyring, lock and I/O error of the store.
    pub fn lookup(
        &mut self,
        business_id: &BusinessId,
    ) -> Result<Option<LookupOutcome>, WindowStoreError> {
        self.run(None, |session| {
            session.settle()?;
            Ok(session.retained(business_id).map(|(_, _, found)| found))
        })
    }

    /// Opens the next attempt of `handle`'s operation and commits it with
    /// `Sending` in one lock acquisition.
    ///
    /// The envelope's size is checked first, before any read or write. After
    /// the sweep and adoption, a waiting record past its waiting expiry refuses
    /// unless retained intent consent still grants an execution window. A record
    /// past its execution expiry refuses. Then an `Envelope` record
    /// refuses another envelope, an open attempt and a ninth attempt refuse,
    /// and the edge must exist. A mint retires the
    /// operation's open authorizations and mints in the same commit; a
    /// successor needs its predecessor's checked non-inclusion with its
    /// projection marker and an unchanged policy, and is exempt from the
    /// open-authorization cap. A linked successor's policy must also match
    /// the current policy pin, compared under the same lock.
    ///
    /// # Errors
    ///
    /// - `operation.capacity` with detail `envelope_size`.
    /// - `network.mainnet_authorization_refused` with precondition `expired`
    ///   for a waiting record with no remaining consent window or a record past its
    ///   execution expiry, and with precondition `policy_pin_mismatch` for a
    ///   linked successor whose policy the current pin no longer names.
    /// - `operation.business_id_conflict` for another envelope under an
    ///   `Envelope` record, or when the profile's current protection setting
    ///   differs from the record's stored provenance.
    /// - `operation.attempt_open` and `operation.attempt_limit`.
    /// - `recovery.retry_refused` for a successor whose predecessor has no
    ///   current attempt, no non-inclusion proof, no checked decision, or no
    ///   projection marker.
    /// - `internal.unexpected_state` for an edge outside the table, an
    ///   exposed authorization a remint would retire, an ephemeral mint, or,
    ///   before any read, a mint that carries a separate approval operation.
    /// - The mint's refusals and every store error. Nothing is written on a
    ///   refusal.
    pub fn begin_attempt(
        &mut self,
        handle: &OperationHandle,
        request: &AttemptRequest,
    ) -> Result<AttemptStarted, WindowStoreError> {
        if let AttemptAuthorization::Mint(mint) = &request.authorization {
            mint.approval_identity()?;
            // The step links the mint to `handle`'s operation, so a separate
            // approval identity would be a second one; it refuses before any
            // record read.
            if mint.approval_operation.is_some() {
                return Err(WindowStoreError::UnexpectedState {
                    detail: "an operation step mint takes its approval identity from the operation"
                        .to_owned(),
                });
            }
            handle_identity_only(mint, handle.id())?;
        }
        if request
            .envelope
            .as_ref()
            .is_some_and(|envelope| envelope.xdr.len() > ENVELOPE_XDR_MAX)
        {
            return Err(capacity(CapacityDetail::EnvelopeSize));
        }
        let mint = match &request.authorization {
            AttemptAuthorization::Mint(mint) => Some((mint.as_ref(), handle)),
            AttemptAuthorization::Linked => None,
        };
        let request_id = self.request_id.clone();
        self.run(mint, |session| session.begin(handle, request, &request_id))
    }

    /// Commits the exposure of attempt `attempt_index` before its signed
    /// payload is transmitted.
    ///
    /// # Errors
    ///
    /// `internal.unexpected_state` unless the operation is `Sending` with
    /// that attempt open and unexposed and its authorization claimed or used,
    /// `audit.append_failed`, and every store error.
    pub fn expose(
        &mut self,
        operation_id: OperationId,
        attempt_index: u32,
        identity: &ExposureIdentity,
        pre_exposure_ledger: Option<u32>,
    ) -> Result<CommitId, WindowStoreError> {
        self.run(None, |session| {
            session.expose(operation_id, attempt_index, identity, pre_exposure_ledger)
        })
    }

    /// Moves an operation along one edge of the state table and commits the
    /// attempt's outcome, its evidence and the release rows of an unexposed
    /// end. `Sending` reaches `SentOutcomeUnknown` and `PayloadReleased` only
    /// with the attempt's committed exposure. `Cancelled` takes the
    /// operator's [`ClearForm`] in `evidence.clear` and writes the last
    /// exposed attempt's `unknown` release row in the same commit. A repeated
    /// transition to the current state of the same attempt returns the
    /// record's last commit and writes nothing. A non-inclusion or an agreed
    /// outcome commits only through [`Self::commit_decision`].
    /// From `SentOutcomeUnknown`, this method permits only the operator clear
    /// to `Cancelled`; other exits require checked recovery evidence.
    ///
    /// # Errors
    ///
    /// `internal.unexpected_state` for an edge outside the table or owned by
    /// another step, a stale attempt index, a non-inclusion or agreed
    /// outcome, an exposure edge without a committed exposure, a
    /// cancellation without the clear form its exposure needs, or another
    /// exit from `SentOutcomeUnknown`;
    /// `audit.append_failed`; and every store error.
    pub fn transition(
        &mut self,
        operation_id: OperationId,
        attempt_index: Option<u32>,
        to: OperationState,
        evidence: &TransitionEvidence,
    ) -> Result<CommitId, WindowStoreError> {
        self.run(None, |session| {
            session.transition(operation_id, attempt_index, to, evidence)
        })
    }

    /// Commits new evidence rows, the first sequence release and the
    /// attempt's recovery state, promoting a crashed exposed classic `Sending`
    /// attempt to `SentOutcomeUnknown` when present.
    ///
    /// New rows take contiguous sequence numbers from the record's committed
    /// sequence plus one. A commit that adds rows or first records a release
    /// appends one audit row and returns its commit identifier; a commit of
    /// mutable state alone appends none and returns `None`.
    ///
    /// # Errors
    ///
    /// `internal.unexpected_state` for an unknown attempt; a stale snapshot refuses before writing;
    /// `audit.append_failed`, and every store error.
    pub fn record_evidence(
        &mut self,
        operation_id: OperationId,
        attempt_index: u32,
        input: &EvidenceInput,
    ) -> Result<Option<CommitId>, WindowStoreError> {
        self.run(None, |session| {
            session.record_evidence(operation_id, attempt_index, input)
        })
    }

    /// Writes owned run metadata with its evidence and optional checked decision.
    pub(super) fn write_recovery_run(
        &mut self,
        expected: &RecoveryAttempt,
        input: &EvidenceInput,
        run: &super::WireRecoveryRun,
        decision: Option<&CheckedRecoveryDecision>,
    ) -> Result<(), WindowStoreError> {
        let raw: RawRecoveryRun = serde_json::from_str(
            &serde_json::to_string(run).map_err(|_| invalid("recovery run serialization"))?,
        )
        .map_err(|_| invalid("recovery run serialization"))?;
        self.run(None, |session| {
            let input = EvidenceInput {
                expected_attempt: Some(expected.clone()),
                ..input.clone()
            };
            session.record_evidence(expected.operation_id, expected.attempt_index, &input)?;
            if let Some(decision) = decision {
                session.commit_decision(decision)?;
            }
            let index = record_index(&session.wire, expected.operation_id)?;
            section_mut(&mut session.wire).records[index]
                .attempt_mut(expected.attempt_index)?
                .recovery_run = Some(raw);
            session.changed = true;
            Ok(())
        })
    }

    /// Moves crashed exposed classic `Sending` attempts to `SentOutcomeUnknown`
    /// without releasing pair ownership or budget holds.
    pub(super) fn promote_exposed_sending(
        &mut self,
        tx_hash: Option<&[u8; 32]>,
    ) -> Result<usize, WindowStoreError> {
        self.run(None, |session| {
            session.sweep_and_adopt()?;
            let targets: Vec<(OperationId, u32)> = records(&session.wire)
                .iter()
                .filter(|record| record.state == OperationState::Sending && !record.kind.is_x402())
                .filter_map(|record| {
                    let attempt = record.current_attempt()?;
                    if attempt.decision.is_some() {
                        return None;
                    }
                    matches!(
                        attempt.exposure.as_ref().map(|exposure| &exposure.identity),
                        Some(ExposureIdentity::Classic { tx_hash: stored, .. })
                            if tx_hash.is_none_or(|hash| hash == stored)
                    )
                    .then_some((record.id, attempt.index))
                })
                .collect();
            let mut promoted = 0;
            for (id, attempt_index) in targets {
                let index = record_index(&session.wire, id)?;
                let mut record = records(&session.wire)[index].clone();
                if promote_exposed_sending_record(
                    &mut record,
                    attempt_index,
                    session.now,
                    session.audit.commit,
                    &mut session.audit,
                )? {
                    section_mut(&mut session.wire).records[index] = record;
                    session.changed = true;
                    promoted += 1;
                }
            }
            Ok(promoted)
        })
    }

    /// Commits a reservation or checked result for an authenticated non-operation subject.
    pub(super) fn write_detached_recovery(
        &mut self,
        generation: u64,
        expected: &DetachedRecovery,
        run: &super::WireRecoveryRun,
        proof: Option<&super::recovery::CheckedSubjectDecision>,
    ) -> Result<(), WindowStoreError> {
        self.run(None, |session| {
            if session
                .wire
                .detached_recovery
                .iter()
                .any(|stored| stored.key == expected.key && stored.decision.is_some())
            {
                return Ok(());
            }
            if session.original.generation != generation
                || !detached_subjects(&session.wire, Some(&expected.tx_hash)).contains(expected)
            {
                return Err(invalid("recovery subject snapshot is stale"));
            }
            let mut subject = expected.clone();
            subject.run = Some(run.clone());
            let mut promoted_to_operation = false;
            if let Some(proof) = proof {
                if proof.subject != subject.key || proof.generation != generation {
                    return Err(invalid("a checked result names another recovery subject"));
                }
                if let Some(seq) = proof.sequence
                    && (seq.primary_ledger == 0 || seq.primary_ledger != seq.witness_ledger)
                {
                    return Err(invalid("a sequence release requires matched ledgers"));
                }
                if proof.transition.is_some()
                    && (proof.ledgers.0 == 0 || proof.ledgers.1 == 0 || proof.digest == [0; 32])
                {
                    return Err(invalid(
                        "a checked decision requires both ledgers and digest",
                    ));
                }
                let outcome_signed = match &proof.transition {
                    Some(
                        DecidedTransition::Succeeded(outcome)
                        | DecidedTransition::Failed { outcome, .. },
                    ) => Some(outcome.envelope_xdr_sha256),
                    _ => None,
                };
                if let Some(signed) = outcome_signed
                    && subject.signed.is_some_and(|stored| stored != signed)
                {
                    return Err(invalid("a checked result names another signed envelope"));
                }
                let verified_signed = subject.signed.or(outcome_signed);
                let verified_unsigned = match &subject.binding {
                    Some(DomainBinding::Transaction {
                        unsigned_envelope_sha256,
                        ..
                    }) => Some(*unsigned_envelope_sha256),
                    _ => None,
                };
                let commit = session.audit.commit;
                let op_transition = subject.operation.is_some() && proof.transition.is_some();
                if !op_transition && (proof.transition.is_some() || proof.sequence.is_some()) {
                    session.audit.entries.push(checked_subject_audit(
                        session.audit.chain_id,
                        session.audit.request_id,
                        &stellar_agent_core::hex::encode(&subject.key),
                        commit,
                        proof.digest,
                        proof.ledgers,
                    ));
                    retain_verified_pair_releases(
                        &mut session.wire,
                        &VerifiedReleaseTarget {
                            authorization_id: subject.authorization,
                            source: &subject.source,
                            sequence: subject.sequence,
                            tx_hash: subject.tx_hash,
                            unsigned_envelope_sha256: verified_unsigned,
                            signed_envelope_sha256: verified_signed,
                        },
                        PairReleaseProof {
                            commit_id: commit,
                            evidence_digest: proof.digest,
                            ledgers: proof.ledgers,
                            outcome_checked: proof.transition.is_some(),
                        },
                    )?;
                }
                if let Some(sequence) = proof.sequence {
                    subject.sequence_release = Some(sequence);
                }
                if let Some(transition) = &proof.transition {
                    let (state, outcome, chain, fee) = match transition {
                        DecidedTransition::Succeeded(outcome) => (
                            OperationState::Succeeded,
                            outcome,
                            ChainTransition::Succeeded,
                            None,
                        ),
                        DecidedTransition::Failed {
                            outcome,
                            fee_charged,
                        } => (
                            OperationState::Failed,
                            outcome,
                            ChainTransition::Failed {
                                fee_charged: *fee_charged,
                                close_time: outcome.created_at,
                            },
                            Some(*fee_charged),
                        ),
                        DecidedTransition::NotIncluded(_) => {
                            return Err(invalid(
                                "a detached subject has no complete-history decision",
                            ));
                        }
                    };
                    let signed = outcome.envelope_xdr_sha256;
                    subject.signed = Some(signed);
                    if let Some(id) = subject.authorization {
                        super::ledger::bind_recovered_claim(
                            &mut session.wire,
                            id,
                            &super::ledger::SubmissionBinding {
                                destinations: Default::default(),
                                chain_scope: Some(ChainScope::for_chain(session.profile.chain_id)),
                                fee_bump: None,
                                envelope_hash: signed,
                                tx_hash: subject.tx_hash,
                                source: subject.source.clone(),
                                sequence: subject.sequence,
                                max_time: subject.max_time.unwrap_or(0),
                                pending_since_ms: session.now,
                                submission_ledger: outcome.ledger,
                                submission_anchor: None,
                            },
                            session.now,
                        )?;
                    }
                    if let Some(link) = subject.operation {
                        let index = record_index(&session.wire, link.operation_id)?;
                        let mut record = records(&session.wire)[index].clone();
                        if record.state != OperationState::Sending {
                            return Err(invalid(
                                "a claimed recovery operation is no longer sending",
                            ));
                        }
                        let attempt = record.attempt_mut(link.attempt_index)?;
                        if Some(attempt.authorization_id) != subject.authorization
                            || attempt.exposure.is_some()
                        {
                            return Err(invalid("a claimed recovery attempt changed"));
                        }
                        attempt.exposure = Some(WireExposure {
                            identity: ExposureIdentity::Classic {
                                envelope_sha256: signed,
                                tx_hash: subject.tx_hash,
                                sequence: subject.sequence,
                                max_time: subject.max_time.unwrap_or(0),
                                receipt: stellar_agent_core::hex::encode(&signed),
                            },
                            commit_id: commit,
                            exposed_at_ms: session.now,
                            source: Some(subject.source.clone()),
                            submission_ledger: Some(outcome.ledger),
                        });
                        attempt.outcome = Some(OperationState::SentOutcomeUnknown);
                        record.step(
                            OperationState::SentOutcomeUnknown,
                            session.now,
                            None,
                            commit,
                        )?;
                        session.audit.transition(
                            &record,
                            Some(link.attempt_index),
                            Some(OperationState::Sending),
                            OperationState::SentOutcomeUnknown.wire_name(),
                        );
                        section_mut(&mut session.wire).records[index] = record;
                        let decision = CheckedRecoveryDecision::from_claim(proof, link, signed)
                            .ok_or_else(|| invalid("a claimed recovery has no included outcome"))?;
                        session.commit_decision(&decision)?;
                        promoted_to_operation = true;
                    } else {
                        super::store::apply_chain_accounting(
                            &mut session.wire,
                            &stellar_agent_core::hex::encode(&signed),
                            chain,
                            proof.digest,
                        )?;
                        if let Some(id) = subject.authorization {
                            if state == OperationState::Failed {
                                super::ledger::release_total_debits(
                                    &mut session.wire,
                                    id,
                                    session.now,
                                );
                            }
                            if let Some(auth) = session
                                .wire
                                .authorizations
                                .iter_mut()
                                .find(|auth| auth.id == id)
                                && auth.native_release.is_none()
                            {
                                auth.native_release = Some(ReleaseRow {
                                    class: ReleaseClass::Settled,
                                    bound: ReleaseBound::Ledger(outcome.ledger),
                                    observed_ledger: Some(proof.ledgers.0.max(proof.ledgers.1)),
                                    commit_id: commit,
                                });
                            }
                        }
                        subject.decision = Some(DetachedDecision {
                            checked: WireDecision {
                                commit_id: commit,
                                evidence_digest: proof.digest,
                                primary_ledger: proof.ledgers.0,
                                witness_ledger: proof.ledgers.1,
                                fee_charged: fee,
                                projected: false,
                                failure_code: fee
                                    .and_then(|_| failure_code_of(&outcome.result_xdr)),
                            },
                            state,
                            outcome: WireAgreedOutcome::from_input(outcome),
                        });
                    }
                }
            }
            if promoted_to_operation {
                session
                    .wire
                    .detached_recovery
                    .retain(|stored| stored.key != subject.key);
            } else if let Some(stored) = session
                .wire
                .detached_recovery
                .iter_mut()
                .find(|stored| stored.key == subject.key)
            {
                *stored = subject;
            } else {
                session.wire.detached_recovery.push(subject);
            }
            session.changed = true;
            Ok(())
        })
    }

    pub(crate) fn acknowledge_detached_projection(
        &mut self,
        subject: [u8; 32],
        commit: CommitId,
    ) -> Result<(), WindowStoreError> {
        self.run(None, |session| {
            let decision = session
                .wire
                .detached_recovery
                .iter_mut()
                .find(|stored| stored.key == subject)
                .and_then(|stored| stored.decision.as_mut())
                .filter(|decision| decision.checked.commit_id == commit)
                .ok_or_else(|| invalid("the projection names no checked subject decision"))?;
            if !decision.checked.projected {
                decision.checked.projected = true;
                session.changed = true;
            }
            Ok(())
        })
    }

    /// Commits a checked recovery decision in one generation. The commit
    /// holds the state, the agreed outcome or non-inclusion proof, the
    /// disagreement reset, the bucket disposition and the native release
    /// row. One transition audit row names the evidence digest and both
    /// deciding ledgers.
    ///
    /// Success confirms exposed window entries and keeps its debit. Failure
    /// confirms exposed rate-limit counts and retains the charged fee only in
    /// exposed `native`-bucket period-cap entries. Other exposed value amounts,
    /// including `unlisted:native`, become zero. Non-inclusion releases exposed
    /// window entries under an `Always` row of class `proved_unspent`.
    /// Already-expired entries stay expired.
    /// A failure or a non-inclusion also
    /// releases the attempt's total-budget debits once: its rows become
    /// `proved_unspent`, and an authorization that still holds is settled as
    /// expired with its total holds released and its other holds retained as
    /// spend. Without total holds, a still-claimed authorization keeps its
    /// holds and its state, bounded by its own lifetime. A decision the
    /// attempt already holds returns its first commit and writes nothing.
    ///
    /// # Errors
    ///
    /// [`WindowStoreError::Invalid`] for a stale snapshot generation,
    /// another attempt or envelope, a non-inclusion without a committed
    /// sequence release, or an attempt that left recovery. Its submission
    /// code is `submission.record_unavailable`. `internal.unexpected_state`
    /// for an edge outside the table; `audit.append_failed`; and every store
    /// error. Nothing is written on a refusal.
    pub fn commit_decision(
        &mut self,
        decision: &CheckedRecoveryDecision,
    ) -> Result<CommitId, WindowStoreError> {
        self.run(None, |session| session.commit_decision(decision))
    }

    /// Commits the release row of one obligation in one generation, after
    /// rechecking it against the verified window at `observation`.
    ///
    /// x402 entries strictly past their expiration ledger get an `unknown`
    /// row bound at that ledger. A live x402 record also becomes `Expired`
    /// with its transition audit row. A terminal timed classic attempt
    /// needs a close-time floor strictly past its `max_time` and gets a row
    /// bound at `max_time` in milliseconds. A terminal untimed one needs
    /// `acknowledged_clear` and gets an `Always` row. Terminal states stay.
    ///
    /// # Errors
    ///
    /// [`WindowStoreError::Invalid`] when the window holds no such
    /// obligation or its proof does not hold; `internal.unexpected_state`
    /// for an edge outside the table; `audit.append_failed`; and every store
    /// error. Nothing is written on a refusal.
    pub fn release_obligation(
        &mut self,
        operation_id: OperationId,
        attempt_index: u32,
        observation: WindowObservation,
        acknowledged_clear: bool,
    ) -> Result<CommitId, WindowStoreError> {
        self.run(None, |session| {
            session.release_obligation(operation_id, attempt_index, observation, acknowledged_clear)
        })
    }

    /// Writes the projection marker of the decision committed under
    /// `commit_id` on attempt `attempt_index`, after the caller wrote its
    /// receipt. A marker already written is kept. Appends no audit row.
    ///
    /// # Errors
    ///
    /// [`WindowStoreError::Invalid`] unless the attempt holds a decision
    /// committed under `commit_id`, and every store error.
    pub fn acknowledge_projection(
        &mut self,
        operation_id: OperationId,
        attempt_index: u32,
        commit_id: CommitId,
    ) -> Result<(), WindowStoreError> {
        self.run(None, |session| {
            session.changed |= backfill_pair_releases(&mut session.wire);
            let index = record_index(&session.wire, operation_id)?;
            let record = &mut section_mut(&mut session.wire).records[index];
            let decision = record
                .attempt_mut(attempt_index)?
                .decision
                .as_mut()
                .filter(|decision| decision.commit_id == commit_id)
                .ok_or_else(|| invalid("the projection names no committed recovery decision"))?;
            if !decision.projected {
                decision.projected = true;
                session.changed = true;
            }
            Ok(())
        })
    }

    /// Stores the window's chain observation alone, unless a later ledger
    /// is stored. Appends no audit row.
    ///
    /// # Errors
    ///
    /// Every store error.
    pub fn record_observation(
        &mut self,
        observation: WindowObservation,
    ) -> Result<(), WindowStoreError> {
        self.run(None, |session| {
            session.changed |= store_observation(&mut session.wire, observation);
            Ok(())
        })
    }

    /// Links a waiting operation to its durable approval record.
    ///
    /// # Errors
    ///
    /// `internal.unexpected_state` unless the operation waits and links no
    /// other record, and every store error.
    pub fn link_approval(
        &mut self,
        operation_id: OperationId,
        approval_record_id: [u8; 32],
    ) -> Result<(), WindowStoreError> {
        self.run(None, |session| {
            let index = record_index(&session.wire, operation_id)?;
            let record = &mut section_mut(&mut session.wire).records[index];
            if !record.state.is_waiting() {
                return Err(unexpected("only a waiting operation links its approval"));
            }
            match record.approval_record_id {
                Some(linked) if linked == approval_record_id => Ok(()),
                Some(_) => Err(unexpected("the operation already links another approval")),
                None => {
                    record.approval_record_id = Some(approval_record_id);
                    record.updated_at_ms = session.now;
                    session.changed = true;
                    Ok(())
                }
            }
        })
    }

    /// Applies the expiry edges at the earlier of `now_ms` and the store
    /// clock, after the sweep and adoption, and releases the unused
    /// authorizations of ended operations. A `Sending` attempt without a
    /// committed exposure becomes `NotSent` once its authorization ended
    /// unused and was never claimed. Returns how many records ended.
    ///
    /// # Errors
    ///
    /// `audit.append_failed` and every store error.
    pub fn expire_due(&mut self, now_ms: u64) -> Result<usize, WindowStoreError> {
        self.run(None, |session| {
            session.sweep_and_adopt()?;
            session.expire(now_ms.min(session.now))
        })
    }

    /// Fills an operation's retained commit identifiers to their admitted limit.
    ///
    /// Test fixtures use this valid capacity boundary to refuse the next
    /// transition without introducing unrepresentable accounting inputs.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring, lock and I/O error of the store, or an unknown operation.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn fill_commit_ids_for_test(
        &mut self,
        operation_id: OperationId,
    ) -> Result<(), WindowStoreError> {
        self.run(None, |session| {
            let index = record_index(&session.wire, operation_id)?;
            let record = &mut section_mut(&mut session.wire).records[index];
            while record.commit_ids.len() < COMMIT_IDS_MAX {
                record.note_commit(CommitId::random())?;
            }
            session.changed = true;
            Ok(())
        })
    }

    /// Compacts the window at the store clock and stores `slot_kind` on the
    /// tombstone `business_id` names, keeping its intent digest. Returns
    /// whether such a tombstone exists.
    ///
    /// Test fixtures only: a compaction takes the slot kind from the record,
    /// so no production step stores a tombstone whose slot kind and digest
    /// come from different intents.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring, lock and I/O error of the store.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn set_tombstone_slot_kind_for_test(
        &mut self,
        business_id: &BusinessId,
        slot_kind: SlotKind,
    ) -> Result<bool, WindowStoreError> {
        self.run(None, |session| {
            prune_stale(&mut session.wire, session.now)?;
            let Some(tombstone) = session.wire.operations.as_mut().and_then(|section| {
                section
                    .tombstones
                    .iter_mut()
                    .find(|tombstone| tombstone.business_id.as_ref() == Some(business_id))
            }) else {
                return Ok(false);
            };
            tombstone.slot_kind = slot_kind;
            session.changed = true;
            Ok(true)
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Status reads and evidence classification
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
enum StatusBackend<'a> {
    Persisted(&'a PersistedWindowStore),
    Ephemeral(&'a EphemeralOperations),
}

/// Reads a profile's operation records without reconciliation or writes.
#[derive(Debug, Clone, Copy)]
pub struct OperationStatus<'a> {
    backend: StatusBackend<'a>,
    profile: &'a Profile,
}

/// A committed recovery decision, read from the verified window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedDecision {
    /// The owning operation.
    pub operation_id: OperationId,
    /// The decided attempt.
    pub attempt_index: u32,
    /// The decided state: `Succeeded`, `Failed` or `NotIncluded`.
    pub state: OperationState,
    /// The decision's commit identifier.
    pub commit_id: CommitId,
    /// The digest of the ordered endpoint answers that decided it.
    pub evidence_digest: [u8; 32],
    /// The primary and oracle deciding ledgers.
    pub ledgers: (u32, u32),
    /// The exposed signed envelope's hash.
    pub envelope_sha256: [u8; 32],
    /// The exposed network transaction hash.
    pub tx_hash: [u8; 32],
    /// The agreed including ledger of a success or failure.
    pub ledger: Option<u32>,
    /// The fee a failure charged, in stroops.
    pub fee_charged: Option<i64>,
    /// The non-inclusion proof.
    pub not_included: Option<NotIncludedProof>,
    /// Whether the caller acknowledged the decision's receipt projection.
    pub projected: bool,
    /// The attempt's receipt identity, when every authenticated fact it
    /// needs is present.
    pub projection_identity: Option<ReceiptProjectionIdentity>,
    /// The name of the first required projection fact absent from
    /// authenticated state: `source`, `submission_ledger`, `approval_nonce`
    /// or `failure_code`.
    pub missing_projection_fact: Option<String>,
    /// A failure's stable code, from the committed decision or from its
    /// retained complete result XDR.
    pub failure_code: Option<String>,
}

/// The receipt identity of one committed attempt, assembled on read from
/// authenticated fields of that attempt.
///
/// Sequence, `max_time` and the receipt reference come from the classic
/// exposure. The source comes from the exposure, the transaction binding,
/// the matching consumption or the matching reservation, and every present
/// source agrees. The submission ledger comes from the consumption commit's
/// exposure, then the attempt authorization's consumption when it names the
/// same transaction, then the matching reservation, then an agreed outcome's
/// ledger. Every source is a field
/// of the verified window. The nonce comes from the attempt's authority; a
/// policy authority authenticates its absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptProjectionIdentity {
    /// The original unsigned envelope identity, when authenticated material retains it.
    pub unsigned_envelope_sha256: Option<[u8; 32]>,
    /// Payment provenance from agreeing authenticated sources.
    pub destinations: stellar_agent_core::profile::receipt::PaymentDestinations,
    /// The account whose sequence the transaction consumes.
    pub source: String,
    /// The sequence the transaction consumes.
    pub sequence: i64,
    /// The transaction's `max_time` in Unix seconds; zero for none.
    pub max_time: u64,
    /// The receipt's key: the exposure's receipt reference.
    pub receipt_reference: String,
    /// The ledger the submission recorded.
    pub submission_ledger: u32,
    /// The approval nonce; `None` under a policy authority.
    pub approval_nonce: Option<String>,
}

/// The refusal of a projection whose required fact `field` is absent from
/// authenticated state.
fn missing_projection_fact(field: &str) -> stellar_agent_core::error::WalletError {
    stellar_agent_core::error::WalletError::Submission(
        stellar_agent_core::error::SubmissionError::RecordUnavailable {
            detail: format!("missing_projection_fact:{field}"),
        },
    )
}

impl CommittedDecision {
    /// The receipt this decision projects.
    ///
    /// `Succeeded` projects to `Success`, `Failed` to `Failed` with the stable
    /// code, and `NotIncluded` to `Ambiguous` with
    /// `accounting.released_on_evidence`. The receipt is keyed by the
    /// attempt's receipt reference and names this decision's commit.
    ///
    /// # Errors
    ///
    /// `submission.record_unavailable` with detail
    /// `missing_projection_fact:<field>` when a required fact is absent, and
    /// for a state with no checked receipt.
    pub fn receipt_projection(
        &self,
    ) -> Result<CheckedReceiptProjection, stellar_agent_core::error::WalletError> {
        if let Some(field) = &self.missing_projection_fact {
            return Err(missing_projection_fact(field));
        }
        let identity = self
            .projection_identity
            .as_ref()
            .ok_or_else(|| missing_projection_fact("source"))?;
        let (status, ledger) = match self.state {
            OperationState::Succeeded => (ReceiptStatus::Success, self.ledger),
            OperationState::Failed => {
                let code = self
                    .failure_code
                    .clone()
                    .ok_or_else(|| missing_projection_fact("failure_code"))?;
                (ReceiptStatus::Failed { code }, self.ledger)
            }
            OperationState::NotIncluded => (ReceiptStatus::Ambiguous, None),
            other => {
                return Err(stellar_agent_core::error::WalletError::Submission(
                    stellar_agent_core::error::SubmissionError::RecordUnavailable {
                        detail: format!(
                            "a {} decision has no checked receipt projection",
                            other.wire_name()
                        ),
                    },
                ));
            }
        };
        Ok(CheckedReceiptProjection::new(
            identity.receipt_reference.clone(),
            stellar_agent_core::hex::encode(&self.tx_hash),
            identity.source.clone(),
            identity.sequence,
            identity.max_time,
            identity.submission_ledger,
            status,
            ledger,
            identity.approval_nonce.clone(),
            self.commit_id.to_hex(),
        )
        .with_destinations(identity.destinations.clone())
        .with_envelope_identity(identity.unsigned_envelope_sha256, self.envelope_sha256))
    }
}

/// The receipt identity of `attempt` from authenticated fields of `wire`,
/// or the name of the first required fact absent.
///
/// A transaction binding that names another transaction or sequence, and
/// sources that disagree, leave the source unauthenticated.
fn projection_identity(
    wire: &WireFile,
    attempt: &WireAttempt,
) -> Result<ReceiptProjectionIdentity, &'static str> {
    let Some((exposure, tx_hash, sequence, max_time, receipt)) = attempt
        .exposure
        .as_ref()
        .and_then(|exposure| match &exposure.identity {
            ExposureIdentity::Classic {
                tx_hash,
                sequence,
                max_time,
                receipt,
                ..
            } => Some((exposure, tx_hash, *sequence, *max_time, receipt)),
            ExposureIdentity::X402 { .. } => None,
        })
    else {
        return Err("source");
    };
    let auth = wire
        .authorizations
        .iter()
        .find(|auth| auth.id == attempt.authorization_id);
    let binding_source = match auth.map(|auth| &auth.binding) {
        Some(DomainBinding::Transaction {
            tx_hash: bound,
            sequence: bound_sequence,
            source,
            ..
        }) => {
            if bound != tx_hash || *bound_sequence != sequence {
                return Err("source");
            }
            Some(source.as_str())
        }
        _ => None,
    };
    // The consumption of the attempt's own authorization, when it names the
    // exposed transaction, sequence, time bound and receipt.
    let consumption = match auth.and_then(|auth| auth.consumption.as_ref()) {
        Some(ConsumptionBinding::Transaction(submission))
            if submission.tx_hash == *tx_hash
                && submission.sequence == sequence
                && submission.max_time == max_time
                && stellar_agent_core::hex::encode(&submission.envelope_hash) == *receipt =>
        {
            Some(submission)
        }
        _ => None,
    };
    let tx_hex = stellar_agent_core::hex::encode(tx_hash);
    let reservation = wire
        .entries
        .iter()
        .flat_map(|bucket| &bucket.records)
        .find(|record| {
            &record.id == receipt
                && record.tx_hash == tx_hex
                && record.sequence == sequence
                && !record.source.is_empty()
        });
    let mut sources = [
        exposure.source.as_deref(),
        binding_source,
        consumption.map(|submission| submission.source.as_str()),
        reservation.map(|record| record.source.as_str()),
    ]
    .into_iter()
    .flatten();
    let source = sources.next().ok_or("source")?;
    if sources.any(|other| other != source) {
        return Err("source");
    }
    let submission_ledger = exposure
        .submission_ledger
        .or(consumption.map(|submission| submission.submission_ledger))
        .or(reservation.map(|record| record.submission_ledger))
        .or(attempt
            .agreed_outcome
            .as_ref()
            .map(|outcome| outcome.ledger))
        .ok_or("submission_ledger")?;
    let approval_nonce = match &attempt.authority {
        OperationAuthority::Policy { .. } => None,
        OperationAuthority::Approval { approval_nonce, .. } => Some(approval_nonce.clone()),
    };
    let mut destinations = [
        consumption.map(|submission| submission.destinations.project()),
        reservation.map(|_| super::store::reservation_destinations(wire, receipt)),
    ]
    .into_iter()
    .flatten();
    let first = destinations.next().unwrap_or_default();
    let destinations = if destinations.any(|value| value != first) {
        Default::default()
    } else {
        first
    };
    Ok(ReceiptProjectionIdentity {
        unsigned_envelope_sha256: auth.and_then(|auth| match auth.binding {
            DomainBinding::Transaction {
                unsigned_envelope_sha256,
                ..
            } => Some(unsigned_envelope_sha256),
            _ => None,
        }),
        destinations,
        source: source.to_owned(),
        sequence,
        max_time,
        receipt_reference: receipt.clone(),
        submission_ledger,
        approval_nonce,
    })
}

/// A failure's stable code: the committed one, or one derived from the
/// retained result XDR when it is complete and decodes.
fn committed_failure_code(attempt: &WireAttempt, decision: &WireDecision) -> Option<String> {
    if attempt.outcome != Some(OperationState::Failed) {
        return None;
    }
    decision.failure_code.clone().or_else(|| {
        attempt
            .agreed_outcome
            .as_ref()
            .filter(|outcome| !outcome.result_xdr.truncated())
            .and_then(|outcome| failure_code_of(outcome.result_xdr.text()))
    })
}

/// Projects a checked decision using only the selected attempt's authenticated provenance.
fn committed_decision(
    wire: &WireFile,
    record: &WireOperation,
    attempt: &WireAttempt,
) -> Option<CommittedDecision> {
    let decision = attempt.decision.as_ref()?;
    let state = attempt.outcome?;
    let ExposureIdentity::Classic {
        envelope_sha256,
        tx_hash,
        ..
    } = &attempt.exposure.as_ref()?.identity
    else {
        return None;
    };
    let identity = projection_identity(wire, attempt);
    let failure_code = committed_failure_code(attempt, decision);
    let missing = match &identity {
        Err(field) => Some((*field).to_owned()),
        Ok(_) if state == OperationState::Failed && failure_code.is_none() => {
            Some("failure_code".to_owned())
        }
        Ok(_) => None,
    };
    Some(CommittedDecision {
        operation_id: record.id,
        attempt_index: attempt.index,
        state,
        commit_id: decision.commit_id,
        evidence_digest: decision.evidence_digest,
        ledgers: (decision.primary_ledger, decision.witness_ledger),
        envelope_sha256: *envelope_sha256,
        tx_hash: *tx_hash,
        ledger: attempt
            .agreed_outcome
            .as_ref()
            .map(|outcome| outcome.ledger),
        fee_charged: decision.fee_charged,
        not_included: attempt.not_included,
        projected: decision.projected,
        projection_identity: identity.ok(),
        missing_projection_fact: missing,
        failure_code,
    })
}

/// Backfills retained checked outcomes and matched sequence releases under the same authenticated commit path.
pub(super) fn backfill_pair_releases(wire: &mut WireFile) -> bool {
    let before = wire.pair_releases.clone();
    let decisions: Vec<_> = records(wire)
        .iter()
        .flat_map(|record| &record.attempts)
        .filter_map(|attempt| {
            attempt
                .decision
                .as_ref()
                .map(|decision| (attempt.clone(), decision.clone()))
        })
        .collect();
    for (attempt, decision) in decisions {
        // Historical decisions without retained identity material remain held.
        // They do not prevent an independent pair from being evaluated.
        let _ = retain_pair_release(
            wire,
            &attempt,
            decision.commit_id,
            decision.evidence_digest,
            (decision.primary_ledger, decision.witness_ledger),
            true,
        );
    }
    let sequences: Vec<_> = records(wire)
        .iter()
        .flat_map(|record| &record.attempts)
        .filter_map(|attempt| {
            attempt
                .sequence_released
                .as_ref()
                .filter(|seq| seq.is_matched() && seq.primary_ledger > 0)
                .map(|seq| (attempt.clone(), seq.clone()))
        })
        .collect();
    for (attempt, seq) in sequences {
        let mut digest = Sha256::new();
        digest.update(seq.commit_id.as_bytes());
        digest.update(seq.primary_ledger.to_be_bytes());
        digest.update(seq.witness_ledger.to_be_bytes());
        digest.update(seq.min_close_time_ms.to_be_bytes());
        let _ = retain_pair_release(
            wire,
            &attempt,
            seq.commit_id,
            digest.finalize().into(),
            (seq.primary_ledger, seq.witness_ledger),
            false,
        );
    }
    before != wire.pair_releases
}

struct VerifiedReleaseTarget<'a> {
    authorization_id: Option<AuthorizationId>,
    source: &'a str,
    sequence: i64,
    tx_hash: [u8; 32],
    unsigned_envelope_sha256: Option<[u8; 32]>,
    signed_envelope_sha256: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
struct PairReleaseProof {
    commit_id: CommitId,
    evidence_digest: [u8; 32],
    ledgers: (u32, u32),
    outcome_checked: bool,
}

fn retain_pair_release(
    wire: &mut WireFile,
    attempt: &WireAttempt,
    commit_id: CommitId,
    evidence_digest: [u8; 32],
    ledgers: (u32, u32),
    outcome_checked: bool,
) -> Result<(), WindowStoreError> {
    let Some(ExposureIdentity::Classic {
        envelope_sha256,
        tx_hash,
        sequence,
        ..
    }) = attempt.exposure.as_ref().map(|exposure| &exposure.identity)
    else {
        return Err(invalid("a pair release needs a classic exposure"));
    };
    let source = attempt
        .exposure
        .as_ref()
        .and_then(|exposure| exposure.source.as_deref())
        .unwrap_or("");
    retain_verified_pair_releases(
        wire,
        &VerifiedReleaseTarget {
            authorization_id: Some(attempt.authorization_id),
            source,
            sequence: *sequence,
            tx_hash: *tx_hash,
            unsigned_envelope_sha256: None,
            signed_envelope_sha256: Some(*envelope_sha256),
        },
        PairReleaseProof {
            commit_id,
            evidence_digest,
            ledgers,
            outcome_checked,
        },
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "single verified pair-release construction shared by operation and detached recovery"
)]
fn retain_verified_pair_releases(
    wire: &mut WireFile,
    target: &VerifiedReleaseTarget<'_>,
    proof: PairReleaseProof,
) -> Result<(), WindowStoreError> {
    use stellar_agent_core::profile::receipt::EnvelopeIdentity;
    if proof.ledgers.0 == 0
        || proof.ledgers.1 == 0
        || (!proof.outcome_checked && proof.ledgers.0 != proof.ledgers.1)
        || proof.evidence_digest == [0; 32]
    {
        return Err(invalid(
            "a pair release requires matched checked provenance",
        ));
    }
    let chain = wire
        .chain_scope
        .ok_or_else(|| invalid("a pair release has no chain"))?;
    let auth = target.authorization_id.and_then(|id| {
        wire.authorizations
            .iter()
            .find(|auth| auth.id == id)
            .cloned()
    });
    let mut source = target.source.to_owned();
    let mut verified_unsigned = target.unsigned_envelope_sha256;
    let mut verified_signed = target.signed_envelope_sha256;
    let mut identities: Vec<EnvelopeIdentity> = Vec::new();
    let mut push_identity = |identity: EnvelopeIdentity| {
        if !identities.contains(&identity) {
            identities.push(identity);
        }
    };

    if let Some(auth) = &auth
        && let DomainBinding::Transaction {
            source: auth_source,
            sequence: bound_sequence,
            tx_hash: bound_hash,
            unsigned_envelope_sha256,
            ..
        } = &auth.binding
    {
        if ChainScope::for_chain(auth.chain) != chain
            || *bound_sequence != target.sequence
            || *bound_hash != target.tx_hash
        {
            return Err(invalid(
                "a pair release disagrees with its transaction binding",
            ));
        }
        if !source.is_empty() && source != *auth_source {
            return Err(invalid("a pair release has conflicting sources"));
        }
        source.clone_from(auth_source);
        if verified_unsigned.is_some_and(|stored| stored != *unsigned_envelope_sha256) {
            return Err(invalid(
                "a pair release has conflicting unsigned identities",
            ));
        }
        verified_unsigned = Some(*unsigned_envelope_sha256);
        if let Some(super::ledger::ConsumptionBinding::Transaction(consumed)) = &auth.consumption {
            if consumed.source != source
                || consumed.sequence != target.sequence
                || consumed.tx_hash != target.tx_hash
                || consumed.chain_scope.is_some_and(|scope| scope != chain)
            {
                return Err(invalid(
                    "a pair release disagrees with its transaction consumption",
                ));
            }
            if verified_signed.is_some_and(|stored| stored != consumed.envelope_hash) {
                return Err(invalid("a pair release has conflicting signed identities"));
            }
            verified_signed = Some(consumed.envelope_hash);
        }
    }

    let tx_hex = stellar_agent_core::hex::encode(&target.tx_hash);
    let auth_reservation_hex = auth
        .as_ref()
        .and_then(|auth| auth.reservation)
        .map(|id| id.to_hex());
    let signed_hex = verified_signed
        .as_ref()
        .map(|bytes| stellar_agent_core::hex::encode(bytes));
    for row in wire.entries.iter().flat_map(|bucket| &bucket.records) {
        if row.chain_scope.or(wire.chain_scope) != Some(chain)
            || row.sequence != target.sequence
            || row.tx_hash != tx_hex
            || row.id.is_empty()
            || auth_reservation_hex.as_deref() == Some(row.id.as_str())
        {
            continue;
        }
        let row_matches_signed = signed_hex.as_deref() == Some(row.id.as_str());
        let row_matches_auth = target
            .authorization_id
            .is_some_and(|id| row.authorization_id == Some(id));
        let row_matches_unsigned = verified_unsigned
            .is_some_and(|unsigned| row.unsigned_envelope_sha256 == Some(unsigned));
        let row_matches_legacy = row.authorization_id.is_none()
            && row.unsigned_envelope_sha256.is_none()
            && verified_signed.is_none();
        if !(row_matches_signed || row_matches_auth || row_matches_unsigned || row_matches_legacy) {
            continue;
        }
        if !source.is_empty() && row.source != source {
            return Err(invalid("a pair release has conflicting sources"));
        }
        if source.is_empty() && !row.source.is_empty() {
            source.clone_from(&row.source);
        }
        if row
            .signed_envelope_sha256
            .is_some_and(|signed| verified_signed.is_some_and(|expected| signed != expected))
        {
            return Err(invalid("a pair release has conflicting signed identities"));
        }
        if let Some(unsigned) = row.unsigned_envelope_sha256 {
            if verified_unsigned.is_some_and(|expected| expected != unsigned) {
                return Err(invalid(
                    "a pair release has conflicting unsigned identities",
                ));
            }
            verified_unsigned = Some(unsigned);
            push_identity(EnvelopeIdentity::Unsigned(unsigned));
        } else if let Ok(row_signed) = stellar_agent_core::hex::decode_hex32(&row.id)
            && row
                .signed_envelope_sha256
                .is_none_or(|stored| stored == row_signed)
            && verified_signed.is_none_or(|expected| expected == row_signed)
        {
            push_identity(EnvelopeIdentity::LegacySigned(row_signed));
        }
    }

    if source.is_empty() {
        return Err(invalid(
            "a pair release lacks authenticated source material",
        ));
    }
    if let Some(unsigned) = verified_unsigned {
        push_identity(EnvelopeIdentity::Unsigned(unsigned));
    }
    if let Some(signed) = verified_signed
        && (verified_unsigned.is_none() || auth.as_ref().is_some_and(|auth| !auth.pair_owned))
    {
        push_identity(EnvelopeIdentity::LegacySigned(signed));
    }
    if identities.is_empty() {
        return Err(invalid("a recovery subject lacks its envelope identity"));
    }

    for identity in identities {
        let release = super::ledger::PairRelease {
            chain,
            source: source.clone(),
            sequence: target.sequence,
            identity,
            tx_hash: target.tx_hash,
            commit_id: proof.commit_id,
            evidence_digest: proof.evidence_digest,
            primary_ledger: proof.ledgers.0,
            witness_ledger: proof.ledgers.1,
            outcome_checked: proof.outcome_checked,
        };
        if let Some(existing) = wire.pair_releases.iter_mut().find(|existing| {
            existing.chain == release.chain
                && existing.source == source
                && existing.sequence == target.sequence
                && existing.identity == identity
        }) {
            if proof.outcome_checked && !existing.outcome_checked {
                *existing = release;
            }
        } else {
            wire.pair_releases.push(release);
        }
    }
    Ok(())
}

fn promote_exposed_sending_record(
    record: &mut WireOperation,
    attempt_index: u32,
    now: u64,
    commit: CommitId,
    audit: &mut AuditBatch<'_>,
) -> Result<bool, WindowStoreError> {
    use OperationState as S;
    if record.state != S::Sending || record.kind.is_x402() {
        return Ok(false);
    }
    let attempt = record.attempt_mut(attempt_index)?;
    if attempt.decision.is_some() {
        return Ok(false);
    }
    let Some(ExposureIdentity::Classic { tx_hash, .. }) =
        attempt.exposure.as_ref().map(|exposure| &exposure.identity)
    else {
        return Ok(false);
    };
    let tx_hash = *tx_hash;
    attempt.outcome = Some(S::SentOutcomeUnknown);
    record.result.get_or_insert_default().tx_hash = Some(tx_hash);
    record.step(S::SentOutcomeUnknown, now, None, commit)?;
    audit.transition(
        record,
        Some(attempt_index),
        Some(S::Sending),
        S::SentOutcomeUnknown.wire_name(),
    );
    Ok(true)
}

fn checked_subject_audit(
    chain: &str,
    request: &str,
    subject: &str,
    commit: CommitId,
    digest: [u8; 32],
    ledgers: (u32, u32),
) -> AuditEntry {
    let mut entry = stellar_agent_core::audit_log::NewToolInvocation::new(
        "tx status",
        chain,
        Vec::new(),
        PolicyDecision::Allow,
        request,
    );
    entry.decision_reason = Some(format!(
        "checked recovery subject {subject}; commit {}; evidence {}; primary ledger {}; oracle ledger {}",
        commit.to_hex(),
        stellar_agent_core::hex::encode(&digest),
        ledgers.0,
        ledgers.1
    ));
    AuditEntry::new_tool_invocation(entry)
}

fn classic_selectable(record: &WireOperation, attempt: &WireAttempt) -> bool {
    !record.kind.is_x402()
        && matches!(
            record.state,
            OperationState::Sending
                | OperationState::SentOutcomeUnknown
                | OperationState::Cancelled
        )
        && attempt.decision.is_none()
        && matches!(
            attempt.exposure.as_ref().map(|exposure| &exposure.identity),
            Some(ExposureIdentity::Classic { .. })
        )
}

fn attempt_runnable(
    wire: &WireFile,
    record: &WireOperation,
    attempt: &WireAttempt,
    now: u64,
    configuration: &str,
) -> bool {
    if !classic_selectable(record, attempt) {
        return false;
    }
    let Some(WireExposure {
        identity: ExposureIdentity::Classic { max_time, .. },
        ..
    }) = &attempt.exposure
    else {
        return false;
    };
    let run = RecoveryRunSnapshot::of(
        record.id,
        attempt,
        attempt_account(wire, attempt).as_deref(),
    );
    let view = super::normalize_recovery_run(
        run.as_ref(),
        *max_time,
        attempt.send_by_ms,
        attempt.decision.is_some(),
        now,
    );
    super::recovery_run::recovery_runnable(&view, run.as_ref(), now, configuration)
}

/// Whether `wire` holds a committed decision of the classic attempt whose
/// exposure names receipt `reservation_id` and transaction `tx_hash`.
pub(super) fn committed_exposure_matches(
    wire: &WireFile,
    reservation_id: &str,
    tx_hash: &str,
) -> bool {
    records(wire).iter().any(|record| {
        record.attempts.iter().any(|attempt| {
            attempt.decision.is_some()
                && attempt.exposure.as_ref().is_some_and(|exposure| {
                    matches!(
                        &exposure.identity,
                        ExposureIdentity::Classic { tx_hash: stored, receipt, .. }
                            if receipt == reservation_id
                                && stellar_agent_core::hex::encode(stored) == tx_hash
                    )
                })
        })
    })
}

/// An authenticated classic attempt eligible for recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAttempt {
    /// The owning operation.
    pub operation_id: OperationId,
    /// The exposed attempt's index.
    pub attempt_index: u32,
    /// The signed identity committed before transmission.
    pub exposure: ExposureIdentity,
    /// The attempt's opening time in Unix milliseconds.
    pub started_at_ms: u64,
    /// The exclusive send deadline in Unix milliseconds.
    pub send_by_ms: u64,
    /// The independent lower bound observed before exposure.
    pub pre_exposure_ledger: Option<u32>,
    /// Both cursors, upper bounds and mutable recovery facts.
    pub recovery: RecoveryUpdate,
    /// The authenticated run identity and interpreted metadata, when present.
    pub recovery_run: Option<RecoveryRunSnapshot>,
    /// Whether the immutable sequence release exists; a commit refuses when it changes.
    pub sequence_released: bool,
    /// Whether the attempt's authorization names a window reservation.
    pub reservation_present: bool,
    /// The generation of the verified snapshot that holds the attempt.
    pub generation: u64,
    /// The account whose sequence the attempt consumes, from its
    /// authenticated authorization's transaction binding.
    pub account: Option<String>,
    /// The committed facts of the attempt's first sequence release.
    pub sequence_release: Option<SequenceReleaseInput>,
}

impl<'a> OperationStatus<'a> {
    pub(super) fn has_exposed_sending(
        &self,
        tx_hash: Option<&[u8; 32]>,
    ) -> Result<bool, WindowStoreError> {
        let Some(wire) = self.read_raw()? else {
            return Ok(false);
        };
        Ok(records(&wire).iter().any(|record| {
            record.state == OperationState::Sending
                && !record.kind.is_x402()
                && record.current_attempt().is_some_and(|attempt| {
                    attempt.decision.is_none()
                        && matches!(
                            attempt.exposure.as_ref().map(|exposure| &exposure.identity),
                            Some(ExposureIdentity::Classic { tx_hash: stored, .. })
                                if tx_hash.is_none_or(|hash| hash == stored)
                        )
                })
        }))
    }

    pub(super) fn detached_snapshot(
        &self,
        tx_hash: Option<&[u8; 32]>,
    ) -> Result<(u64, Vec<DetachedRecovery>), WindowStoreError> {
        let Some(wire) = self.read_raw()? else {
            return Ok((0, Vec::new()));
        };
        Ok((wire.generation, detached_subjects(&wire, tx_hash)))
    }

    pub(crate) fn detached_projections(
        &self,
        tx_hash: Option<&[u8; 32]>,
    ) -> Result<Vec<DetachedProjection>, WindowStoreError> {
        Ok(self
            .detached_snapshot(tx_hash)?
            .1
            .iter()
            .filter_map(DetachedRecovery::projection)
            .collect())
    }

    /// Reads scheduling advice for a retained classic attempt, including committed decisions.
    ///
    /// # Errors
    /// Returns the verified window's integrity, keyring and I/O errors.
    pub fn recovery_run_view(
        &self,
        id: OperationId,
        index: u32,
        now_ms: u64,
    ) -> Result<Option<super::RecoveryRunView>, WindowStoreError> {
        let Some(wire) = self.read_raw()? else {
            return Ok(None);
        };
        let Some(attempt) = records(&wire)
            .iter()
            .find(|record| record.id == id)
            .and_then(|record| {
                record
                    .attempts
                    .iter()
                    .find(|attempt| attempt.index == index)
            })
        else {
            return Ok(None);
        };
        let Some(WireExposure {
            identity: ExposureIdentity::Classic { max_time, .. },
            ..
        }) = &attempt.exposure
        else {
            return Ok(None);
        };
        let snapshot =
            RecoveryRunSnapshot::of(id, attempt, attempt_account(&wire, attempt).as_deref());
        Ok(Some(super::normalize_recovery_run(
            snapshot.as_ref(),
            *max_time,
            attempt.send_by_ms,
            attempt.decision.is_some(),
            now_ms,
        )))
    }

    /// A status reader for `profile`'s window in `store`.
    #[must_use]
    pub fn new(store: &'a PersistedWindowStore, profile: &'a Profile) -> Self {
        Self {
            backend: StatusBackend::Persisted(store),
            profile,
        }
    }

    /// A status reader for `profile`'s process-local ephemeral operations.
    ///
    /// # Errors
    /// Refuses when `profile` disagrees with `store`'s identity or requirements.
    pub fn ephemeral(
        store: &'a EphemeralOperations,
        profile: &'a Profile,
    ) -> Result<Self, WindowStoreError> {
        store.check_profile(profile)?;
        Ok(Self {
            backend: StatusBackend::Ephemeral(store),
            profile,
        })
    }

    pub(super) fn read_raw(&self) -> Result<Option<WireFile>, WindowStoreError> {
        ChainScope::for_profile(self.profile)?;
        let wire = match self.backend {
            StatusBackend::Persisted(store) => store.read_for_inspection(self.profile)?,
            StatusBackend::Ephemeral(store) => {
                store.check_profile(self.profile)?;
                Some(store.snapshot().clone())
            }
        };
        if let Some(wire) = &wire {
            provenance::check_records_profile(wire, self.profile)?;
        }
        Ok(wire)
    }

    /// Whether authenticated wallet material records this transaction, even without an operation.
    ///
    /// # Errors
    /// Returns integrity and storage errors without falling back to an endpoint.
    pub fn owns_transaction(&self, tx_hash: &[u8; 32]) -> Result<bool, WindowStoreError> {
        let Some(wire) = self.read_raw()? else {
            return Ok(false);
        };
        let tx_hex = stellar_agent_core::hex::encode(tx_hash);
        Ok(wire.authorizations.iter().any(|auth| {
            matches!(
                auth.binding,
                DomainBinding::Transaction { tx_hash: stored, .. } if stored == *tx_hash
            )
        }) || wire
            .entries
            .iter()
            .flat_map(|bucket| &bucket.records)
            .any(|row| row.tx_hash == tx_hex)
            || wire
                .detached_recovery
                .iter()
                .any(|subject| subject.tx_hash == *tx_hash)
            || wire
                .pair_releases
                .iter()
                .any(|release| release.tx_hash == *tx_hash)
            || records(&wire).iter().any(|record| {
                record.result.as_ref().and_then(|r| r.tx_hash) == Some(*tx_hash)
                    || record.attempts.iter().any(|attempt| {
                        matches!(
                            attempt.exposure.as_ref().map(|e| &e.identity),
                            Some(ExposureIdentity::Classic { tx_hash: stored, .. }) if stored == tx_hash
                        )
                    })
            })
            || tombstones(&wire).iter().any(|tombstone| {
                tombstone.result.as_ref().and_then(|r| r.tx_hash) == Some(*tx_hash)
            }))
    }

    /// The verified window, pruned in memory on the store clock. A read
    /// applies only lifecycle pruning: it promotes and folds nothing, so it
    /// keeps every proof and never refuses on maintenance.
    pub(super) fn read(&self) -> Result<Option<WireFile>, WindowStoreError> {
        let Some(mut wire) = self.read_raw()? else {
            return Ok(None);
        };
        #[cfg(test)]
        tests::progress::after_read();
        super::store::prune_lifecycle(&mut wire, now_ms()?);
        Ok(Some(wire))
    }

    /// Reads progress for the exact retained classic exposure, including historical attempts.
    /// All facts use one authenticated image and the captured store time and configuration.
    /// This query performs no RPC, receipt access, adoption or durable write.
    ///
    /// # Errors
    /// Returns the verified window's integrity, keyring, clock and I/O errors.
    pub fn submission_progress(
        &self,
        tx_hash: &[u8; 32],
    ) -> Result<Option<SubmissionProgress>, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(None);
        };
        let now = now_ms()?;
        let configuration = super::recovery_run::recovery_configuration_digest(self.profile);
        for record in records(&wire) {
            for attempt in &record.attempts {
                let Some(ExposureIdentity::Classic {
                    tx_hash: stored,
                    max_time,
                    envelope_sha256,
                    receipt,
                    ..
                }) = attempt.exposure.as_ref().map(|exposure| &exposure.identity)
                else {
                    continue;
                };
                if stored != tx_hash {
                    continue;
                }
                let decision = committed_decision(&wire, record, attempt);
                let permission = check_attempt_state(record, now)
                    .and_then(|()| check_successor_proof(record))
                    .and_then(|()| {
                        if record.state != OperationState::NotIncluded
                            || record.current_attempt().map(|current| current.index)
                                != Some(attempt.index)
                        {
                            return Err(WindowStoreError::RetryRefused);
                        }
                        predecessor_authorization(&wire, Some(attempt.authorization_id)).map(|_| ())
                    });
                return Ok(Some(SubmissionProgress {
                    operation: OperationView::of_record(record),
                    attempt: attempt.index,
                    tx_hash: *tx_hash,
                    max_time: *max_time,
                    exposure_present: true,
                    outcome_recoverable: attempt_runnable(
                        &wire,
                        record,
                        attempt,
                        now,
                        &configuration,
                    ),
                    projection_pending: decision
                        .as_ref()
                        .is_some_and(|decision| !decision.projected),
                    projection_missing_fact: decision
                        .as_ref()
                        .and_then(|decision| decision.missing_projection_fact.clone()),
                    retry_eligible: permission.is_ok(),
                    retry_refusal: permission.err().map(|error| {
                        crate::operation_entry::operation_refusal(error)
                            .code()
                            .to_owned()
                    }),
                    disagreements: attempt
                        .recovery
                        .as_ref()
                        .map_or(0, |recovery| recovery.disagreements),
                    decision: decision.map(|decision| decision.commit_id),
                    envelope_sha256: *envelope_sha256,
                    receipt: receipt.clone(),
                }));
            }
        }
        Ok(None)
    }

    /// Checks whether [`OperationRecorder::transition`] would accept this edge without writing anything.
    ///
    /// It accepts the chains and provenance the transition owner accepts, and
    /// grants no mint, sign or send authority.
    ///
    /// # Errors
    ///
    /// Returns the read, validation, and transition refusals of [`OperationRecorder::transition`].
    pub fn check_transition(
        &self,
        operation_id: OperationId,
        attempt_index: Option<u32>,
        to: OperationState,
        evidence: &TransitionEvidence,
    ) -> Result<(), WindowStoreError> {
        let now = now_ms()?;
        let original = self.read_raw()?.unwrap_or_default();
        let mut session = Session::for_step(
            self.profile,
            "",
            now,
            &original,
            original.clone(),
            None,
            None,
        );
        session.transition(operation_id, attempt_index, to, evidence)?;
        if session.changed {
            prune_stale(&mut session.wire, now)?;
        }
        Ok(())
    }

    /// The retained slot, the latest attempt's authorization and the
    /// record's execution end once an authority stands, for resolver
    /// inspection.
    pub(crate) fn intent_for_resolution(
        &self,
        id: OperationId,
    ) -> Result<(IntentSlot, Option<AuthorizationId>, Option<u64>), WindowStoreError> {
        let wire = self
            .read()?
            .ok_or_else(|| invalid("the operation is absent"))?;
        let record = records(&wire)
            .iter()
            .find(|record| record.id == id)
            .ok_or_else(|| invalid("the operation is absent"))?;
        Ok((
            record.intent.clone(),
            record
                .current_attempt()
                .map(|attempt| attempt.authorization_id),
            record.execution_expires_at_ms,
        ))
    }

    /// The nonce's approval and its linked operation from one authenticated image.
    pub(crate) fn operation_for_consent(
        &self,
        nonce: &str,
    ) -> Result<Option<(OperationHandle, super::approvals::WireApproval)>, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(None);
        };
        let Some(approval) = wire
            .approvals
            .as_ref()
            .and_then(|section| section.records.iter().find(|r| r.nonce == nonce))
        else {
            return Ok(None);
        };
        let operation = records(&wire)
            .iter()
            .find(|r| r.id == approval.operation_id)
            .ok_or_else(|| invalid("the approval and operation links disagree"))?;
        Ok(Some((OperationHandle::of(operation), approval.clone())))
    }

    /// Filters authenticated scheduling views before the driver's oldest-four limit.
    pub(super) fn runnable_snapshot(
        &self,
        tx_hash: Option<&[u8; 32]>,
        now: u64,
    ) -> Result<Vec<RecoveryAttempt>, WindowStoreError> {
        if tx_hash.is_some() {
            return self.outcome_snapshot(tx_hash);
        }
        let Some(wire) = self.read()? else {
            return Ok(Vec::new());
        };
        let configuration = super::recovery_run::recovery_configuration_digest(self.profile);
        let mut candidates = Vec::new();
        for record in records(&wire) {
            if record.kind.is_x402() {
                continue;
            }
            for attempt in &record.attempts {
                if !classic_selectable(record, attempt) {
                    continue;
                }
                let Some(WireExposure {
                    identity: ExposureIdentity::Classic { tx_hash, .. },
                    ..
                }) = &attempt.exposure
                else {
                    continue;
                };
                if attempt_runnable(&wire, record, attempt, now, &configuration) {
                    candidates.push((
                        attempt.started_at_ms,
                        record.id.to_hex(),
                        attempt.index,
                        *tx_hash,
                    ));
                }
            }
        }
        candidates.sort();
        let mut selected = Vec::new();
        for (_, _, _, hash) in candidates.into_iter().take(4) {
            selected.extend(self.outcome_snapshot(Some(&hash))?);
        }
        Ok(selected)
    }

    /// Reads selected release markers together, including terminal attempts.
    /// An absent attempt or changed exposure has an unavailable marker.
    pub(super) fn sequence_release_states(
        &self,
        attempts: &[RecoveryAttempt],
    ) -> Result<Vec<Option<bool>>, WindowStoreError> {
        let wire = self.read_raw()?;
        Ok(attempts
            .iter()
            .map(|selected| {
                let record = records(wire.as_ref()?)
                    .iter()
                    .find(|record| record.id == selected.operation_id)?;
                let attempt = record.attempts.iter().find(|attempt| {
                    attempt.index == selected.attempt_index
                        && attempt.exposure.as_ref().map(|exposure| &exposure.identity)
                            == Some(&selected.exposure)
                })?;
                Some(
                    attempt
                        .sequence_released
                        .as_ref()
                        .is_some_and(SequenceReleased::is_matched),
                )
            })
            .collect())
    }

    /// Reads the four oldest selectable exposed classic attempts
    /// (`SentOutcomeUnknown`, exposed `Sending`, or `Cancelled` without a
    /// decision) for the outcome stage, attempts with a recorded sequence
    /// release included. A transaction hash selects only its matching
    /// attempt, released or not.
    ///
    /// # Errors
    /// Returns every integrity, keyring and I/O error of the verified window read.
    pub fn outcome_snapshot(
        &self,
        tx_hash: Option<&[u8; 32]>,
    ) -> Result<Vec<RecoveryAttempt>, WindowStoreError> {
        Ok(self
            .classic_snapshot(tx_hash, false)?
            .into_iter()
            .map(|(attempt, _)| attempt)
            .collect())
    }

    /// Every retained classic attempt, each with whether the driver can select
    /// it: an undecided classic exposure in `Sending`, `SentOutcomeUnknown`,
    /// or `Cancelled`.
    pub(super) fn reporting_snapshot(
        &self,
        tx_hash: Option<&[u8; 32]>,
    ) -> Result<Vec<(RecoveryAttempt, bool)>, WindowStoreError> {
        self.classic_snapshot(tx_hash, true)
    }

    fn classic_snapshot(
        &self,
        tx_hash: Option<&[u8; 32]>,
        reporting: bool,
    ) -> Result<Vec<(RecoveryAttempt, bool)>, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(Vec::new());
        };
        let mut attempts = Vec::new();
        for record in records(&wire) {
            if record.kind.is_x402() {
                continue;
            }
            for attempt in &record.attempts {
                let Some(exposure) = &attempt.exposure else {
                    continue;
                };
                let ExposureIdentity::Classic {
                    tx_hash: stored_hash,
                    ..
                } = &exposure.identity
                else {
                    continue;
                };
                let selectable = classic_selectable(record, attempt);
                // A matched release stays selected until a decision resolves it.
                if (!reporting && !selectable) || tx_hash.is_some_and(|hash| hash != stored_hash) {
                    continue;
                }
                let recovery = attempt.recovery.clone().unwrap_or_default();
                let selected = RecoveryAttempt {
                    operation_id: record.id,
                    attempt_index: attempt.index,
                    exposure: exposure.identity.clone(),
                    started_at_ms: attempt.started_at_ms,
                    send_by_ms: attempt.send_by_ms,
                    pre_exposure_ledger: attempt.pre_exposure_ledger,
                    recovery: recovery.snapshot(),
                    recovery_run: RecoveryRunSnapshot::of(
                        record.id,
                        attempt,
                        attempt_account(&wire, attempt).as_deref(),
                    ),
                    sequence_released: attempt.sequence_released.is_some(),
                    reservation_present: wire.authorizations.iter().any(|auth| {
                        auth.id == attempt.authorization_id && auth.reservation.is_some()
                    }),
                    generation: wire.generation,
                    account: attempt_account(&wire, attempt),
                    sequence_release: attempt.sequence_released.as_ref().map(|released| {
                        SequenceReleaseInput {
                            primary_ledger: released.primary_ledger,
                            witness_ledger: released.witness_ledger,
                            min_close_time_ms: released.min_close_time_ms,
                        }
                    }),
                };
                attempts.push((selected, selectable));
            }
        }
        attempts.sort_by_key(|(attempt, _)| {
            (
                attempt.started_at_ms,
                attempt.operation_id.to_hex(),
                attempt.attempt_index,
            )
        });
        if !reporting {
            attempts.truncate(if tx_hash.is_some() { 1 } else { 4 });
        }
        Ok(attempts)
    }

    /// Every committed recovery decision of a retained record: terminal
    /// outcomes and `NotIncluded`, read after the attempt left recovery
    /// selection. A transaction hash selects only its attempt's decision.
    ///
    /// Each decision carries the receipt identity and failure code that the
    /// same verified read authenticates for its attempt, or the name of the
    /// first required fact it lacks. Acknowledged decisions are included.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the verified window read.
    pub fn committed_decisions(
        &self,
        tx_hash: Option<&[u8; 32]>,
    ) -> Result<Vec<CommittedDecision>, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(Vec::new());
        };
        let mut decisions = Vec::new();
        for record in records(&wire) {
            for attempt in &record.attempts {
                let Some(decision) = committed_decision(&wire, record, attempt) else {
                    continue;
                };
                if tx_hash.is_some_and(|hash| hash != &decision.tx_hash) {
                    continue;
                }
                decisions.push(decision);
            }
        }
        Ok(decisions)
    }

    /// Every release obligation the verified window holds at `observation`,
    /// or at the stored observation when `None` is passed. Obligations are
    /// x402 entries strictly past their expiration ledger and terminal
    /// classic attempts whose exposed authorization has no release row.
    /// Obligations take no classic recovery slot.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the verified window read.
    pub fn release_obligations(
        &self,
        observation: Option<WindowObservation>,
    ) -> Result<Vec<ReleaseObligation>, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(Vec::new());
        };
        let observation = observation.or(wire.last_observation);
        Ok(records(&wire)
            .iter()
            .flat_map(|record| {
                record
                    .attempts
                    .iter()
                    .filter_map(|attempt| {
                        obligation_of(&wire, record, attempt, observation.as_ref())
                    })
                    .collect::<Vec<_>>()
            })
            .collect())
    }

    /// Every release obligation the verified window holds before its proof,
    /// with the structural checks of [`Self::release_obligations`] and no
    /// observation. A transaction hash selects only the classic attempt
    /// that exposed it. A candidate proves nothing and adopts nothing; only
    /// [`Self::release_obligations`] at a verified observation names the
    /// due ones.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the verified window read.
    pub fn release_candidates(
        &self,
        tx_hash: Option<&[u8; 32]>,
    ) -> Result<Vec<ReleaseObligation>, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(Vec::new());
        };
        let selected = |attempt: &WireAttempt| {
            tx_hash.is_none_or(|hash| {
                matches!(
                    attempt.exposure.as_ref().map(|exposure| &exposure.identity),
                    Some(ExposureIdentity::Classic { tx_hash: stored, .. }) if stored == hash
                )
            })
        };
        Ok(records(&wire)
            .iter()
            .flat_map(|record| {
                record
                    .attempts
                    .iter()
                    .filter(|attempt| selected(attempt))
                    .filter_map(|attempt| obligation_candidate(&wire, record, attempt))
                    .collect::<Vec<_>>()
            })
            .collect())
    }

    /// The record or tombstone `business_id` names.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the store's reads.
    pub fn view(
        &self,
        business_id: &BusinessId,
    ) -> Result<Option<OperationView>, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(None);
        };
        Ok(records(&wire)
            .iter()
            .find(|record| record.business_id.as_ref() == Some(business_id))
            .map(OperationView::of_record)
            .or_else(|| {
                tombstones(&wire)
                    .iter()
                    .find(|tombstone| tombstone.business_id.as_ref() == Some(business_id))
                    .map(OperationView::of_tombstone)
            }))
    }

    /// The facts a classic commit of the unsigned envelope with digest
    /// `unsigned_envelope_sha256` under `business_id` compares, from one read
    /// of the window, so the target and the envelope's owners agree.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the store's reads.
    pub fn commit_binding(
        &self,
        business_id: &BusinessId,
        unsigned_envelope_sha256: &[u8; 32],
    ) -> Result<CommitBinding, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(CommitBinding::default());
        };
        let records = records(&wire);
        let owners = records
            .iter()
            .filter(|record| bound_envelope(record) == Some(*unsigned_envelope_sha256))
            .map(OperationView::of_record)
            .collect();
        let target = match records
            .iter()
            .find(|record| record.business_id.as_ref() == Some(business_id))
        {
            Some(record) => Some(CommitTarget::Record {
                view: OperationView::of_record(record),
                envelope_sha256: bound_envelope(record),
            }),
            None => tombstones(&wire)
                .iter()
                .find(|tombstone| tombstone.business_id.as_ref() == Some(business_id))
                .map(|tombstone| CommitTarget::Tombstone(OperationView::of_tombstone(tombstone))),
        };
        Ok(CommitBinding { target, owners })
    }

    /// Whether the attempt `attempt` names carries a committed sequence
    /// release. The attempt is the one whose committed classic exposure
    /// names that signed envelope hash; an x402 attempt and an attempt
    /// before its exposure name none.
    ///
    /// The read takes no lock: the caller holds the window guard across it,
    /// so no writer advances the file between the read and the caller's use
    /// of the answer.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the store's reads.
    pub fn sequence_released_unlocked(
        &self,
        attempt: &AttemptRef,
    ) -> Result<bool, WindowStoreError> {
        let AttemptRef::EnvelopeHash(signed) = attempt;
        let Some(wire) = self.read_raw()? else {
            return Ok(false);
        };
        Ok(records(&wire)
            .iter()
            .flat_map(|record| record.attempts.iter())
            .filter(|stored| {
                matches!(
                    stored.exposure.as_ref().map(|exposure| &exposure.identity),
                    Some(ExposureIdentity::Classic { envelope_sha256, .. }) if envelope_sha256 == signed
                )
            })
            .any(|stored| {
                stored
                    .sequence_released
                    .as_ref()
                    .is_some_and(SequenceReleased::is_matched)
            }))
    }

    /// Every open record, and every record or tombstone closed at or after
    /// `ts_ms`.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the store's reads.
    pub fn list_since(&self, ts_ms: u64) -> Result<Vec<OperationView>, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(Vec::new());
        };
        let mut views: Vec<OperationView> = records(&wire)
            .iter()
            .filter(|record| retained_since(record.closed_at_ms, ts_ms))
            .map(OperationView::of_record)
            .collect();
        views.extend(
            tombstones(&wire)
                .iter()
                .filter(|tombstone| retained_since(Some(tombstone.closed_at_ms), ts_ms))
                .map(OperationView::of_tombstone),
        );
        Ok(views)
    }

    /// The native stroops the verified window still reserves at
    /// `observation`, the stored observation when `None` is passed. Each
    /// authorization counts once, except NoHolds domains; release evidence governs it.
    ///
    /// # Errors
    ///
    /// Read errors, or [`WindowStoreError::AccountingOverflow`] for an unrepresentable sum.
    pub fn native_reserved_stroops(
        &self,
        observation: Option<WindowObservation>,
    ) -> Result<i128, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(0);
        };
        let observation = observation.or(wire.last_observation);
        native_reserved(&wire, observation.as_ref())
    }

    /// The retained native exposure usable with this exact balance observation.
    ///
    /// Missing amounts refuse only this projection. Lifecycle and diagnostic
    /// reads remain available. The sum counts every native obligation in
    /// effect only on a file that carries the native coverage marker, at an
    /// observation at or past both admissible floors, as
    /// [`super::refuse_uncovered_floor`] requires of a passing floor.
    ///
    /// # Errors
    ///
    /// `account.unread` for a missing observation, a missing file or marker,
    /// deficient release coverage, or an unquantifiable retained obligation;
    /// `policy.accounting_overflow` for an unrepresentable sum; and every
    /// verified read error.
    pub fn floor_reserved_stroops(
        &self,
        observation: Option<WindowObservation>,
    ) -> Result<u64, WindowStoreError> {
        let unread = || WindowStoreError::PolicyDenied {
            reason: Box::new(stellar_agent_core::policy::DenyReason::AccountUnread),
        };
        let observation = observation.ok_or_else(unread)?;
        let wire = self.read()?.ok_or_else(unread)?;
        super::accounting::floor_reserved(&wire, &observation)
    }

    /// The window's admissible floors.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the store's reads.
    pub fn admissible_floors(&self) -> Result<AdmissibleFloors, WindowStoreError> {
        Ok(self
            .read_raw()?
            .map(|wire| AdmissibleFloors {
                ledger: wire.admissible_floor_ledger,
                close_time_ms: wire.admissible_floor_close_time_ms,
            })
            .unwrap_or_default())
    }

    /// Classifies `rows`, the `operation_evidence` audit rows naming one
    /// operation, against the retained record at `now_ms`.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the store's reads.
    pub fn classify_evidence(
        &self,
        operation_id: OperationId,
        rows: &[EvidenceAuditFacts],
        now_ms: u64,
    ) -> Result<EvidenceClassification, WindowStoreError> {
        let wire = self.read()?.unwrap_or_default();
        let record = records(&wire)
            .iter()
            .find(|record| record.id == operation_id);
        let compacted = tombstones(&wire)
            .iter()
            .any(|tombstone| tombstone.id == operation_id);
        Ok(classify(record, compacted, rows, now_ms))
    }
}

impl SequenceReleases for OperationStatus<'_> {
    fn pair_released(
        &self,
        source: &str,
        sequence: i64,
        identity: stellar_agent_core::profile::receipt::EnvelopeIdentity,
    ) -> bool {
        self.read_raw().ok().flatten().is_some_and(|mut wire| {
            if wire.version < super::store::WIRE_VERSION_PAIR_OWNERSHIP {
                backfill_pair_releases(&mut wire);
            }
            super::ledger::PairReleases {
                wire: &wire,
                chain: ChainScope::for_chain(self.profile.chain_id),
            }
            .pair_released(source, sequence, identity)
        })
    }

    fn unsigned_identity(&self, source: &str, sequence: i64, tx_hash: &str) -> Option<[u8; 32]> {
        let wire = self.read_raw().ok().flatten()?;
        super::ledger::PairReleases {
            wire: &wire,
            chain: ChainScope::for_chain(self.profile.chain_id),
        }
        .unsigned_identity(source, sequence, tx_hash)
    }
    fn sequence_released(&self, attempt: &AttemptRef) -> bool {
        self.sequence_released_unlocked(attempt)
            .unwrap_or_else(|error| {
                tracing::warn!(
                    code = error.submission_code(),
                    "operation store: a sequence release could not be read; the sequence stays held"
                );
                false
            })
    }
}

/// The receipt facts of a claim, or of a gate, that continues one operation:
/// committed sequence releases, and the attempts of that operation whose
/// receipts may carry its approval nonce.
///
/// A holder carries the nonce when its signed envelope names an exposed
/// attempt of the canonical operation that ended in a checked
/// non-inclusion. The reads take no lock; a claim holds the window lock
/// across them.
pub struct ApprovalLineage<'a> {
    status: OperationStatus<'a>,
    operation: Option<OperationId>,
}

impl<'a> ApprovalLineage<'a> {
    /// The facts of `store` for a claim that continues `operation`; `None`
    /// confirms no carrier.
    #[must_use]
    pub fn new(
        store: &'a PersistedWindowStore,
        profile: &'a Profile,
        operation: Option<OperationId>,
    ) -> Self {
        Self {
            status: OperationStatus::new(store, profile),
            operation,
        }
    }

    fn carried(&self, holder: &AttemptRef) -> Result<bool, WindowStoreError> {
        let AttemptRef::EnvelopeHash(signed) = holder;
        let Some(operation) = self.operation else {
            return Ok(false);
        };
        let Some(wire) = self.status.read_raw()? else {
            return Ok(false);
        };
        Ok(
            canonical_attempt(&wire, signed).is_some_and(|(record, attempt)| {
                record.id == operation && checked_not_included(attempt)
            }),
        )
    }
}

impl OperationStatus<'_> {
    /// Whether the approval nonce of the receipt whose signed envelope is
    /// `signed` stays held for a successor attempt: the receipt's attempt
    /// belongs to a canonical operation that is neither terminal nor past its
    /// execution expiry at the store clock. The receipt then owes its
    /// approval tombstone until one of those ends.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring and I/O error of the store's read, and the
    /// clock's.
    pub fn approval_kept_for_retry(&self, signed: &[u8; 32]) -> Result<bool, WindowStoreError> {
        let Some(wire) = self.read_raw()? else {
            return Ok(false);
        };
        let now = now_ms()?;
        Ok(canonical_attempt(&wire, signed).is_some_and(|(record, _)| {
            !record.state.is_terminal()
                && record.execution_expires_at_ms.is_none_or(|end| now < end)
        }))
    }
}

impl SequenceReleases for ApprovalLineage<'_> {
    fn pair_released(
        &self,
        source: &str,
        sequence: i64,
        identity: stellar_agent_core::profile::receipt::EnvelopeIdentity,
    ) -> bool {
        self.status.pair_released(source, sequence, identity)
    }

    fn unsigned_identity(&self, source: &str, sequence: i64, tx_hash: &str) -> Option<[u8; 32]> {
        self.status.unsigned_identity(source, sequence, tx_hash)
    }
    fn sequence_released(&self, attempt: &AttemptRef) -> bool {
        self.status.sequence_released(attempt)
    }

    fn carries_approval(&self, holder: &AttemptRef) -> bool {
        self.carried(holder).unwrap_or_else(|error| {
            tracing::warn!(
                code = error.submission_code(),
                "operation store: an approval holder could not be read; the approval stays held"
            );
            false
        })
    }
}

/// The digest of the unsigned envelope `record`'s intent binds: an
/// `Envelope` slot's digest, or the digest of a `Canonical` record's stored
/// envelope text. `None` for x402.
fn bound_envelope(record: &WireOperation) -> Option<[u8; 32]> {
    match &record.intent {
        IntentSlot::Envelope {
            unsigned_envelope_sha256,
            ..
        } => Some(*unsigned_envelope_sha256),
        IntentSlot::Canonical { .. } => record
            .envelope_xdr
            .as_ref()
            .map(|xdr| Sha256::digest(xdr.as_bytes()).into()),
        IntentSlot::X402 { .. } => None,
    }
}

/// The facts of one `operation_evidence` audit row the verifier compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceAuditFacts {
    /// The attempt the row names.
    pub attempt_index: u32,
    /// The row's `evidence_seqs` range, first and last.
    pub evidence_seqs: Option<(u64, u64)>,
    /// Whether the row is release-flagged.
    pub sequence_released: bool,
    /// The row's commit identifier.
    pub commit_id: CommitId,
    /// When the row was appended, in Unix milliseconds.
    pub appended_at_ms: u64,
}

/// The class of one evidence sequence number of an audit row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceSequenceClass {
    /// The record retains the sequence under the row's commit.
    Committed,
    /// The record retains the sequence under another commit that another
    /// row names with a range containing it.
    Superseded,
    /// The record does not retain the sequence, which is at most its
    /// committed sequence; neither commit nor failure is claimed.
    Evicted,
    /// The sequence is above the record's committed sequence: a commit that
    /// failed after its append.
    Uncommitted,
    /// The sequence contradicts the record.
    Tampered,
}

/// The verdict on one `operation_evidence` audit row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceVerdict {
    /// The record is retained; each sequence and the release flag carry
    /// their class.
    Retained {
        /// Each sequence of the row's range with its class.
        sequences: Vec<(u64, EvidenceSequenceClass)>,
        /// The class of the row's release flag, when it is set.
        release: Option<EvidenceSequenceClass>,
    },
    /// The record was compacted to a tombstone; the row is accepted.
    Compacted,
    /// Neither record nor tombstone remains and the row is older than the
    /// tombstone retention.
    BeyondRetention,
    /// Neither record nor tombstone remains inside the tombstone retention.
    Orphan,
}

impl EvidenceVerdict {
    /// Whether any sequence or the release flag is tampered; the verifier
    /// accepts every other row.
    #[must_use]
    pub fn tampered(&self) -> bool {
        match self {
            Self::Retained { sequences, release } => {
                sequences
                    .iter()
                    .any(|(_, class)| *class == EvidenceSequenceClass::Tampered)
                    || *release == Some(EvidenceSequenceClass::Tampered)
            }
            Self::Compacted | Self::BeyondRetention | Self::Orphan => false,
        }
    }
}

/// The verdicts on a record's audit rows, and the retained facts no row
/// names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceClassification {
    /// One verdict per audit row, in input order.
    pub verdicts: Vec<EvidenceVerdict>,
    /// Retained `(attempt, sequence)` rows no audit row names with their
    /// commit and a containing range; each is tampered.
    pub unnamed_rows: Vec<(u32, u64)>,
    /// Attempts whose sequence release no release-flagged row of the attempt
    /// names; each is tampered.
    pub unnamed_releases: Vec<u32>,
}

fn row_contains(row: &EvidenceAuditFacts, commit: CommitId, seq: u64) -> bool {
    row.commit_id == commit
        && row
            .evidence_seqs
            .is_some_and(|(first, last)| first <= seq && seq <= last)
}

/// Classifies `rows` against `record` under the verifier table.
fn classify(
    record: Option<&WireOperation>,
    compacted: bool,
    rows: &[EvidenceAuditFacts],
    now_ms: u64,
) -> EvidenceClassification {
    use EvidenceSequenceClass as C;
    let Some(record) = record else {
        let verdict = |row: &EvidenceAuditFacts| {
            if compacted {
                EvidenceVerdict::Compacted
            } else if now_ms.saturating_sub(row.appended_at_ms) > TOMBSTONE_RETENTION_MS {
                EvidenceVerdict::BeyondRetention
            } else {
                EvidenceVerdict::Orphan
            }
        };
        return EvidenceClassification {
            verdicts: rows.iter().map(verdict).collect(),
            ..EvidenceClassification::default()
        };
    };
    let committed = record.evidence_committed_seq;
    let retained = |seq: u64| {
        record.attempts.iter().find_map(|attempt| {
            attempt
                .evidence
                .iter()
                .find(|row| row.evidence_seq == seq)
                .map(|row| (attempt.index, row.commit_id))
        })
    };
    let mut verdicts = Vec::with_capacity(rows.len());
    for row in rows {
        let attempt = record
            .attempts
            .iter()
            .find(|attempt| attempt.index == row.attempt_index);
        let mut sequences = Vec::new();
        if let Some((first, last)) = row.evidence_seqs {
            let span_ok = first <= last
                && last - first < u64::try_from(MAX_EVIDENCE_ROWS).unwrap_or(u64::MAX)
                && first <= committed.saturating_add(1);
            if !span_ok || attempt.is_none() {
                sequences.push((first, C::Tampered));
            } else {
                for seq in first..=last {
                    let class = match retained(seq) {
                        Some((index, _)) if index != row.attempt_index => C::Tampered,
                        Some((_, commit)) if commit == row.commit_id => C::Committed,
                        Some((_, commit)) => {
                            if rows.iter().any(|other| row_contains(other, commit, seq)) {
                                C::Superseded
                            } else {
                                C::Tampered
                            }
                        }
                        None if seq <= committed => C::Evicted,
                        None => C::Uncommitted,
                    };
                    sequences.push((seq, class));
                }
            }
        }
        let release = row.sequence_released.then(|| {
            match attempt.and_then(|attempt| attempt.sequence_released.as_ref()) {
                Some(released) if released.commit_id == row.commit_id => C::Committed,
                Some(_) | None if attempt.is_some() => C::Uncommitted,
                _ => C::Tampered,
            }
        });
        verdicts.push(EvidenceVerdict::Retained { sequences, release });
    }
    let mut unnamed_rows = Vec::new();
    let mut unnamed_releases = Vec::new();
    for attempt in &record.attempts {
        for evidence in &attempt.evidence {
            if !rows.iter().any(|row| {
                row.attempt_index == attempt.index
                    && row_contains(row, evidence.commit_id, evidence.evidence_seq)
            }) {
                unnamed_rows.push((attempt.index, evidence.evidence_seq));
            }
        }
        if let Some(released) = &attempt.sequence_released
            && !rows.iter().any(|row| {
                row.attempt_index == attempt.index
                    && row.sequence_released
                    && row.commit_id == released.commit_id
            })
        {
            unnamed_releases.push(attempt.index);
        }
    }
    EvidenceClassification {
        verdicts,
        unnamed_rows,
        unnamed_releases,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use std::cell::Cell;
    use std::fs;

    use serial_test::serial;
    use stellar_agent_core::audit_log::schema::{EventKind, EvidenceSeqRange};
    use stellar_agent_core::mainnet::decision::AuthorityScope;
    use stellar_agent_core::policy::pin::{self, Pin, PinScope};
    use stellar_agent_core::policy::v1::criteria::state_store::{
        StateKey, WindowEntry, WindowLimit,
    };
    use stellar_agent_test_support::keyring_mock;
    use tempfile::TempDir;

    use super::super::reset_test::{owner_of, signed_by};
    use super::*;
    use crate::clock::{TestClockGuard, set_now_ms_for_test};
    use crate::mainnet::digest::BindingFacts;
    use crate::mainnet::types::{AuthorizationDomain, MainnetConsumer};
    use crate::policy_state::ledger::{ClaimExpect, DomainBinding, PolicyAuthorityBinding};
    use crate::policy_state::store::{RETENTION_MS, ResetConsent, ResetError};
    use crate::policy_state::{ChainScope, WatchClass, WatchedOperation};

    mod ephemeral;
    pub(crate) mod progress;
    mod projection;
    mod provenance;
    include!("operations_canonical_tests.rs");
    include!("operations_canonical_fold_tests.rs");
    mod preparation_tests;

    #[test]
    #[serial]
    fn reserved_consent_process() {
        use std::sync::Arc;
        use stellar_agent_core::audit_log::tip_anchor::{
            CarrierRecord, InMemoryTipAnchorStore, TipAnchorStore,
        };
        use stellar_agent_core::audit_log::{AuditOutbox, OutboxRowRef};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let Ok(root) = std::env::var("CONSENT_DRAIN_PROCESS") else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let carrier: CarrierRecord =
            serde_json::from_slice(&fs::read(root.join("carrier")).unwrap()).unwrap();
        store.store_carrier_record(&carrier).unwrap();
        store
            .store_outbox_owner_state(1, &fs::read_to_string(root.join("owner")).unwrap())
            .unwrap();
        let outbox = AuditOutbox::for_log_keyed(
            &root.join("audit.jsonl"),
            store.clone(),
            zeroize::Zeroizing::new([0x42; 32]),
        );
        let reservation = outbox.reserve_evidence([55; 32], T0 + 900_000, T0).unwrap();
        let reference: OutboxRowRef = outbox
            .with_evidence_reservation(reservation)
            .append_queued(&AuditEntry::new_approval_attested(
                "PaymentSimulated",
                "stellar_pay_commit",
                None,
                "ABCDEFGHIJKLMNOPQRSTUV",
                "cli",
                "reserved-child",
            ))
            .unwrap();
        // The parent receives the mock owner only after the child's durable append.
        fs::write(
            root.join("owner"),
            store.load_outbox_owner_state(1).unwrap().unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("reference"),
            serde_json::to_vec(&reference).unwrap(),
        )
        .unwrap();
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn outbox_drain_never_reacquires_the_window_lock() {
        use std::sync::Arc;
        use stellar_agent_core::audit_log::tip_anchor::{
            InMemoryTipAnchorStore, KeyedAuditAccess, TipAnchorStore,
        };
        use stellar_agent_core::audit_log::{AuditWriter, OutboxRowRef};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = Fx::new();
        let root = fx._dir.path();
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = AuditWriter::open(
            fx.profile.audit_log_path.clone(),
            Some(KeyedAuditAccess::new(
                zeroize::Zeroizing::new([0x42; 32]),
                store.clone(),
            )),
        )
        .unwrap();
        writer.initialize_consent_evidence().unwrap();
        fs::write(
            root.join("carrier"),
            serde_json::to_vec(&store.load_carrier_record().unwrap().unwrap()).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("owner"),
            store.load_outbox_owner_state(1).unwrap().unwrap(),
        )
        .unwrap();
        let child_home = root.join("child-home");
        stellar_agent_test_support::sandbox::mark_sandbox(&child_home).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "policy_state::operations::tests::reserved_consent_process",
            ])
            .env("CONSENT_DRAIN_PROCESS", root)
            .env("STELLAR_AGENT_HOME", &child_home)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "child: {}; stderr: {}; stdout: {}",
            child.status,
            String::from_utf8_lossy(&child.stderr),
            String::from_utf8_lossy(&child.stdout)
        );
        store
            .store_outbox_owner_state(1, &fs::read_to_string(root.join("owner")).unwrap())
            .unwrap();
        let reference: OutboxRowRef =
            serde_json::from_slice(&fs::read(root.join("reference")).unwrap()).unwrap();
        assert!(
            !writer
                .outbox_evidence()
                .unwrap()
                .unwrap()
                .contains_delivered(&[55; 32], &reference)
        );
        struct LockedAudit<'a> {
            writer: &'a mut AuditWriter,
            store: &'a PersistedWindowStore,
            profile: &'a Profile,
            observed: bool,
        }
        impl OperationAudit for LockedAudit<'_> {
            fn append(&mut self, entry: AuditEntry) -> Result<(), String> {
                assert!(
                    WindowStoreLock::acquire_for(
                        self.store.path(),
                        &self.profile.policy_window_state_key_id
                    )
                    .is_err(),
                    "the recorder retains its single window lock"
                );
                self.observed = true;
                OperationAudit::append(self.writer, entry)
            }
        }
        let mut audit = LockedAudit {
            writer: &mut writer,
            store: &fx.store,
            profile: &fx.profile,
            observed: false,
        };
        OperationRecorder::new(&fx.store, &fx.profile, &mut audit, REQUEST_ID)
            .open(&request("reserved-drain", canonical(1)))
            .unwrap();
        assert!(audit.observed);
        assert!(
            writer
                .outbox_evidence()
                .unwrap()
                .unwrap()
                .contains_delivered(&[55; 32], &reference),
            "a real drain delivers while the window lock stays held"
        );
    }

    const T0: u64 = 1_800_000_000_000;
    const CAP: i128 = 1_000;
    const APPROVAL_MS: u64 = 600_000;
    const TTL_MS: u64 = 120_000;
    const SOURCE: &str = "GAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPSABGM";
    const REQUEST_ID: &str = "6f9619ff-8b86-4d11-b42d-00c04fc964ff";
    include!("operations_floor_tests.rs");

    /// An audit sink that keeps its rows, or refuses every append.
    #[derive(Default)]
    pub(crate) struct Sink {
        pub(crate) entries: Vec<AuditEntry>,
        pub(crate) fail: bool,
    }

    impl OperationAudit for Sink {
        fn append(&mut self, entry: AuditEntry) -> Result<(), String> {
            if self.fail {
                return Err("the audit log refused the row".to_owned());
            }
            self.entries.push(entry);
            Ok(())
        }
    }

    pub(crate) struct Fx {
        _dir: TempDir,
        pub(crate) profile: Profile,
        pub(crate) store: PersistedWindowStore,
        pub(crate) clock: TestClockGuard,
        pub(crate) sink: Sink,
        nonces: Cell<u32>,
        /// The consent fixture whose profile [`Self::approve`] records under.
        consent: Option<stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture>,
        /// Keeps the unkeyed fixture's legacy payment consent unenforced, as
        /// the approvals fixture does; a fixture without approvals needs none.
        _unpublished: Option<super::super::approvals::ConsentEvidenceDisableGuard>,
    }

    /// A wall clock fixed at one instant, so a consent ceremony runs on the
    /// fixture clock.
    struct FixedWall(u64);

    impl stellar_agent_core::timefmt::Clock for FixedWall {
        fn now_unix_ms(&self) -> Result<u64, stellar_agent_core::wallet::WalletLifecycleError> {
            Ok(self.0)
        }
    }

    impl Fx {
        /// A mainnet profile whose policy pin names sequence 7, digest `[7; 32]`.
        pub(crate) fn new() -> Self {
            keyring_mock::install().unwrap();
            let dir = TempDir::new().unwrap();
            let mut profile = Profile::builder_mainnet_named(
                "ops",
                "https://rpc.example",
                "stellar-agent-signer-ops",
                "acct",
                "n-svc",
                "n-acct",
            )
            .build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            Self::with_profile(dir, profile, None)
        }

        /// [`Self::new`] on the profile of a consent fixture, so
        /// [`Self::approve`] can record durable approvals.
        pub(crate) fn with_approvals() -> Self {
            let consent =
                stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture::new("ops");
            let dir = TempDir::new().unwrap();
            let mut profile = consent.profile().clone();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            // The fixture's pin lives under its own window key, so the consent
            // fixture keeps its policy pin.
            profile.policy_window_state_key_id =
                stellar_agent_core::profile::schema::KeyringEntryRef::new("ops-window", "ops");
            Self::with_profile(dir, profile, Some(consent))
        }

        pub(crate) fn with_profile(
            dir: TempDir,
            profile: Profile,
            consent: Option<stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture>,
        ) -> Self {
            let store = PersistedWindowStore::at_path(dir.path().join("ops.window"));
            let unpublished = consent.as_ref().map(|fixture| {
                super::super::approvals::ConsentEvidenceDisableGuard::new(
                    fixture.name(),
                    stellar_agent_core::approval::witness::ApprovedKind::Payment,
                )
            });
            let fx = Self {
                _dir: dir,
                profile,
                store,
                clock: set_now_ms_for_test(T0),
                sink: Sink::default(),
                nonces: Cell::new(0),
                consent,
                _unpublished: unpublished,
            };
            let lock = WindowStoreLock::acquire_for(
                fx.store.path(),
                &fx.profile.policy_window_state_key_id,
            )
            .unwrap();
            pin::write_for_test(
                &lock,
                &PinScope::for_profile(fx.store.path(), &fx.profile),
                &Pin::new(7, [7; 32], owner_of(11)).unwrap(),
            )
            .unwrap();
            fx
        }

        pub(crate) fn recorder(&mut self) -> OperationRecorder<'_> {
            OperationRecorder::new(&self.store, &self.profile, &mut self.sink, REQUEST_ID)
        }

        fn now(&self) -> u64 {
            crate::clock::now_ms().unwrap()
        }

        pub(in crate::policy_state) fn wire(&self) -> WireFile {
            self.store
                .read_for_inspection(&self.profile)
                .unwrap()
                .unwrap()
        }

        fn generation(&self) -> u64 {
            self.store
                .read_for_inspection(&self.profile)
                .unwrap()
                .map_or(0, |wire| wire.generation)
        }

        pub(in crate::policy_state) fn record(&self, id: OperationId) -> WireOperation {
            records(&self.wire())
                .iter()
                .find(|record| record.id == id)
                .cloned()
                .unwrap()
        }

        fn auth(&self, id: AuthorizationId) -> WireAuthorization {
            self.wire()
                .authorizations
                .into_iter()
                .find(|auth| auth.id == id)
                .unwrap()
        }

        fn open(&mut self, request: &OpenRequest) -> Result<OpenOutcome, WindowStoreError> {
            self.recorder().open(request)
        }

        pub(crate) fn open_new(&mut self, request: &OpenRequest) -> OperationHandle {
            match self.open(request).unwrap() {
                OpenOutcome::New(handle) => handle,
                other => panic!("expected a new record, got {other:?}"),
            }
        }

        /// Rewrites the committed window through the generation commit,
        /// without pruning.
        pub(in crate::policy_state) fn rewrite(&self, change: impl FnOnce(&mut WireFile)) {
            let lock = WindowStoreLock::acquire_for(
                self.store.path(),
                &self.profile.policy_window_state_key_id,
            )
            .unwrap();
            let (key, _) = self.store.load_or_mint_key(&self.profile).unwrap();
            let gen_entry = generation_entry_ref(&self.profile);
            let original = self
                .store
                .read_verified(&self.profile, &key, &gen_entry)
                .unwrap();
            let mut next = original.clone();
            change(&mut next);
            self.store
                .commit_generation(&key, &gen_entry, original, next)
                .unwrap();
            drop(lock);
        }

        /// Runs a pruning writer at the current clock.
        fn prune_now(&self) {
            self.store.record_and_persist(&self.profile, &[]).unwrap();
        }

        /// A policy authority of its own rule index, so two calls never name
        /// the same authority. A test whose subject is an approval records
        /// one with [`Self::approve`].
        fn fresh_policy(&self) -> MintAuthority {
            let n = self.nonces.get() + 1;
            self.nonces.set(n);
            MintAuthority::Policy(PolicyAuthorityBinding {
                policy_digest: [7; 32],
                policy_sequence: 7,
                rule_index: n,
                evaluated_at_ms: self.now(),
                governing_until_ms: self.now() + APPROVAL_MS,
                scope: AuthorityScope::Classic,
            })
        }

        /// Records a durable approval of `operation` on the fixture clock:
        /// its pending record and the operator's consent, through the
        /// producer facades, and returns its authority.
        fn approve(&self, operation: OperationId) -> MintAuthority {
            use super::super::approvals::{
                ApprovalRecorder, PendingApprovalFacts,
                tests::{Rows, proof},
            };
            let fixture = self.consent.as_ref().expect("a fixture with approvals");
            let now = self.now();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.home());
            let _wall = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
                FixedWall(now),
            ));
            let entry = fixture.payment(APPROVAL_MS);
            let (witness, payload) =
                proof(fixture, &entry, &format!("{}.toml", entry.approval_nonce));
            let intent_digest = self.record(operation).intent.intent_digest();
            let mut rows = Rows::default();
            let mut recorder = ApprovalRecorder::new(&self.store, &self.profile, &mut rows, "ok");
            let view = recorder
                .open_pending(
                    operation,
                    &PendingApprovalFacts {
                        nonce: witness.nonce().to_owned(),
                        kind: witness.kind(),
                        subject_kind: witness.subject_kind(),
                        subject: witness.subject(),
                        intent_digest,
                        created_at_ms: witness.created_at_ms(),
                        waiting_expires_at_ms: witness.expires_at_ms(),
                        rule_ttl_ms: APPROVAL_MS,
                    },
                    stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                )
                .unwrap();
            recorder
                .record_consent(view.record.id, &witness, &payload)
                .unwrap();
            MintAuthority::Approval {
                nonce: witness.nonce().to_owned(),
                expires_at_ms: now + APPROVAL_MS,
            }
        }

        pub(crate) fn policy(&self) -> MintAuthority {
            MintAuthority::Policy(PolicyAuthorityBinding {
                policy_digest: [7; 32],
                policy_sequence: 7,
                rule_index: 0,
                evaluated_at_ms: self.now(),
                governing_until_ms: self.now() + APPROVAL_MS,
                scope: AuthorityScope::Classic,
            })
        }

        pub(crate) fn mint_request(
            &self,
            binding: DomainBinding,
            authority: MintAuthority,
            holds: Vec<WindowEntry>,
        ) -> MintRequest {
            MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                intent_digest: None,
                predecessor: None,
                approval_operation: None,
                chain: self.profile.chain_id,
                consumer: match binding.domain() {
                    AuthorizationDomain::Soroban => MainnetConsumer::X402Create,
                    _ => MainnetConsumer::CliPay,
                },
                binding,
                policy_sequence: 7,
                policy_digest: [7; 32],
                authority,
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: TTL_MS,
                bindings: BindingFacts {
                    endpoint: None,
                    signer: [2; 32],
                    policy: [3; 32],
                    enablement: [4; 32],
                    witness: None,
                    reservation: None,
                    authority: [7; 32],
                    audit: [8; 32],
                    restriction: None,
                },
                holds,
                parent: None,
                operation: None,
                floor: None,
                native_reservation: None,
            }
        }

        pub(crate) fn operation_mint_request(
            &self,
            handle: &OperationHandle,
            binding: DomainBinding,
            authority: MintAuthority,
            holds: Vec<WindowEntry>,
        ) -> MintRequest {
            let record = self.record(handle.id());
            let mut request = self.mint_request(binding, authority, holds);
            request.operation = Some(OperationLink {
                operation_id: handle.id(),
                attempt_index: u32::try_from(record.attempts.len()).unwrap() + 1,
            });
            if let IntentSlot::Canonical { intent_digest, .. } = handle.intent() {
                request.intent_digest = Some(*intent_digest);
                request.predecessor = record
                    .current_attempt()
                    .map(|attempt| attempt.authorization_id);
            }
            request
        }

        pub(crate) fn claim(&self, request: &MintRequest, minted: &MintedRecord) {
            self.store
                .claim_authorization(
                    &self.profile,
                    minted.id,
                    &ClaimExpect {
                        operation: request.operation,
                        intent_digest: request.intent_digest,
                        predecessor: request.predecessor,
                        domain: request.binding.domain(),
                        consumer: request.consumer,
                        bindings_digest: minted.bindings_digest,
                        policy_sequence: request.policy_sequence,
                        policy_digest: request.policy_digest,
                        authority: request.authority.clone(),
                    },
                )
                .unwrap();
        }

        pub(crate) fn consume_expect(
            &self,
            request: &MintRequest,
            minted: &MintedRecord,
        ) -> super::super::ledger::ConsumeExpect {
            use super::super::ledger::ConsumeExpect;
            use crate::mainnet::digest::entries_digest;
            use crate::mainnet::types::{AuditFacts, RecomputedFacts};
            let audit = AuditFacts {
                segment: [0; 32],
                log_path_digest: [5; 32],
                anchored_count: 10,
            };
            let recomputed = RecomputedFacts {
                content_digest: request.binding.content_digest(),
                entries_digest: entries_digest(&request.holds),
                audit,
            };
            ConsumeExpect::new(
                stellar_agent_core::profile::name::profile_name_for_approval(&self.profile),
                request.chain,
                request.consumer,
                request.binding.clone(),
                request.policy_sequence,
                request.policy_digest,
                request.authority.clone(),
                minted.reservation.as_ref().map(|r| r.id()),
                minted.bindings_digest,
                audit,
                &recomputed,
            )
        }

        /// Opens the next attempt of `handle` under a fresh mint of `binding`.
        fn begin_mint(
            &mut self,
            handle: &OperationHandle,
            request: &MintRequest,
        ) -> Result<AttemptStarted, WindowStoreError> {
            let envelope = (!handle.kind().is_x402()).then(|| AttemptEnvelope {
                xdr: "AAAAENVELOPE".to_owned(),
                unsigned_envelope_sha256: handle.unsigned_envelope_sha256().unwrap_or([0xee; 32]),
            });
            self.recorder().begin_attempt(
                handle,
                &AttemptRequest {
                    envelope,
                    authorization: AttemptAuthorization::Mint(Box::new(request.clone())),
                    send_by_ms: u64::MAX,
                },
            )
        }

        /// Runs one attempt of `handle` to `NotIncluded` under a policy
        /// mint of `tx(n)`: begin, claim, expose, unknown outcome and a
        /// checked, projected non-inclusion.
        fn not_included_attempt(&mut self, handle: &OperationHandle, n: u8) -> u32 {
            let policy = self.policy();
            self.not_included_attempt_under(handle, n, policy)
        }

        /// [`Self::not_included_attempt`] under `authority`.
        fn not_included_attempt_under(
            &mut self,
            handle: &OperationHandle,
            n: u8,
            authority: MintAuthority,
        ) -> u32 {
            let approval = matches!(authority, MintAuthority::Approval { .. });
            let request = self.operation_mint_request(handle, tx(n), authority, vec![]);
            let started = self.begin_mint(handle, &request).unwrap();
            let minted = started.minted.as_ref().unwrap();
            self.claim(&request, minted);
            if approval {
                // A sent attempt's authorization is consumed before the send.
                total_budget::consume(self, &request, minted, n);
            }
            let index = started.attempt_index;
            self.recorder()
                .expose(handle.id(), index, &classic_exposure(n), Some(10))
                .unwrap();
            self.recorder()
                .transition(
                    handle.id(),
                    Some(index),
                    OperationState::SentOutcomeUnknown,
                    &TransitionEvidence::default(),
                )
                .unwrap();
            self.checked_non_inclusion(handle, index, n);
            index
        }

        /// Records attempt `index`'s sequence release, commits a checked
        /// non-inclusion of its exposure `classic_exposure(n)`, and writes
        /// the decision's projection marker.
        fn checked_non_inclusion(&mut self, handle: &OperationHandle, index: u32, n: u8) {
            self.recorder()
                .record_evidence(
                    handle.id(),
                    index,
                    &EvidenceInput {
                        sequence_released: Some(SequenceReleaseInput {
                            primary_ledger: 300,
                            witness_ledger: 300,
                            min_close_time_ms: T0,
                        }),
                        ..EvidenceInput::default()
                    },
                )
                .unwrap();
            let attempt = OperationStatus::new(&self.store, &self.profile)
                .outcome_snapshot(Some(&[n ^ 0x80; 32]))
                .unwrap()
                .pop()
                .unwrap();
            let commit = self
                .recorder()
                .commit_decision(&decide(&attempt, DecidedTransition::NotIncluded(proof())))
                .unwrap();
            self.recorder()
                .acknowledge_projection(handle.id(), index, commit)
                .unwrap();
        }
    }

    fn tx(n: u8) -> DomainBinding {
        DomainBinding::Transaction {
            unsigned_envelope_sha256: [n; 32],
            tx_hash: [n ^ 0x80; 32],
            source: SOURCE.to_owned(),
            sequence: 100 + i64::from(n),
            max_time: None,
        }
    }

    fn soroban(n: u8) -> DomainBinding {
        DomainBinding::Soroban {
            intent_digest: [n; 32],
        }
    }

    fn hold(amount: i128) -> WindowEntry {
        WindowEntry::new(
            StateKey::new("ops", 1, "native", 86_400),
            T0,
            amount,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: CAP,
            },
        )
    }

    fn canonical(n: u8) -> IntentSlot {
        IntentSlot::Canonical {
            intent_digest: [n; 32],
            intent: serde_json::json!({ "op": "pay", "n": n }),
        }
    }

    /// An envelope slot without a deadline, whose next attempt a public mint
    /// may link; a canonical slot's authorization is minted only inside its
    /// attempt's begin.
    pub(crate) fn linkable(n: u8) -> IntentSlot {
        envelope(n, n, 0)
    }

    fn envelope(unsigned: u8, digest: u8, max_time: u64) -> IntentSlot {
        IntentSlot::Envelope {
            unsigned_envelope_sha256: [unsigned; 32],
            intent_digest: [digest; 32],
            max_time,
        }
    }

    fn x402_intent(amount: &str) -> X402Intent {
        X402Intent {
            network: "stellar:pubnet".to_owned(),
            asset: "CAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBA".to_owned(),
            payer: SOURCE.to_owned(),
            pay_to: SOURCE.to_owned(),
            amount: amount.to_owned(),
        }
    }

    fn x402(digest: [u8; 32]) -> IntentSlot {
        IntentSlot::X402 {
            intent_digest: digest,
            intent: x402_intent("100"),
        }
    }

    fn request(business_id: &str, intent: IntentSlot) -> OpenRequest {
        let kind = match intent {
            IntentSlot::X402 { .. } => OperationKind::X402Payment,
            IntentSlot::Envelope { .. } | IntentSlot::Canonical { .. } => OperationKind::Pay,
        };
        OpenRequest {
            business_id: Some(BusinessId::parse(business_id).unwrap()),
            tool: match kind {
                OperationKind::X402Payment => OperationTool::X402CreatePayment,
                _ => OperationTool::CliPay,
            },
            kind,
            envelope_xdr: (kind == OperationKind::Pay).then(|| "AAAASTORED".to_owned()),
            intent,
            prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
            rule_ttl_ms: None,
        }
    }

    fn classic_exposure(n: u8) -> ExposureIdentity {
        ExposureIdentity::Classic {
            envelope_sha256: [n ^ 0x5a; 32],
            tx_hash: [n ^ 0x80; 32],
            sequence: 100 + i64::from(n),
            max_time: 0,
            receipt: stellar_agent_core::hex::encode(&[n ^ 0x5a; 32]),
        }
    }

    fn proof() -> NotIncludedProof {
        let coverage = EndpointCoverage {
            first_ledger: 10,
            last_ledger: 300,
            latest_ledger: 310,
            oldest_ledger: 1,
        };
        NotIncludedProof::AccountSequence {
            primary: coverage,
            witness: coverage,
        }
    }

    fn code(error: &WindowStoreError) -> &'static str {
        error.operation_error().map_or("none", |error| error.code())
    }

    fn evidence_rows(fx: &Fx) -> Vec<(Option<EvidenceSeqRange>, Vec<u64>, bool, String)> {
        fx.sink
            .entries
            .iter()
            .filter_map(|entry| match &entry.event_kind {
                EventKind::OperationEvidence {
                    evidence_seqs,
                    rows,
                    sequence_released,
                    commit_id,
                    ..
                } => Some((
                    *evidence_seqs,
                    rows.iter().map(|row| row.evidence_seq).collect(),
                    *sequence_released,
                    commit_id.clone(),
                )),
                _ => None,
            })
            .collect()
    }

    fn outcome_row(n: u8, ledger: u32) -> EvidenceRowInput {
        EvidenceRowInput {
            endpoint: EvidenceEndpoint::Primary,
            observed_ledger: ledger,
            answer: EvidenceAnswer::Outcome {
                status: Some("NOT_FOUND".to_owned()),
                ledger: None,
                created_at: None,
                tx_hash: Some(stellar_agent_core::hex::encode(&[n; 32])),
                envelope_xdr: None,
                result_xdr: None,
                latest_ledger: Some(ledger),
                oldest_ledger: Some(1),
            },
            digest: [n; 32],
        }
    }

    fn ledger_row(endpoint: EvidenceEndpoint, ledger: u32) -> EvidenceRowInput {
        EvidenceRowInput {
            endpoint,
            observed_ledger: ledger,
            answer: EvidenceAnswer::Ledger {
                expiry_ledger: ledger,
                close_time: T0 / 1_000,
                latest_ledger: ledger,
            },
            digest: Sha256::digest(ledger.to_be_bytes()).into(),
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_emitted_kinds_survive_eviction() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        fx.sink.entries.clear();
        for ledger in 1..=9 {
            fx.recorder()
                .record_evidence(
                    handle.id(),
                    1,
                    &EvidenceInput {
                        rows: vec![
                            ledger_row(EvidenceEndpoint::Primary, ledger),
                            ledger_row(EvidenceEndpoint::Witness, ledger),
                        ],
                        ..EvidenceInput::default()
                    },
                )
                .unwrap();
        }
        assert!(
            fx.record(handle.id()).attempts[0]
                .evidence
                .iter()
                .all(|row| row.observed_ledger > 1)
        );
        assert_eq!(fx.sink.entries.len(), 9);
        for entry in &fx.sink.entries {
            let EventKind::OperationEvidence { rows, .. } = &entry.event_kind else {
                panic!("evidence row required")
            };
            assert_eq!(
                rows.iter().map(|row| row.kind).collect::<Vec<_>>(),
                vec![
                    Some(EvidenceKind::PrimaryLedger),
                    Some(EvidenceKind::OracleLedger)
                ]
            );
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn evidence_key_is_kind_and_observed_ledger() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        let row = ledger_row(EvidenceEndpoint::Primary, 10);
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![row.clone()],
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        let audit_count = fx.sink.entries.len();
        let mut duplicate = row.clone();
        duplicate.digest = [0x42; 32];
        assert_eq!(
            fx.recorder()
                .record_evidence(
                    handle.id(),
                    1,
                    &EvidenceInput {
                        rows: vec![duplicate],
                        recovery: Some(RecoveryUpdate {
                            primary_cursor: Some(11),
                            ..RecoveryUpdate::default()
                        }),
                        ..EvidenceInput::default()
                    }
                )
                .unwrap(),
            None
        );
        assert_eq!(fx.sink.entries.len(), audit_count);
        assert_eq!(
            fx.record(handle.id()).attempts[0]
                .recovery
                .as_ref()
                .unwrap()
                .primary_cursor,
            Some(11)
        );
        let mut later = row;
        later.observed_ledger = 11;
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![
                        later,
                        outcome_row(1, 10),
                        ledger_row(EvidenceEndpoint::Witness, 10),
                    ],
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        assert_eq!(fx.record(handle.id()).evidence_committed_seq, 4);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_evidence_eviction_tie_breaks_on_sequence() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        let release = SequenceReleaseInput {
            primary_ledger: 1,
            witness_ledger: 2,
            min_close_time_ms: T0,
        };
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: (1..=4)
                        .flat_map(|ledger| {
                            [
                                ledger_row(EvidenceEndpoint::Primary, ledger),
                                ledger_row(EvidenceEndpoint::Witness, ledger),
                            ]
                        })
                        .collect(),
                    sequence_released: Some(release),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        let proof = fx.record(handle.id()).attempts[0].sequence_released.clone();
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![ledger_row(EvidenceEndpoint::Primary, 5)],
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        let record = fx.record(handle.id());
        assert_eq!(record.evidence_committed_seq, 9);
        assert_eq!(
            record.attempts[0]
                .evidence
                .iter()
                .map(|row| row.evidence_seq)
                .collect::<Vec<_>>(),
            (2..=9).collect::<Vec<_>>()
        );
        assert_eq!(record.attempts[0].sequence_released, proof);
    }

    /// An exposed classic attempt in `SentOutcomeUnknown`.
    fn unknown_outcome(fx: &mut Fx) -> OperationHandle {
        unknown_named(fx, 1)
    }

    pub(crate) fn unknown_named(fx: &mut Fx, n: u8) -> OperationHandle {
        unknown_with(fx, n, 0, vec![])
    }

    /// An untimed unknown attempt that is due for recovery at its send-by time `due_ms`.
    pub(crate) fn unknown_due(fx: &mut Fx, n: u8, due_ms: u64) -> OperationHandle {
        let handle = unknown_named(fx, n);
        let id = handle.id();
        fx.rewrite(|wire| {
            let record = section_mut(wire)
                .records
                .iter_mut()
                .find(|record| record.id == id)
                .unwrap();
            record.attempts[0].send_by_ms = due_ms;
        });
        handle
    }

    /// A `Sending` attempt of `order-{n}` whose authorization its holder
    /// invalidated unused, so the next expiry step ends it as `NotSent`.
    pub(crate) fn invalidated_sending(fx: &mut Fx, n: u8) -> OperationHandle {
        let handle = fx.open_new(&request(&format!("order-{n}"), canonical(n)));
        let mint = fx.operation_mint_request(&handle, tx(n), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        assert!(
            fx.store
                .invalidate_authorization(&fx.profile, started.authorization_id, "abandoned")
                .unwrap()
        );
        handle
    }

    /// An exposed classic attempt in `SentOutcomeUnknown` with `max_time` and `holds`.
    pub(crate) fn unknown_with(
        fx: &mut Fx,
        n: u8,
        max_time: u64,
        holds: Vec<WindowEntry>,
    ) -> OperationHandle {
        unknown_with_slot(fx, n, max_time, holds, canonical(n))
    }

    pub(crate) fn unknown_with_slot(
        fx: &mut Fx,
        n: u8,
        max_time: u64,
        holds: Vec<WindowEntry>,
        slot: IntentSlot,
    ) -> OperationHandle {
        let handle = fx.open_new(&request(&format!("order-{n}"), slot));
        let mint = fx.operation_mint_request(&handle, tx(n), fx.policy(), holds);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        let mut exposure = classic_exposure(n);
        if let ExposureIdentity::Classic {
            max_time: bound, ..
        } = &mut exposure
        {
            *bound = max_time;
        }
        fx.recorder()
            .expose(handle.id(), started.attempt_index, &exposure, None)
            .unwrap();
        fx.recorder()
            .transition(
                handle.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        handle
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn outcome_snapshot_selects_oldest_eligible_and_targets_by_hash() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let mut ids = Vec::new();
        for n in 1..=5 {
            fx.clock.set(T0 + u64::from(n));
            let holds = if n == 3 { vec![hold(10)] } else { vec![] };
            ids.push(unknown_with(&mut fx, n, T0 / 1_000 - 10, holds).id());
        }
        let snapshot = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        assert_eq!(
            snapshot
                .iter()
                .map(|attempt| attempt.operation_id)
                .collect::<Vec<_>>(),
            ids[..4]
        );
        assert_eq!(
            snapshot
                .iter()
                .map(|attempt| attempt.reservation_present)
                .collect::<Vec<_>>(),
            [false, false, true, false]
        );
        let ExposureIdentity::Classic { tx_hash, .. } = classic_exposure(5) else {
            unreachable!()
        };
        let targeted = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&tx_hash))
            .unwrap();
        assert_eq!(targeted.len(), 1);
        assert_eq!(targeted[0].operation_id, ids[4]);
        fx.rewrite(|wire| {
            let first = &mut section_mut(wire).records[0];
            first.kind = OperationKind::X402Payment;
        });
        let snapshot = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        assert_eq!(
            snapshot
                .iter()
                .map(|attempt| attempt.operation_id)
                .collect::<Vec<_>>(),
            ids[1..]
        );
        let targeted = |fx: &Fx, n: u8| {
            let ExposureIdentity::Classic { tx_hash, .. } = classic_exposure(n) else {
                unreachable!()
            };
            OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(Some(&tx_hash))
                .unwrap()
                .len()
        };
        unknown_with(&mut fx, 6, T0 / 1_000 + 120, vec![]);
        unknown_with(&mut fx, 7, 0, vec![]);
        // A bound far ahead and a zero bound are both evaluated.
        assert_eq!((targeted(&fx, 6), targeted(&fx, 7)), (1, 1));
        let mut bytes = fs::read(fx.store.path()).unwrap();
        let at = bytes
            .windows(7)
            .rposition(|window| window == b"order-2")
            .unwrap();
        bytes[at + 6] = b'9';
        fs::write(fx.store.path(), bytes).unwrap();
        let error = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap_err();
        // Protected profiles report the authentication mismatch as an unverifiable state in either build.
        assert_eq!(
            format!("{error:?}"),
            "MainnetStateUnverifiable { defect: HmacInvalid }"
        );
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn open_returns_new_replay_resumable_and_conflict() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let a = fx.open_new(&request("order-1", canonical(1)));
        assert_eq!(a.state(), OperationState::Prepared);
        assert!(matches!(
            fx.open(&request("order-1", canonical(1))).unwrap(),
            OpenOutcome::Resumable(handle) if handle.id() == a.id()
        ));
        for other in [canonical(2), x402([1; 32])] {
            let before = fx.generation();
            assert!(matches!(
                fx.open(&request("order-1", other)).unwrap(),
                OpenOutcome::Conflict
            ));
            assert_eq!(fx.generation(), before);
        }

        fx.recorder()
            .transition(
                a.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
        assert!(matches!(
            fx.open(&request("order-1", canonical(1))).unwrap(),
            OpenOutcome::Replay(view)
                if view.operation_id == a.id()
                    && view.state == OperationState::Expired
                    && !view.compacted
        ));

        fx.clock.set(T0 + TERMINAL_RETENTION_MS);
        fx.open_new(&request("order-2", canonical(3)));
        assert!(
            tombstones(&fx.wire())
                .iter()
                .any(|tombstone| tombstone.id == a.id())
        );
        assert!(records(&fx.wire()).iter().all(|record| record.id != a.id()));
        assert!(matches!(
            fx.open(&request("order-1", canonical(1))).unwrap(),
            OpenOutcome::Replay(view) if view.operation_id == a.id() && view.compacted
        ));
        for other in [canonical(2), x402([1; 32])] {
            assert!(matches!(
                fx.open(&request("order-1", other)).unwrap(),
                OpenOutcome::Conflict
            ));
        }

        fx.clock.set(T0 + TOMBSTONE_RETENTION_MS);
        let reopened = fx.open_new(&request("order-1", canonical(2)));
        assert_ne!(reopened.id(), a.id());
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn envelope_record_retry_with_the_same_intent_resumes_with_the_stored_envelope() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let first = fx.open_new(&request("order-1", envelope(5, 6, 0)));
        let mut retry = request("order-1", envelope(9, 6, 0));
        retry.envelope_xdr = Some("AAAAANOTHER".to_owned());
        match fx.open(&retry).unwrap() {
            OpenOutcome::Resumable(handle) => {
                assert_eq!(handle.id(), first.id());
                assert_eq!(handle.envelope_xdr(), Some("AAAASTORED"));
                assert_eq!(handle.unsigned_envelope_sha256(), Some([5; 32]));
            }
            other => panic!("expected a resumable record, got {other:?}"),
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn envelope_record_expiry_is_capped_at_max_time() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let max_time = T0 / 1000 + 100;
        let mut open = request("order-1", envelope(5, 6, max_time));
        open.rule_ttl_ms = Some(APPROVAL_MS);
        let handle = fx.open_new(&open);
        assert_eq!(handle.waiting_expires_at_ms(), T0 + 100_000);
        let mint = fx.mint_request(tx(5), fx.fresh_policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        assert_eq!(
            fx.record(handle.id()).execution_expires_at_ms,
            Some(T0 + 100_000)
        );
        assert!(fx.auth(started.authorization_id).expires_ms <= T0 + 100_000);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn begin_attempt_refuses_another_envelope_for_an_envelope_record() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", envelope(5, 6, 0)));
        let before = fx.generation();
        let mint = fx.mint_request(tx(5), fx.fresh_policy(), vec![]);
        let refused = fx.recorder().begin_attempt(
            &handle,
            &AttemptRequest {
                envelope: Some(AttemptEnvelope {
                    xdr: "AAAAOTHER".to_owned(),
                    unsigned_envelope_sha256: [9; 32],
                }),
                authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                send_by_ms: u64::MAX,
            },
        );
        let error = refused.unwrap_err();
        assert!(matches!(error, WindowStoreError::BusinessIdConflict));
        assert_eq!(code(&error), "operation.business_id_conflict");
        assert_eq!(fx.generation(), before);
        assert!(fx.wire().authorizations.is_empty());
        assert_eq!(fx.record(handle.id()).state, OperationState::Prepared);

        fx.begin_mint(&handle, &mint).unwrap();
        assert_eq!(fx.record(handle.id()).state, OperationState::Sending);
    }

    #[test]
    fn business_id_grammar() {
        let code_of = |value: &str| BusinessId::parse(value).map(|_| ()).map_err(|e| e.code());
        assert_eq!(code_of(""), Err("validation.business_id_required"));
        assert_eq!(code_of("a"), Ok(()));
        assert_eq!(code_of(&"a".repeat(64)), Ok(()));
        assert_eq!(
            code_of(&"a".repeat(65)),
            Err("validation.business_id_invalid")
        );
        assert_eq!(code_of("a b"), Err("validation.business_id_invalid"));
        assert_eq!(code_of("\u{20}"), Err("validation.business_id_invalid"));
        assert_eq!(code_of("\u{21}"), Ok(()));
        assert_eq!(code_of("\u{7e}"), Ok(()));
        assert_eq!(code_of("\u{7f}"), Err("validation.business_id_invalid"));
        assert_eq!(code_of("caf\u{e9}"), Err("validation.business_id_invalid"));
        assert!(serde_json::from_str::<BusinessId>("\"\"").is_err());
        assert_eq!(
            serde_json::from_str::<BusinessId>("\"order-1\"").unwrap(),
            BusinessId::parse("order-1").unwrap()
        );
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn waiting_operations_cap_refuses_the_seventeenth() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let mut handles = Vec::new();
        for n in 0..16_u8 {
            handles.push(fx.open_new(&request(&format!("order-{n}"), canonical(n))));
        }
        let before = fx.generation();
        let error = fx.open(&request("order-16", canonical(16))).unwrap_err();
        assert!(matches!(
            error,
            WindowStoreError::OperationCapacity {
                detail: CapacityDetail::WaitingOperations
            }
        ));
        assert_eq!(code(&error), "operation.capacity");
        assert_eq!(fx.generation(), before);
        assert_eq!(records(&fx.wire()).len(), 16);

        fx.recorder()
            .transition(
                handles[0].id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
        fx.open_new(&request("order-16", canonical(16)));
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn begin_attempt_refuses_an_open_attempt_and_a_ninth() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let first = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        fx.begin_mint(&handle, &first).unwrap();
        let again = fx.operation_mint_request(&handle, tx(2), fx.policy(), vec![]);
        let error = fx.begin_mint(&handle, &again).unwrap_err();
        assert!(matches!(error, WindowStoreError::AttemptOpen));
        assert_eq!(code(&error), "operation.attempt_open");

        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        for n in 1..=8_u8 {
            assert_eq!(fx.not_included_attempt(&handle, n), u32::from(n));
        }
        let before = fx.generation();
        let ninth = fx.operation_mint_request(&handle, tx(9), fx.policy(), vec![]);
        let error = fx.begin_mint(&handle, &ninth).unwrap_err();
        assert!(matches!(error, WindowStoreError::AttemptLimit));
        assert_eq!(code(&error), "operation.attempt_limit");
        assert_eq!(fx.generation(), before);
        assert_eq!(fx.record(handle.id()).attempts.len(), 8);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn longest_transition_path_fits_commit_ids() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", linkable(1)));
        fx.recorder()
            .transition(
                handle.id(),
                None,
                OperationState::AwaitingApproval,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let mut linked = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        linked.operation = Some(OperationLink {
            operation_id: handle.id(),
            attempt_index: 1,
        });
        let minted = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        let handle = match fx.open(&request("order-1", linkable(1))).unwrap() {
            OpenOutcome::Resumable(handle) => handle,
            other => panic!("expected the adopted record, got {other:?}"),
        };
        assert_eq!(handle.state(), OperationState::Authorized);
        let started = fx
            .recorder()
            .begin_attempt(
                &handle,
                &AttemptRequest {
                    envelope: Some(AttemptEnvelope {
                        xdr: "AAAAENVELOPE".to_owned(),
                        unsigned_envelope_sha256: [1; 32],
                    }),
                    authorization: AttemptAuthorization::Linked,
                    send_by_ms: u64::MAX,
                },
            )
            .unwrap();
        assert_eq!(started.authorization_id, minted.id);
        fx.claim(&linked, &minted);
        fx.recorder()
            .expose(handle.id(), 1, &classic_exposure(1), None)
            .unwrap();
        fx.recorder()
            .transition(
                handle.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        fx.checked_non_inclusion(&handle, 1, 1);
        for n in 2..=8_u8 {
            fx.not_included_attempt(&handle, n);
        }
        fx.recorder()
            .transition(
                handle.id(),
                Some(8),
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let mut record = fx.record(handle.id());
        assert_eq!(record.commit_ids.len(), COMMIT_IDS_MAX);
        assert_eq!(record.state, OperationState::Expired);
        let error = record.note_commit(CommitId::random()).unwrap_err();
        assert_eq!(code(&error), "internal.unexpected_state");
        assert_eq!(record.commit_ids.len(), COMMIT_IDS_MAX);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn every_edge_outside_the_table_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use OperationState as S;
        let table = [
            (None, S::Prepared),
            (Some(S::Prepared), S::AwaitingApproval),
            (Some(S::Prepared), S::Authorized),
            (Some(S::AwaitingApproval), S::Authorized),
            (Some(S::Prepared), S::Expired),
            (Some(S::AwaitingApproval), S::Expired),
            (Some(S::Authorized), S::Expired),
            (Some(S::NotIncluded), S::Expired),
            (Some(S::Authorized), S::Sending),
            (Some(S::Sending), S::NotSent),
            (Some(S::Sending), S::SentOutcomeUnknown),
            (Some(S::Sending), S::PayloadReleased),
            (Some(S::SentOutcomeUnknown), S::Succeeded),
            (Some(S::SentOutcomeUnknown), S::Failed),
            (Some(S::SentOutcomeUnknown), S::NotIncluded),
            (Some(S::SentOutcomeUnknown), S::Expired),
            (Some(S::SentOutcomeUnknown), S::Cancelled),
            (Some(S::NotIncluded), S::Sending),
        ];
        let froms = std::iter::once(None).chain(S::ALL.into_iter().map(Some));
        let mut admitted = 0;
        for from in froms {
            for to in S::ALL {
                let expected = table.contains(&(from, to));
                assert_eq!(edge_allowed(from, to), expected, "{from:?} -> {to:?}");
                match check_edge(from, to) {
                    Ok(()) => admitted += 1,
                    Err(error) => {
                        assert!(!expected);
                        assert_eq!(code(&error), "internal.unexpected_state");
                    }
                }
            }
        }
        assert_eq!(admitted, table.len());

        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let before = fx.generation();
        for to in [S::Succeeded, S::Sending, S::NotIncluded, S::Cancelled] {
            let error = fx
                .recorder()
                .transition(handle.id(), None, to, &TransitionEvidence::default())
                .unwrap_err();
            assert_eq!(code(&error), "internal.unexpected_state", "{to:?}");
        }
        assert_eq!(fx.generation(), before);
        assert_eq!(fx.record(handle.id()).state, S::Prepared);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn expose_after_not_sent_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        fx.begin_mint(&handle, &mint).unwrap();
        let error = fx
            .recorder()
            .expose(handle.id(), 2, &classic_exposure(1), None)
            .unwrap_err();
        assert_eq!(code(&error), "internal.unexpected_state");
        fx.recorder()
            .transition(
                handle.id(),
                Some(1),
                OperationState::NotSent,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let before = fx.generation();
        let error = fx
            .recorder()
            .expose(handle.id(), 1, &classic_exposure(1), None)
            .unwrap_err();
        assert_eq!(code(&error), "internal.unexpected_state");
        assert_eq!(fx.generation(), before);
        assert!(fx.record(handle.id()).attempts[0].exposure.is_none());
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn begin_attempt_refuses_oversized_envelope_before_mint() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let before = fx.generation();
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let mut unmintable = mint.clone();
        unmintable.authorization_ttl_ms = 0;
        for authorization in [mint.clone(), unmintable] {
            let error = fx
                .recorder()
                .begin_attempt(
                    &handle,
                    &AttemptRequest {
                        envelope: Some(AttemptEnvelope {
                            xdr: "A".repeat(ENVELOPE_XDR_MAX + 1),
                            unsigned_envelope_sha256: [1; 32],
                        }),
                        authorization: AttemptAuthorization::Mint(Box::new(authorization)),
                        send_by_ms: u64::MAX,
                    },
                )
                .unwrap_err();
            assert!(matches!(
                error,
                WindowStoreError::OperationCapacity {
                    detail: CapacityDetail::EnvelopeSize
                }
            ));
            assert_eq!(code(&error), "operation.capacity");
        }
        let record = fx.record(handle.id());
        assert_eq!(record.state, OperationState::Prepared);
        assert!(record.attempts.is_empty());
        assert!(fx.wire().authorizations.is_empty());
        assert_eq!(fx.generation(), before);

        let started = fx
            .recorder()
            .begin_attempt(
                &handle,
                &AttemptRequest {
                    envelope: Some(AttemptEnvelope {
                        xdr: "A".repeat(ENVELOPE_XDR_MAX),
                        unsigned_envelope_sha256: [1; 32],
                    }),
                    authorization: AttemptAuthorization::Mint(Box::new(mint)),
                    send_by_ms: u64::MAX,
                },
            )
            .unwrap();
        assert_eq!(started.attempt_index, 1);
    }

    /// Text of exactly `max` serialized bytes: each `"` serializes as two.
    fn escaped(max: usize) -> String {
        "\"".repeat(max / 2)
    }

    /// A bounded text at its maximal serialized size, marked truncated.
    fn maximal_text(max: usize) -> BoundedText {
        BoundedText {
            text: escaped(max),
            truncated: true,
        }
    }

    /// A record of `intent` with every optional field present and every
    /// text at its bound.
    #[allow(
        clippy::too_many_lines,
        reason = "one literal holding every field of the largest record"
    )]
    fn maximal_record(intent: IntentSlot) -> WireOperation {
        let nonce = "\u{1}".repeat(APPROVAL_NONCE_MAX);
        let authority = OperationAuthority::Approval {
            approval_record_id: Some([0xff; 32]),
            approval_nonce: nonce,
        };
        let mut holds = Vec::new();
        loop {
            let mut next = holds.clone();
            next.push(HoldRef {
                authorization_id: AuthorizationId::from_bytes([0xff; 32]),
                ordinal: u32::MAX,
            });
            if serialized_len(&next) > HOLDS_MAX {
                break;
            }
            holds = next;
        }
        let decision = serde_json::json!({ "d": "x".repeat(PREPARED_DECISION_MAX - 8) });
        assert_eq!(serialized_len(&decision), PREPARED_DECISION_MAX);
        let coverage = EndpointCoverage {
            first_ledger: u32::MAX,
            last_ledger: u32::MAX,
            latest_ledger: u32::MAX,
            oldest_ledger: u32::MAX,
        };
        let evidence_row = WireEvidenceRow {
            endpoint: EvidenceEndpoint::Witness,
            observed_ledger: u32::MAX,
            answer: WireEvidenceAnswer::Outcome {
                status: Some(maximal_text(ENDPOINT_TEXT_MAX)),
                ledger: Some(u32::MAX),
                created_at: Some(u64::MAX),
                tx_hash: Some(maximal_text(ENDPOINT_TEXT_MAX)),
                envelope_xdr: Some([0xff; 32]),
                result_xdr: Some([0xff; 32]),
                latest_ledger: Some(u32::MAX),
                oldest_ledger: Some(u32::MAX),
            },
            digest: [0xff; 32],
            commit_id: CommitId::from_bytes([0xff; 16]),
            evidence_seq: u64::MAX,
        };
        let attempt = WireAttempt {
            index: u32::MAX,
            authorization_id: AuthorizationId::from_bytes([0xff; 32]),
            authority: authority.clone(),
            send_by_ms: u64::MAX,
            request_id: "-".repeat(REQUEST_ID_MAX),
            started_at_ms: u64::MAX,
            outcome: Some(OperationState::SentOutcomeUnknown),
            pre_exposure_ledger: Some(u32::MAX),
            exposure: Some(WireExposure {
                identity: ExposureIdentity::Classic {
                    envelope_sha256: [0xff; 32],
                    tx_hash: [0xff; 32],
                    sequence: i64::MIN,
                    max_time: u64::MAX,
                    receipt: "f".repeat(RECEIPT_REFERENCE_MAX),
                },
                commit_id: CommitId::from_bytes([0xff; 16]),
                exposed_at_ms: u64::MAX,
                source: Some("G".repeat(ACCOUNT_ID_LEN)),
                submission_ledger: Some(u32::MAX),
            }),
            sequence_released: Some(SequenceReleased {
                primary_ledger: u32::MAX,
                witness_ledger: u32::MAX,
                min_close_time_ms: u64::MAX,
                commit_id: CommitId::from_bytes([0xff; 16]),
                released_at_ms: u64::MAX,
            }),
            not_included: Some(NotIncludedProof::CompleteHistory {
                primary: coverage,
                witness: coverage,
            }),
            agreed_outcome: Some(WireAgreedOutcome {
                status: maximal_text(ENDPOINT_TEXT_MAX),
                ledger: u32::MAX,
                created_at: u64::MAX,
                result_xdr: BoundedText {
                    text: "A".repeat(RESULT_XDR_MAX),
                    truncated: true,
                },
                envelope_xdr_sha256: [0xff; 32],
            }),
            evidence: vec![evidence_row; MAX_EVIDENCE_ROWS],
            recovery: Some(WireRecovery {
                primary_cursor: Some(u32::MAX),
                witness_cursor: Some(u32::MAX),
                primary_upper: Some(u32::MAX),
                witness_upper: Some(u32::MAX),
                disagreements: u8::MAX,
                last_pass_at_ms: Some(u64::MAX),
                last_outcome: Some("r".repeat(RECOVERY_OUTCOME_MAX)),
                history_incomplete: true,
                diagnostic: Some(maximal_text(DIAGNOSTIC_MAX)),
            }),
            recovery_run: None,
            decision: Some(WireDecision {
                commit_id: CommitId::from_bytes([0xff; 16]),
                evidence_digest: [0xff; 32],
                primary_ledger: u32::MAX,
                witness_ledger: u32::MAX,
                fee_charged: Some(i64::MIN),
                projected: true,
                failure_code: Some("\\".repeat(NAME_MAX)),
            }),
        };
        WireOperation {
            id: OperationId::from_bytes([0xff; 16]),
            business_id: Some(BusinessId::parse(&"\\".repeat(BUSINESS_ID_MAX)).unwrap()),
            profile: "\\".repeat(NAME_MAX),
            chain_id: Caip2::Mainnet,
            provenance: Some(OperationProvenance::for_requirements(
                stellar_agent_core::profile::ProtectionRequirements::derive(Caip2::Mainnet, None)
                    .unwrap(),
            )),
            state: OperationState::SentOutcomeUnknown,
            tool: OperationTool::X402AuthenticatedPayment,
            kind: OperationKind::X402AuthenticatedPayment,
            intent,
            envelope_xdr: Some("A".repeat(ENVELOPE_XDR_MAX)),
            prepared_decision: Some(decision),
            authority: Some(authority),
            approval_record_id: Some([0xff; 32]),
            holds,
            history: vec![
                HistoryEntry {
                    from: Some(OperationState::SentOutcomeUnknown),
                    to: OperationState::SentOutcomeUnknown,
                    at_ms: u64::MAX,
                    evidence: Some(maximal_text(HISTORY_EVIDENCE_MAX)),
                };
                HISTORY_MAX
            ],
            last_commit_id: Some(CommitId::from_bytes([0xff; 16])),
            commit_ids: vec![CommitId::from_bytes([0xff; 16]); COMMIT_IDS_MAX],
            evidence_committed_seq: u64::MAX,
            attempts: vec![attempt; MAX_ATTEMPTS],
            result: Some(OperationResult {
                tx_hash: Some([0xff; 32]),
                ledger: Some(u32::MAX),
                error_code: Some("\\".repeat(NAME_MAX)),
                payload_released: true,
            }),
            created_at_ms: u64::MAX,
            updated_at_ms: u64::MAX,
            closed_at_ms: Some(u64::MAX),
            execution_expires_at_ms: Some(u64::MAX),
            waiting_expires_at_ms: u64::MAX,
        }
    }

    /// The x402 slot whose zero-padded amount brings the whole tagged value
    /// to `len` serialized bytes.
    fn x402_slot_of_len(len: usize) -> IntentSlot {
        let base = serialized_len(&IntentSlot::X402 {
            intent_digest: [0xff; 32],
            intent: x402_intent(""),
        });
        let slot = IntentSlot::X402 {
            intent_digest: [0xff; 32],
            intent: x402_intent(&format!("{:0>width$}", 1, width = len - base)),
        };
        assert_eq!(serialized_len(&slot), len);
        slot
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn largest_record_fits_m() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let canonical_base = serialized_len(&IntentSlot::Canonical {
            intent_digest: [0xff; 32],
            intent: serde_json::json!({ "memo": "" }),
        });
        let canonical_max = IntentSlot::Canonical {
            intent_digest: [0xff; 32],
            intent: serde_json::json!({ "memo": "\"".repeat((INTENT_SLOT_MAX - canonical_base) / 2) }),
        };
        assert!(serialized_len(&canonical_max) >= INTENT_SLOT_MAX - 1);
        for intent in [
            envelope(0xff, 0xff, u64::MAX),
            canonical_max,
            x402_slot_of_len(INTENT_SLOT_MAX),
        ] {
            let record = maximal_record(intent);
            assert_eq!(record.attempts.len(), MAX_ATTEMPTS);
            for attempt in &record.attempts {
                let exposure = attempt.exposure.as_ref().unwrap();
                assert!(
                    exposure
                        .source
                        .as_deref()
                        .is_some_and(|source| source.len() == ACCOUNT_ID_LEN)
                        && exposure.submission_ledger == Some(u32::MAX),
                    "every attempt carries maximal projection facts"
                );
                assert_eq!(
                    attempt
                        .decision
                        .as_ref()
                        .and_then(|decision| decision.failure_code.as_deref()),
                    Some("\\".repeat(NAME_MAX).as_str())
                );
                assert!(matches!(
                    &exposure.identity,
                    ExposureIdentity::Classic { sequence: i64::MIN, max_time: u64::MAX, receipt, .. }
                        if receipt.len() == RECEIPT_REFERENCE_MAX
                ));
                assert!(matches!(
                    &attempt.authority,
                    OperationAuthority::Approval { approval_nonce, .. }
                        if serialized_text_len(approval_nonce) == 6 * APPROVAL_NONCE_MAX
                ));
            }
            let len = serialized_len(&record);
            assert!(len <= RECORD_MAX, "{len} > {RECORD_MAX}");
        }

        let mut fx = Fx::new();
        let mut fits = request("order-1", x402_slot_of_len(INTENT_SLOT_MAX));
        fits.kind = OperationKind::X402Payment;
        fx.open_new(&fits);
        let before = fx.generation();
        let over = request("order-2", x402_slot_of_len(INTENT_SLOT_MAX + 1));
        let error = fx.open(&over).unwrap_err();
        assert!(matches!(
            error,
            WindowStoreError::OperationCapacity {
                detail: CapacityDetail::IntentSize
            }
        ));
        assert_eq!(code(&error), "operation.capacity");
        assert_eq!(fx.generation(), before);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    #[allow(
        clippy::too_many_lines,
        reason = "The fixture checks framing, both admission boundaries, and protected retention."
    )]
    fn maximum_capacity_retention_184365_1179648() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::store::{WireBucket, WireRecord};
        let mut record = maximal_record(x402_slot_of_len(INTENT_SLOT_MAX));
        let before = serialized_len(&record);
        // Explicit operation provenance adds 88 serialized bytes to the maximal record.
        assert_eq!(before, 142315);
        let raw = format!("{{\"x\":\"{}\"}}", "x".repeat(1016));
        for attempt in &mut record.attempts {
            attempt.recovery_run = Some(serde_json::from_str(&raw).unwrap());
        }
        assert_eq!(serialized_len(&record) - before, 8 * (1024 + 16));
        assert_eq!(serialized_len(&record), 150635);
        assert!(serialized_len(&record) <= RECORD_MAX);
        for attempt in &mut record.attempts {
            attempt.recovery_run = None;
            let ExposureIdentity::Classic { max_time, .. } =
                &mut attempt.exposure.as_mut().unwrap().identity
            else {
                panic!("classic size fixture")
            };
            *max_time = 10;
        }
        let before_valid = serialized_len(&record);
        for attempt in &mut record.attempts {
            let exposure = super::super::recovery_exposure_digest(
                record.id,
                attempt.index,
                &attempt.exposure.as_ref().unwrap().identity,
            )
            .unwrap();
            let raw = serde_json::json!({"version":1, "exposure":exposure, "phase":"stopped",
                "run_started_ms":u64::MAX-3600000, "run_deadline_ms":u64::MAX-3580000,
                "automatic_runs":16, "consecutive_stops":16,
                "stop":{"reason":"account_unavailable","stage":"account","method":"get_ledger_entries",
                    "roles":["primary","oracle"],"ledger":u32::MAX,"target":u32::MAX,
                    "stopped_at_ms":u64::MAX-3600000,"class":"automatic","earliest_retry_ms":u64::MAX}}).to_string();
            assert_eq!(raw.len(), 484);
            attempt.recovery_run = Some(serde_json::from_str(&raw).unwrap());
            assert!(
                RecoveryRunSnapshot::of(record.id, attempt, None)
                    .unwrap()
                    .record()
                    .is_some()
            );
        }
        assert_eq!(serialized_len(&record) - before_valid, 8 * (484 + 16));
        assert!(serialized_len(&record) <= RECORD_MAX);
        assert_eq!(184365 + 8 * (1024 + 16), RECORD_MAX);
        assert_eq!(RECORD_MAX, 192685);
        assert_eq!((16 * RECORD_MAX).div_ceil(65536) * 65536, 3145728);
        assert_eq!(FILE_THRESHOLD, 1048576);
        assert_eq!(
            4194304 - (16 * RECORD_MAX).div_ceil(65536) * 65536,
            FILE_THRESHOLD
        );
        for size in [1179647, 1048576] {
            let mut fx = Fx::new();
            let id = unknown_with_slot(&mut fx, 1, 10, vec![], envelope(1, 1, 0)).id();
            fx.rewrite(|wire| {
                wire.entries.push(WireBucket {
                    scope_specificity: 0,
                    bucket: String::new(),
                    window_secs: 60,
                    records: vec![WireRecord {
                        ts_ms: T0,
                        amount: 1,
                        chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
                        ..WireRecord::confirmed_defaults()
                    }],
                });
                let padding = size - serialized_len(wire);
                wire.entries.last_mut().unwrap().bucket = "p".repeat(padding);
                assert_eq!(serialized_len(wire), size);
            });
            assert_eq!(
                fx.wire().version,
                super::super::store::WIRE_VERSION_PAIR_OWNERSHIP
            );
            let error = fx.open(&request("capacity", canonical(2))).unwrap_err();
            assert_eq!(code(&error), "operation.capacity");
            assert!(matches!(
                error,
                WindowStoreError::OperationCapacity {
                    detail: CapacityDetail::FileSize
                }
            ));
            fx.clock.set(T0 + super::super::store::RETENTION_MS + 1);
            assert!(matches!(
                fx.open(&request("capacity", canonical(2))),
                Ok(OpenOutcome::New(_))
            ));
            assert!(fx.wire().entries.is_empty());
            assert_eq!(fx.record(id).state, OperationState::SentOutcomeUnknown);
        }
        let mut wire = WireFile::default();
        for n in 0..=u16::try_from(TERMINAL_RECORDS_MAX).unwrap() {
            let mut record = terminal_record(n, T0);
            record.attempts = vec![with_opaque_attempt(n)];
            let id = record.id;
            section_mut(&mut wire).records.push(record);
            wire.authorizations.push(unreleased(id));
        }
        Operations::prune(&mut wire, T0 + TERMINAL_RETENTION_MS + 1);
        assert_eq!(records(&wire).len(), TERMINAL_RECORDS_MAX + 1);
        assert!(tombstones(&wire).is_empty());
        wire.authorizations.clear();
        Operations::prune(&mut wire, T0 + TERMINAL_RETENTION_MS + 1);
        assert!(records(&wire).is_empty());
        assert_eq!(tombstones(&wire).len(), TERMINAL_RECORDS_MAX + 1);
    }

    fn with_opaque_attempt(n: u16) -> WireAttempt {
        let mut attempt = maximal_record(envelope(1, 1, 10)).attempts.remove(0);
        attempt.index = u32::from(n) + 1;
        attempt.decision = None;
        attempt.recovery_run = Some(serde_json::from_str("{ \"version\":99 }").unwrap());
        attempt
    }

    /// Stored outcome and account rows keep their bytes, and a nullable
    /// answer omits each absent field without a zero or empty substitute.
    #[test]
    fn legacy_evidence_bytes_survive_the_additive_answer() {
        let hash = "ab".repeat(32);
        let legacy = [
            format!(
                r#"{{"outcome":{{"status":{{"text":"NOT_FOUND"}},"tx_hash":{{"text":"{hash}"}},"latest_ledger":50,"oldest_ledger":1}}}}"#
            ),
            format!(
                r#"{{"outcome":{{"status":{{"text":"SUCCESS"}},"ledger":40,"created_at":1700000000,"tx_hash":{{"text":"{hash}"}},"envelope_xdr":"{hash}","result_xdr":"{hash}","latest_ledger":50,"oldest_ledger":1}}}}"#
            ),
            r#"{"account":{"sequence":7,"latest_ledger":50}}"#.to_owned(),
            r#"{"ledger":{"expiry_ledger":9,"close_time":10,"latest_ledger":50}}"#.to_owned(),
        ];
        for bytes in &legacy {
            let answer: WireEvidenceAnswer = serde_json::from_str(bytes).unwrap();
            assert!(answer.fits(), "{bytes}");
            assert_eq!(&serde_json::to_string(&answer).unwrap(), bytes);
        }
        let absent = WireEvidenceAnswer::from_input(&EvidenceAnswer::Outcome {
            status: Some("NOT_FOUND".to_owned()),
            ledger: None,
            created_at: None,
            tx_hash: None,
            envelope_xdr: None,
            result_xdr: None,
            latest_ledger: None,
            oldest_ledger: None,
        });
        assert_eq!(
            serde_json::to_string(&absent).unwrap(),
            r#"{"outcome":{"status":{"text":"NOT_FOUND"}}}"#
        );
        assert_eq!(absent.kind(), 2);
        let account = WireEvidenceAnswer::from_input(&EvidenceAnswer::Account {
            sequence: None,
            latest_ledger: Some(0),
        });
        assert_eq!(
            serde_json::to_string(&account).unwrap(),
            r#"{"account":{"latest_ledger":0}}"#
        );
        assert_eq!(account.kind(), 1);
        for (answer, endpoint, kind) in [
            (
                absent.clone(),
                EvidenceEndpoint::Primary,
                EvidenceKind::PrimaryOutcome,
            ),
            (
                absent,
                EvidenceEndpoint::Witness,
                EvidenceKind::OracleOutcome,
            ),
            (
                account.clone(),
                EvidenceEndpoint::Primary,
                EvidenceKind::PrimaryAccount,
            ),
            (
                account,
                EvidenceEndpoint::Witness,
                EvidenceKind::OracleAccount,
            ),
        ] {
            let row = WireEvidenceRow {
                endpoint,
                observed_ledger: 50,
                answer,
                digest: [1; 32],
                commit_id: CommitId::from_bytes([2; 16]),
                evidence_seq: 1,
            };
            assert_eq!(row.audit_kind(), kind);
        }
        let overlong = WireEvidenceAnswer::Outcome {
            status: Some(BoundedText {
                text: "x".repeat(ENDPOINT_TEXT_MAX + 1),
                truncated: false,
            }),
            ledger: None,
            created_at: None,
            tx_hash: None,
            envelope_xdr: None,
            result_xdr: None,
            latest_ledger: None,
            oldest_ledger: None,
        };
        assert!(!overlong.fits());
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn free_text_bounds_measure_serialized_bytes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for max in [HISTORY_EVIDENCE_MAX, ENDPOINT_TEXT_MAX, DIAGNOSTIC_MAX] {
            let at = escaped(max);
            assert_eq!(serialized_text_len(&at), max);
            let kept = BoundedText::bound(&at, max);
            assert!(!kept.truncated());
            assert_eq!(kept.text(), at);
            let over = format!("{at}a");
            assert!(over.len() < max);
            let digest = BoundedText::bound(&over, max);
            assert!(digest.truncated());
            assert_eq!(digest.text(), sha256_hex(over.as_bytes()));
            assert!(digest.fits(max));
        }

        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        let note = escaped(HISTORY_EVIDENCE_MAX);
        let mut row = outcome_row(3, 50);
        if let EvidenceAnswer::Outcome {
            status, tx_hash, ..
        } = &mut row.answer
        {
            *status = Some(escaped(ENDPOINT_TEXT_MAX));
            *tx_hash = Some(format!("{}a", escaped(ENDPOINT_TEXT_MAX)));
        }
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![row],
                    recovery: Some(RecoveryUpdate {
                        diagnostic: Some(format!("{}a", escaped(DIAGNOSTIC_MAX))),
                        ..RecoveryUpdate::default()
                    }),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        fx.recorder()
            .transition(
                handle.id(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence {
                    note: Some(note.clone()),
                    clear: Some(ClearForm::Untimed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap();
        let record = fx.record(handle.id());
        let evidence = record.history.last().unwrap().evidence.clone().unwrap();
        assert!(!evidence.truncated());
        assert_eq!(evidence.text(), note);
        let attempt = &record.attempts[0];
        let WireEvidenceAnswer::Outcome {
            status, tx_hash, ..
        } = &attempt.evidence[0].answer
        else {
            panic!("expected an outcome answer");
        };
        let (status, tx_hash) = (status.as_ref().unwrap(), tx_hash.as_ref().unwrap());
        assert!(!status.truncated());
        assert!(tx_hash.truncated());
        assert_eq!(
            tx_hash.text(),
            sha256_hex(format!("{}a", escaped(ENDPOINT_TEXT_MAX)).as_bytes())
        );
        let diagnostic = attempt
            .recovery
            .as_ref()
            .unwrap()
            .diagnostic
            .clone()
            .unwrap();
        assert!(diagnostic.truncated());
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn sweep_adopts_waiting_operation_before_restart() {
        for expired in [false, true] {
            let mut durable = super::super::approvals::tests::Fx::new(86_400_000);
            durable.open();
            let end = durable
                .consent()
                .record
                .consent
                .unwrap()
                .execution_expires_at_ms;
            let request = durable.mint_request();
            let minted = durable
                .store
                .mint_authorization(durable.fixture.profile(), &request)
                .unwrap();
            if expired {
                durable.clock.set(minted.expires_at_ms + 1);
            }
            OperationRecorder::new(
                &durable.store,
                durable.fixture.profile(),
                &mut durable.rows,
                "adopt",
            )
            .expire_due(if expired {
                minted.expires_at_ms + 1
            } else {
                minted.issued_at_ms
            })
            .unwrap();
            assert_eq!(
                durable.wire().operations.as_ref().unwrap().records[0].execution_expires_at_ms,
                Some(end),
                "direct and expiry adoption retain durable consent"
            );
        }
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        #[derive(Debug, Clone, Copy)]
        enum Case {
            ApprovalClassic,
            PolicyClassic,
            X402,
        }
        for case in [Case::ApprovalClassic, Case::PolicyClassic, Case::X402] {
            for after_execution in [false, true] {
                let label = format!("{case:?}, after execution expiry: {after_execution}");
                let mut fx = match case {
                    Case::PolicyClassic => Fx::new(),
                    Case::ApprovalClassic | Case::X402 => Fx::with_approvals(),
                };
                let (slot, binding) = match case {
                    Case::X402 => (x402([1; 32]), soroban(1)),
                    Case::ApprovalClassic | Case::PolicyClassic => (linkable(1), tx(1)),
                };
                let mut open = request("order-1", slot);
                open.rule_ttl_ms = Some(300_000);
                let handle = fx.open_new(&open);

                fx.clock.set(T0 + 299_000);
                let authority = match case {
                    Case::PolicyClassic => fx.policy(),
                    Case::ApprovalClassic | Case::X402 => fx.approve(handle.id()),
                };
                let mut linked =
                    fx.operation_mint_request(&handle, binding, authority.clone(), vec![]);
                linked.operation = Some(OperationLink {
                    operation_id: handle.id(),
                    attempt_index: 1,
                });
                let minted = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
                assert_eq!(minted.expires_at_ms, T0 + 299_000 + TTL_MS, "{label}");

                fx.clock.set(T0 + 299_000 + TTL_MS + 1);
                let other = fx.mint_request(tx(0x40), fx.fresh_policy(), vec![]);
                fx.store.mint_authorization(&fx.profile, &other).unwrap();
                // An approval's operation waits from the moment its durable
                // record opens; a policy operation stays prepared.
                assert_eq!(
                    fx.record(handle.id()).state,
                    match case {
                        Case::PolicyClassic => OperationState::Prepared,
                        Case::ApprovalClassic | Case::X402 => OperationState::AwaitingApproval,
                    },
                    "{label}"
                );
                let untouched = fx.auth(minted.id);
                assert_eq!(untouched.state, AuthorizationState::Open, "{label}");
                assert_eq!(untouched.native_release, None, "{label}");
                let now = fx.now();
                fx.recorder().expire_due(now).unwrap();
                let record = fx.record(handle.id());
                assert_eq!(record.state, OperationState::Authorized, "{label}");
                let execution_end = T0 + 299_000 + APPROVAL_MS;
                assert_eq!(
                    record.execution_expires_at_ms,
                    Some(execution_end),
                    "{label}"
                );
                let swept = fx.auth(minted.id);
                assert_eq!(swept.state, AuthorizationState::Expired, "{label}");
                assert_eq!(swept.disposition, Some(Disposition::Unused), "{label}");
                assert_eq!(
                    swept.native_release.map(|row| (row.class, row.bound)),
                    Some((ReleaseClass::ProvedUnspent, ReleaseBound::Always)),
                    "{label}"
                );

                fx.clock.set(if after_execution {
                    execution_end
                } else {
                    T0 + 500_000
                });
                match (fx.open(&open).unwrap(), after_execution) {
                    (OpenOutcome::Resumable(resumed), false) => {
                        assert_eq!(resumed.state(), OperationState::Authorized, "{label}");
                        let authority = match case {
                            Case::PolicyClassic => fx.policy(),
                            Case::ApprovalClassic | Case::X402 => authority.clone(),
                        };
                        let binding = match case {
                            Case::X402 => soroban(2),
                            Case::ApprovalClassic | Case::PolicyClassic => tx(2),
                        };
                        let remint =
                            fx.operation_mint_request(&resumed, binding, authority, vec![]);
                        let started = fx.begin_mint(&resumed, &remint).unwrap();
                        assert_eq!(started.attempt_index, 1, "{label}");
                        assert_ne!(started.authorization_id, minted.id, "{label}");
                        assert_eq!(
                            fx.auth(started.authorization_id).operation,
                            Some(OperationLink {
                                operation_id: handle.id(),
                                attempt_index: 1
                            }),
                            "{label}"
                        );
                        assert_eq!(
                            fx.record(handle.id()).state,
                            OperationState::Sending,
                            "{label}"
                        );
                    }
                    (OpenOutcome::Replay(view), true) => {
                        assert_eq!(view.state, OperationState::Expired, "{label}");
                    }
                    (other, _) => panic!("{label}: unexpected {other:?}"),
                }
            }
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn sweep_marks_open_unused_with_an_always_row_and_keeps_claimed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = Fx::new();
        let mut open = fx.mint_request(tx(1), fx.fresh_policy(), vec![hold(70)]);
        open.native_reservation = Some(super::super::ledger::NativeReservation {
            debit_stroops: 70,
            fee_stroops: 1,
        });
        let unused = fx.store.mint_authorization(&fx.profile, &open).unwrap();
        let mut claimed_request = fx.mint_request(tx(2), fx.fresh_policy(), vec![hold(30)]);
        claimed_request.native_reservation = open.native_reservation;
        let claimed = fx
            .store
            .mint_authorization(&fx.profile, &claimed_request)
            .unwrap();
        fx.claim(&claimed_request, &claimed);
        let claimed_at = fx.auth(claimed.id).claimed_ms.unwrap();

        fx.clock.set(T0 + TTL_MS);
        fx.prune_now();
        let wire = fx.wire();
        assert_eq!(
            wire.version,
            super::super::store::WIRE_VERSION_PAIR_OWNERSHIP
        );
        assert!(wire.holds.is_empty());
        let unused = fx.auth(unused.id);
        assert_eq!(unused.state, AuthorizationState::Expired);
        assert_eq!(unused.disposition, Some(Disposition::Unused));
        let row = unused.native_release.unwrap();
        assert_eq!(row.class, ReleaseClass::ProvedUnspent);
        assert_eq!(row.bound, ReleaseBound::Always);
        assert_eq!(row.observed_ledger, None);
        let claimed = fx.auth(claimed.id);
        assert_eq!(claimed.state, AuthorizationState::Expired);
        assert_eq!(claimed.disposition, None);
        assert_eq!(claimed.native_release, None);
        {
            use crate::policy_state::budget::{NativeClass, Undecided};
            assert_eq!(
                budget::projected(&fx, unused.id),
                (
                    Some(Disposition::Unused),
                    Some((Ok(false), NativeClass::ProvedUnspent, None))
                ),
                "an Open sweep releases without an observation"
            );
            assert_eq!(
                budget::projected(&fx, claimed.id),
                (
                    None,
                    Some((Err(Undecided::NoObservation), NativeClass::Live, None))
                ),
                "a claimed expiry keeps a live reservation"
            );
        }
        assert!(
            wire.entries
                .iter()
                .flat_map(|bucket| &bucket.records)
                .any(|record| record.ts_ms == claimed_at && record.amount == 30)
        );
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn remint_retires_unused_reservation_atomically() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        cover(&fx);
        let handle = fx.open_new(&request("order-1", linkable(1)));
        let authority = fx.fresh_policy();
        let mut linked =
            fx.operation_mint_request(&handle, tx(1), authority.clone(), vec![hold(70)]);
        linked.operation = Some(OperationLink {
            operation_id: handle.id(),
            attempt_index: 1,
        });
        linked.native_reservation = Some(super::super::ledger::NativeReservation {
            debit_stroops: 70,
            fee_stroops: 1,
        });
        let first = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        assert_eq!(
            observed_floor_sum(&fx).unwrap(),
            71,
            "the linked mint reserves once"
        );
        let handle = match fx.open(&request("order-1", linkable(1))).unwrap() {
            OpenOutcome::Resumable(handle) => handle,
            other => panic!("expected the adopted record, got {other:?}"),
        };
        assert_eq!(handle.state(), OperationState::Authorized);
        assert_eq!(
            observed_floor_sum(&fx).unwrap(),
            71,
            "adoption does not reserve again"
        );
        let before = fx.generation();

        let refused =
            fx.operation_mint_request(&handle, tx(2), authority.clone(), vec![hold(CAP + 1)]);
        assert!(matches!(
            fx.begin_mint(&handle, &refused),
            Err(WindowStoreError::PolicyDenied { .. })
        ));
        assert_eq!(fx.generation(), before);
        let kept = fx.auth(first.id);
        assert_eq!(kept.state, AuthorizationState::Open);
        assert_eq!(kept.native_release, None);
        assert_eq!(kept.disposition, None);
        assert_eq!(fx.wire().holds.len(), 1);

        let mut remint = fx.operation_mint_request(&handle, tx(2), authority, vec![hold(70)]);
        remint.native_reservation = linked.native_reservation;
        let started = fx.begin_mint(&handle, &remint).unwrap();
        assert_eq!(
            observed_floor_sum(&fx).unwrap(),
            71,
            "unused predecessor release and remint count once"
        );
        assert_eq!(fx.generation(), before + 1);
        let retired = fx.auth(first.id);
        assert_eq!(retired.state, AuthorizationState::Invalidated);
        assert_eq!(retired.disposition, Some(Disposition::Unused));
        let row = retired.native_release.unwrap();
        assert_eq!(
            (row.class, row.bound, row.observed_ledger),
            (ReleaseClass::RetiredUnused, ReleaseBound::Always, None)
        );
        let wire = fx.wire();
        assert!(
            wire.holds
                .iter()
                .all(|hold| hold.authorization_id != first.id)
        );
        assert_eq!(wire.holds.len(), 1);
        let minted = fx.auth(started.authorization_id);
        assert_eq!(minted.state, AuthorizationState::Open);
        assert_eq!(
            minted.operation,
            Some(OperationLink {
                operation_id: handle.id(),
                attempt_index: 1
            })
        );
        let record = fx.record(handle.id());
        assert_eq!(record.state, OperationState::Sending);
        assert_eq!(
            record.attempts[0].authorization_id,
            started.authorization_id
        );
        assert_eq!(
            record.holds,
            vec![HoldRef {
                authorization_id: started.authorization_id,
                ordinal: 0
            }]
        );
        assert_eq!(row.commit_id, started.commit_id);
        use crate::policy_state::budget::{NativeClass, Undecided};
        assert_eq!(
            budget::projected(&fx, first.id),
            (
                Some(Disposition::Unused),
                Some((Ok(false), NativeClass::RetiredUnused, None))
            ),
            "the retired reservation stops counting in the remint commit"
        );
        assert_eq!(
            budget::projected(&fx, started.authorization_id),
            (
                None,
                Some((Err(Undecided::NoObservation), NativeClass::Live, None))
            ),
            "the replacement reserves again"
        );
    }

    /// A remint never retires an exposed authorization: a claimed one keeps
    /// its holds and gets no row, and a file naming an open one under an
    /// exposure refuses the remint before any write.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn retire_after_expose_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.recorder()
            .expose(handle.id(), 1, &classic_exposure(1), None)
            .unwrap();
        fx.recorder()
            .transition(
                handle.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        fx.checked_non_inclusion(&handle, 1, 1);
        let claimed = fx.auth(started.authorization_id);
        // The checked decision writes the `proved_unspent` row; a remint
        // writes none of its own and keeps this one.
        let decided = claimed.native_release;
        assert_eq!(
            decided.map(|row| (row.class, row.bound)),
            Some((ReleaseClass::ProvedUnspent, ReleaseBound::Always))
        );

        fx.rewrite(|wire| {
            let auth = wire
                .authorizations
                .iter_mut()
                .find(|auth| auth.id == started.authorization_id)
                .unwrap();
            auth.state = AuthorizationState::Open;
            auth.claimed_ms = None;
        });
        let before = fx.generation();
        let bytes = std::fs::read(fx.store.path()).unwrap();
        let successor = fx.operation_mint_request(&handle, tx(2), fx.policy(), vec![]);
        let error = fx.begin_mint(&handle, &successor).unwrap_err();
        assert!(
            matches!(&error, WindowStoreError::UnexpectedState { detail } if detail.contains("exposed authorization")),
            "{error:?}"
        );
        assert_eq!(code(&error), "internal.unexpected_state");
        assert_eq!(fx.generation(), before);
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), bytes);
        let exposed = fx.auth(started.authorization_id);
        assert_eq!(exposed.state, AuthorizationState::Open);
        assert_eq!(exposed.native_release, decided);

        fx.rewrite(|wire| {
            let auth = wire
                .authorizations
                .iter_mut()
                .find(|auth| auth.id == started.authorization_id)
                .unwrap();
            *auth = claimed.clone();
        });
        let successor = fx.operation_mint_request(&handle, tx(3), fx.policy(), vec![]);
        let next = fx.begin_mint(&handle, &successor).unwrap();
        assert_eq!(next.attempt_index, 2);
        let kept = fx.auth(started.authorization_id);
        assert_eq!(kept.state, AuthorizationState::Claimed);
        assert_eq!(kept.disposition, None);
        assert_eq!(kept.native_release, decided);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn unexposed_sending_after_authorization_expiry_records_not_sent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // An authorization that expired unused.
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        fx.clock.set(T0 + TTL_MS);
        assert_eq!(fx.recorder().expire_due(u64::MAX).unwrap(), 1);
        let record = fx.record(handle.id());
        assert_eq!(record.state, OperationState::NotSent);
        assert_eq!(record.attempts[0].outcome, Some(OperationState::NotSent));
        let auth = fx.auth(started.authorization_id);
        assert_eq!(auth.disposition, Some(Disposition::Unused));
        assert_eq!(
            auth.native_release.map(|row| (row.class, row.bound)),
            Some((ReleaseClass::ProvedUnspent, ReleaseBound::Always))
        );

        // An authorization its holder invalidated before use.
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        assert!(
            fx.store
                .invalidate_authorization(&fx.profile, started.authorization_id, "abandoned")
                .unwrap()
        );
        assert_eq!(fx.recorder().expire_due(u64::MAX).unwrap(), 1);
        assert_eq!(fx.record(handle.id()).state, OperationState::NotSent);
        assert_eq!(
            fx.auth(started.authorization_id)
                .native_release
                .map(|row| row.class),
            Some(ReleaseClass::ProvedUnspent)
        );

        // An authorization that is still open keeps the attempt sending.
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        let before = fx.generation();
        assert_eq!(fx.recorder().expire_due(u64::MAX).unwrap(), 0);
        assert_eq!(fx.generation(), before);
        assert_eq!(fx.record(handle.id()).state, OperationState::Sending);
        assert_eq!(fx.auth(started.authorization_id).native_release, None);
    }

    /// Commits a sequence release for attempt 1 of `handle`.
    fn release_sequence(fx: &mut Fx, handle: &OperationHandle) {
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    sequence_released: Some(SequenceReleaseInput {
                        primary_ledger: 300,
                        witness_ledger: 300,
                        min_close_time_ms: T0 + 5,
                    }),
                    ..EvidenceInput::default()
                },
            )
            .unwrap()
            .unwrap();
    }

    /// The sequence-release read finds an attempt by the signed envelope
    /// hash its committed exposure names, for a canonical and for an
    /// envelope record. It answers `true` only once that attempt's release
    /// commits, and `false` for the unsigned envelope digests the records
    /// bind and for a hash no exposure names.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn sequence_releases_reads_by_envelope_hash() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let signed = |exposure: ExposureIdentity| match exposure {
            ExposureIdentity::Classic {
                envelope_sha256, ..
            } => AttemptRef::EnvelopeHash(envelope_sha256),
            ExposureIdentity::X402 { .. } => panic!("a classic exposure"),
        };
        let mut fx = Fx::new();
        let canonical_record = unknown_outcome(&mut fx);
        let stored_xdr = fx.record(canonical_record.id()).envelope_xdr.unwrap();
        let stored_text: [u8; 32] = Sha256::digest(stored_xdr.as_bytes()).into();
        let canonical_attempt = signed(classic_exposure(1));

        let envelope_record = fx.open_new(&request("order-2", envelope(9, 2, 0)));
        let mint = fx.operation_mint_request(&envelope_record, tx(2), fx.policy(), vec![]);
        let started = fx.begin_mint(&envelope_record, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.recorder()
            .expose(envelope_record.id(), 1, &classic_exposure(2), None)
            .unwrap();
        step(
            &mut fx,
            &envelope_record,
            Some(1),
            OperationState::SentOutcomeUnknown,
        );
        let envelope_attempt = signed(classic_exposure(2));
        let unsigned = [
            AttemptRef::EnvelopeHash(stored_text),
            AttemptRef::EnvelopeHash([9; 32]),
            AttemptRef::EnvelopeHash([0x77; 32]),
        ];

        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert!(!status.sequence_released(&canonical_attempt));
        assert!(!status.sequence_released(&envelope_attempt));

        release_sequence(&mut fx, &canonical_record);
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert!(status.sequence_released(&canonical_attempt));
        assert!(
            !status.sequence_released(&envelope_attempt),
            "a release names its own attempt"
        );

        release_sequence(&mut fx, &envelope_record);
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert!(status.sequence_released(&canonical_attempt));
        assert!(status.sequence_released(&envelope_attempt));
        for other in unsigned {
            assert!(!status.sequence_released(&other), "{other:?}");
        }
    }

    /// An exposed `Sending` attempt never ends as `NotSent` at the expiry
    /// edges, even when its authorization reads as ended unused and never
    /// claimed. The committed exposure means its bytes may have reached the
    /// network.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn an_exposed_sending_attempt_never_recovers_as_not_sent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let auth_id = exposed_attempt(&mut fx, &handle, 1, &classic_exposure(1), vec![]);
        let now = fx.now();
        rewrite_auth(&fx, auth_id, |auth| {
            auth.state = AuthorizationState::Invalidated;
            auth.claimed_ms = None;
            auth.settled_ms = Some(now);
            auth.disposition = Some(Disposition::Unused);
        });
        fx.clock.set(T0 + TTL_MS);
        assert_eq!(fx.recorder().expire_due(u64::MAX).unwrap(), 0);
        let record = fx.record(handle.id());
        assert_eq!(record.state, OperationState::Sending);
        assert_eq!(record.attempts[0].outcome, None);
        assert!(record.attempts[0].exposure.is_some());
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn claimed_unexposed_attempt_stays_sending() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![hold(40)]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.clock.set(T0 + TTL_MS);
        assert_eq!(fx.recorder().expire_due(u64::MAX).unwrap(), 0);
        let record = fx.record(handle.id());
        assert_eq!(record.state, OperationState::Sending);
        assert_eq!(record.attempts[0].outcome, None);
        let auth = fx.auth(started.authorization_id);
        assert_eq!(auth.state, AuthorizationState::Expired);
        assert_eq!(auth.disposition, None);
        assert_eq!(auth.native_release, None);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn unreleased_reservation_blocks_compaction() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let protected = fx.open_new(&request("order-1", x402([1; 32])));
        let mint = fx.operation_mint_request(&protected, soroban(1), fx.fresh_policy(), vec![]);
        let started = fx.begin_mint(&protected, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.recorder()
            .expose(
                protected.id(),
                1,
                &ExposureIdentity::X402 {
                    authorization_id: started.authorization_id,
                    auth_entry_sha256: [3; 32],
                    signature_expiration_ledger: 500,
                },
                Some(400),
            )
            .unwrap();
        fx.recorder()
            .transition(
                protected.id(),
                Some(1),
                OperationState::PayloadReleased,
                &TransitionEvidence::default(),
            )
            .unwrap();

        let released = fx.open_new(&request("order-2", canonical(2)));
        let mint = fx.operation_mint_request(&released, tx(2), fx.fresh_policy(), vec![]);
        let released_attempt = fx.begin_mint(&released, &mint).unwrap();
        fx.recorder()
            .transition(
                released.id(),
                Some(1),
                OperationState::NotSent,
                &TransitionEvidence::default(),
            )
            .unwrap();
        assert!(
            fx.auth(released_attempt.authorization_id)
                .native_release
                .is_some()
        );

        fx.clock
            .set(T0 + TERMINAL_RETENTION_MS + RETENTION_MS + APPROVAL_MS + 1);
        fx.prune_now();
        let wire = fx.wire();
        assert!(
            records(&wire)
                .iter()
                .any(|record| record.id == protected.id())
        );
        assert!(
            tombstones(&wire)
                .iter()
                .all(|tombstone| tombstone.id != protected.id())
        );
        let kept = fx.auth(started.authorization_id);
        assert_eq!(kept.native_release, None);
        assert!(
            matches!(observed_floor_sum(&fx), Err(WindowStoreError::PolicyDenied { reason })
            if matches!(*reason, stellar_agent_core::policy::DenyReason::AccountUnread)),
            "retained unquantifiable linked exposure blocks floor use after pruning"
        );
        assert!(
            tombstones(&wire)
                .iter()
                .any(|tombstone| tombstone.id == released.id())
        );
        assert!(
            wire.authorizations
                .iter()
                .all(|auth| auth.id != released_attempt.authorization_id)
        );
    }

    /// Settles authorization `id` as a released reservation bounded by
    /// `bound`, settled at `T0`.
    fn release_with(wire: &mut WireFile, id: AuthorizationId, bound: ReleaseBound) {
        let auth = wire
            .authorizations
            .iter_mut()
            .find(|auth| auth.id == id)
            .unwrap();
        auth.state = AuthorizationState::Expired;
        auth.settled_ms = Some(T0);
        auth.native_release = Some(ReleaseRow {
            class: ReleaseClass::Settled,
            bound,
            observed_ledger: Some(4_000),
            commit_id: CommitId::random(),
        });
        wire.holds.retain(|hold| hold.authorization_id != id);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn late_release_ordinary_pruning_raises_floor() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = Fx::new();
        cover(&fx);
        let ledger_bound = fx
            .store
            .mint_authorization(
                &fx.profile,
                &fx.mint_request(soroban(1), fx.fresh_policy(), vec![]),
            )
            .unwrap();
        let close_bound = fx
            .store
            .mint_authorization(
                &fx.profile,
                &fx.mint_request(tx(2), fx.fresh_policy(), vec![]),
            )
            .unwrap();
        let always = fx
            .store
            .mint_authorization(
                &fx.profile,
                &fx.mint_request(tx(3), fx.fresh_policy(), vec![]),
            )
            .unwrap();
        fx.rewrite(|wire| {
            release_with(wire, ledger_bound.id, ReleaseBound::Ledger(5_000));
            release_with(wire, close_bound.id, ReleaseBound::CloseTime(T0 + 9));
            release_with(wire, always.id, ReleaseBound::Always);
        });
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert_eq!(
            status.admissible_floors().unwrap(),
            AdmissibleFloors {
                ledger: None,
                close_time_ms: Some(T0 - 125_000),
            },
            "only the establishment floor before any removal"
        );

        fx.clock.set(T0 + TERMINAL_RETENTION_MS + 1);
        fx.prune_now();
        let wire = fx.wire();
        assert!(wire.authorizations.is_empty());
        assert_eq!(
            status.admissible_floors().unwrap(),
            AdmissibleFloors {
                ledger: Some(5_000),
                close_time_ms: Some(T0 + 9),
            }
        );
        assert!(
            matches!(observed_floor_sum(&fx), Err(WindowStoreError::PolicyDenied { reason })
            if matches!(*reason, stellar_agent_core::policy::DenyReason::AccountUnread)),
            "a balance older than pruned releases cannot establish floor exposure"
        );

        // A lower bound leaves the floor; a higher one raises it.
        for (bound, expected) in [(4_000, 5_000), (6_000, 6_000)] {
            let later = fx
                .store
                .mint_authorization(
                    &fx.profile,
                    &fx.mint_request(
                        soroban(u8::try_from(bound / 1000).unwrap()),
                        fx.fresh_policy(),
                        vec![],
                    ),
                )
                .unwrap();
            fx.rewrite(|wire| release_with(wire, later.id, ReleaseBound::Ledger(bound)));
            let now = fx.now();
            fx.clock.set(now + TERMINAL_RETENTION_MS + APPROVAL_MS);
            fx.prune_now();
            assert_eq!(status.admissible_floors().unwrap().ledger, Some(expected));
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn mainnet_reset_keeps_the_floors() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let ended = fx.open_new(&request("order-1", canonical(1)));
        fx.recorder()
            .transition(
                ended.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
        fx.rewrite(|wire| {
            wire.admissible_floor_ledger = Some(9_000);
            wire.admissible_floor_close_time_ms = Some(T0 + 50);
        });
        let marker = fx.wire().native_coverage;
        assert!(marker.is_some());
        let name = stellar_agent_core::profile::name::profile_name_for_approval(&fx.profile);
        fx.store
            .reset(
                &fx.profile,
                &name,
                fx.now(),
                "repair",
                "reset-request",
                |row| Ok::<_, ()>(signed_by(11, row)),
                |_, _| Ok(()),
            )
            .unwrap();
        let wire = fx.wire();
        assert_eq!(wire.native_coverage, marker, "the reset keeps the marker");
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .admissible_floors()
                .unwrap(),
            AdmissibleFloors {
                ledger: Some(9_000),
                close_time_ms: Some(T0 + 50),
            },
            "the reset keeps both floors"
        );
        assert_eq!(fx.record(ended.id()).state, OperationState::Expired);
    }

    /// A terminal record `n` closed at `closed_at_ms`.
    fn terminal_record(n: u16, closed_at_ms: u64) -> WireOperation {
        let mut record = maximal_record(canonical(1));
        record.id = OperationId::from_bytes({
            let mut bytes = [0u8; 16];
            bytes[..2].copy_from_slice(&n.to_be_bytes());
            bytes
        });
        record.business_id = Some(BusinessId::parse(&format!("order-{n}")).unwrap());
        record.state = OperationState::Expired;
        record.attempts.clear();
        record.history.truncate(1);
        record.closed_at_ms = Some(closed_at_ms);
        record.updated_at_ms = closed_at_ms;
        record
    }

    fn tombstone(n: u16, closed_at_ms: u64) -> WireTombstone {
        terminal_record(n, closed_at_ms).tombstone()
    }

    /// An authorization linking operation `id` without a release row.
    fn unreleased(id: OperationId) -> WireAuthorization {
        let binding = tx(1);
        WireAuthorization {
            pair_owned: false,
            intent_digest: None,
            predecessor: None,
            id: AuthorizationId::from_bytes([0x61; 32]),
            profile: "ops".to_owned(),
            chain: Caip2::Mainnet,
            domain: AuthorizationDomain::Transaction,
            consumer: MainnetConsumer::CliPay,
            content_digest: binding.content_digest(),
            binding,
            state: AuthorizationState::Expired,
            minted_ms: 0,
            expires_ms: 10,
            settled_ms: Some(5),
            claimed_ms: Some(1),
            policy_sequence: 7,
            policy_digest: [7; 32],
            approval_nonce: Some("n".to_owned()),
            approval_expires_ms: Some(10),
            policy_authority: None,
            bindings_digest: [9; 32],
            entries_digest: [9; 32],
            reservation: None,
            parent: None,
            consumption: None,
            invalidation: None,
            operation: Some(OperationLink {
                operation_id: id,
                attempt_index: 1,
            }),
            disposition: None,
            native_release: None,
            native_reservation: None,
        }
    }

    #[test]
    fn terminal_and_tombstone_retention_evict_oldest_unprotected() {
        let now = T0 + 1_000_000;
        let mut wire = WireFile {
            version: super::super::store::WIRE_VERSION_OPERATIONS,
            chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
            ..WireFile::default()
        };
        let mut section = OperationsSection::default();
        for n in 0..=u16::try_from(TERMINAL_RECORDS_MAX).unwrap() {
            section.records.push(terminal_record(n, T0 + u64::from(n)));
        }
        wire.operations = Some(section);
        let protected = records(&wire)[0].id;
        wire.authorizations.push(unreleased(protected));
        Operations::prune(&mut wire, now);
        let kept: Vec<OperationId> = records(&wire).iter().map(|record| record.id).collect();
        assert_eq!(kept.len(), TERMINAL_RECORDS_MAX);
        assert!(kept.contains(&protected));
        assert_eq!(
            tombstones(&wire)
                .iter()
                .map(|tombstone| tombstone.id)
                .collect::<Vec<_>>(),
            vec![terminal_record(1, 0).id]
        );
        assert_eq!(wire.authorizations.len(), 1);

        // Past the full retention every unprotected record compacts.
        Operations::prune(&mut wire, T0 + TERMINAL_RETENTION_MS + 1_000);
        assert_eq!(
            records(&wire)
                .iter()
                .map(|record| record.id)
                .collect::<Vec<_>>(),
            vec![protected]
        );

        let mut wire = WireFile {
            version: super::super::store::WIRE_VERSION_OPERATIONS,
            chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
            ..WireFile::default()
        };
        let mut section = OperationsSection::default();
        section.tombstones.push(tombstone(9_999, 0));
        for n in 0..=u16::try_from(TOMBSTONES_MAX).unwrap() {
            section.tombstones.push(tombstone(n, T0 + u64::from(n)));
        }
        wire.operations = Some(section);
        Operations::prune(&mut wire, T0 + 2_000);
        let kept = tombstones(&wire);
        assert_eq!(kept.len(), TOMBSTONES_MAX);
        assert!(kept.iter().all(|tombstone| tombstone.closed_at_ms > T0));
        assert_eq!(kept.iter().map(|t| t.closed_at_ms).min(), Some(T0 + 1));

        Operations::prune(
            &mut wire,
            T0 + TOMBSTONE_RETENTION_MS + u64::try_from(TOMBSTONES_MAX).unwrap(),
        );
        assert!(wire.operations.is_none());
    }

    #[test]
    fn history_keeps_the_initial_entry_and_the_latest_31() {
        use OperationState as S;
        let mut record = terminal_record(1, 0);
        record.state = S::Prepared;
        record.closed_at_ms = None;
        record.history = vec![HistoryEntry {
            from: None,
            to: S::Prepared,
            at_ms: 0,
            evidence: None,
        }];
        record.commit_ids.clear();
        let commit = CommitId::random();
        let mut full = record.history.clone();
        let cycle = [S::Sending, S::SentOutcomeUnknown, S::NotIncluded];
        let mut path = vec![S::AwaitingApproval, S::Authorized];
        while path.len() < 40 {
            path.extend(cycle);
        }
        for (at, to) in path.into_iter().enumerate() {
            let at = u64::try_from(at).unwrap() + 1;
            let from = record.state;
            record.step(to, at, Some("step"), commit).unwrap();
            full.push(HistoryEntry {
                from: Some(from),
                to,
                at_ms: at,
                evidence: Some(BoundedText::bound("step", HISTORY_EVIDENCE_MAX)),
            });
        }
        assert_eq!(record.history.len(), HISTORY_MAX);
        assert_eq!(record.history[0], full[0]);
        assert_eq!(record.history[1..], full[full.len() - (HISTORY_MAX - 1)..]);
        assert_eq!(record.commit_ids, vec![commit]);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn history_incomplete_survives_restart_and_eviction() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![outcome_row(1, 10)],
                    recovery: Some(RecoveryUpdate {
                        history_incomplete: true,
                        ..RecoveryUpdate::default()
                    }),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        for pass in 0..2_u8 {
            fx.recorder()
                .record_evidence(
                    handle.id(),
                    1,
                    &EvidenceInput {
                        rows: (0..8_u8)
                            .map(|n| outcome_row(0x20 + pass * 8 + n, 100 + u32::from(n)))
                            .collect(),
                        recovery: Some(RecoveryUpdate {
                            disagreements: pass,
                            ..RecoveryUpdate::default()
                        }),
                        ..EvidenceInput::default()
                    },
                )
                .unwrap();
        }
        let record = fx.record(handle.id());
        assert!(
            record.attempts[0]
                .evidence
                .iter()
                .all(|row| row.digest != [1; 32])
        );
        assert!(
            record.attempts[0]
                .recovery
                .as_ref()
                .unwrap()
                .history_incomplete
        );
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let view = OperationStatus::new(&reopened, &fx.profile)
            .view(&BusinessId::parse("order-1").unwrap())
            .unwrap()
            .unwrap();
        assert!(view.history_incomplete);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn evidence_cap_evicts_lowest_ledger_and_keeps_the_watermark() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: (0..8_u8)
                        .map(|n| outcome_row(n, 10 + u32::from(n)))
                        .collect(),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![outcome_row(0x30, 20), outcome_row(0x31, 5)],
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        let record = fx.record(handle.id());
        assert_eq!(record.evidence_committed_seq, 10);
        let mut kept: Vec<(u32, u64)> = record.attempts[0]
            .evidence
            .iter()
            .map(|row| (row.observed_ledger, row.evidence_seq))
            .collect();
        kept.sort_unstable();
        assert_eq!(
            kept,
            vec![
                (11, 2),
                (12, 3),
                (13, 4),
                (14, 5),
                (15, 6),
                (16, 7),
                (17, 8),
                (20, 9)
            ]
        );
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn record_evidence_appends_one_audit_row_with_a_contiguous_range() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        fx.sink.entries.clear();
        let first = fx
            .recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![outcome_row(1, 10), outcome_row(2, 11)],
                    ..EvidenceInput::default()
                },
            )
            .unwrap()
            .unwrap();
        let second = fx
            .recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![outcome_row(2, 11), outcome_row(3, 12), outcome_row(4, 13)],
                    ..EvidenceInput::default()
                },
            )
            .unwrap()
            .unwrap();
        let before = fx.generation();
        assert_eq!(
            fx.recorder()
                .record_evidence(
                    handle.id(),
                    1,
                    &EvidenceInput {
                        rows: vec![outcome_row(1, 10)],
                        ..EvidenceInput::default()
                    },
                )
                .unwrap(),
            None
        );
        assert_eq!(fx.generation(), before);
        let release = SequenceReleaseInput {
            primary_ledger: 300,
            witness_ledger: 301,
            min_close_time_ms: T0 + 5,
        };
        let released = fx
            .recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    sequence_released: Some(release),
                    ..EvidenceInput::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            fx.recorder()
                .record_evidence(
                    handle.id(),
                    1,
                    &EvidenceInput {
                        sequence_released: Some(release),
                        ..EvidenceInput::default()
                    },
                )
                .unwrap(),
            None
        );
        assert_eq!(
            evidence_rows(&fx),
            vec![
                (
                    Some(EvidenceSeqRange { first: 1, last: 2 }),
                    vec![1, 2],
                    false,
                    first.to_hex()
                ),
                (
                    Some(EvidenceSeqRange { first: 3, last: 4 }),
                    vec![3, 4],
                    false,
                    second.to_hex()
                ),
                (None, vec![], true, released.to_hex()),
            ]
        );
        let record = fx.record(handle.id());
        assert_eq!(record.evidence_committed_seq, 4);
        let stored = record.attempts[0].sequence_released.clone().unwrap();
        assert_eq!(stored.commit_id, released);
        assert_eq!(
            (
                stored.primary_ledger,
                stored.witness_ledger,
                stored.min_close_time_ms
            ),
            (300, 301, T0 + 5)
        );
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn audit_append_failure_commits_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        fx.sink.fail = true;
        let error = fx.open(&request("order-1", canonical(1))).unwrap_err();
        assert!(matches!(error, WindowStoreError::AuditAppendFailed { .. }));
        assert_eq!(code(&error), "audit.append_failed");
        assert!(!fx.store.path().exists());

        fx.sink.fail = false;
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let before = fs::read(fx.store.path()).unwrap();
        fx.sink.fail = true;
        let mut recorder = fx.recorder();
        let error = recorder
            .transition(
                handle.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap_err();
        assert_eq!(code(&error), "audit.append_failed");
        assert!(recorder.take_committed().is_empty());
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        assert!(matches!(
            fx.begin_mint(&handle, &mint),
            Err(WindowStoreError::AuditAppendFailed { .. })
        ));
        assert_eq!(fs::read(fx.store.path()).unwrap(), before);
        assert_eq!(fx.record(handle.id()).state, OperationState::Prepared);
        assert!(fx.wire().authorizations.is_empty());
    }

    /// The state, attempt and history time of each transition `batch` holds.
    fn edges(batch: CommittedBatch) -> Vec<(OperationState, Option<u32>, u64)> {
        batch
            .into_iter()
            .map(|edge| (edge.state(), edge.attempt_index(), edge.at_ms()))
            .collect()
    }

    /// Runs `step` on a fresh recorder and returns its result with the
    /// edges the recorder committed.
    fn drained<T>(
        fx: &mut Fx,
        step: impl FnOnce(&mut OperationRecorder<'_>) -> T,
    ) -> (T, Vec<(OperationState, Option<u32>, u64)>) {
        let mut recorder = fx.recorder();
        let value = step(&mut recorder);
        (value, edges(recorder.take_committed()))
    }

    /// The attempt request of `handle`'s next attempt under a mint of `mint`.
    fn mint_attempt(handle: &OperationHandle, mint: &MintRequest) -> AttemptRequest {
        AttemptRequest {
            envelope: (!handle.kind().is_x402()).then(|| AttemptEnvelope {
                xdr: "AAAAENVELOPE".to_owned(),
                unsigned_envelope_sha256: handle.unsigned_envelope_sha256().unwrap_or([0xee; 32]),
            }),
            authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
            send_by_ms: u64::MAX,
        }
    }

    /// Every state-naming audit row of a successful commit yields one edge
    /// with its own history time and audit attempt; `begin` yields two and
    /// an exposure, pure evidence or an approval link none. An evidence
    /// write's incidental adoption yields its own edge. The sites cover
    /// creation, the approval wait, both adoptions, `begin`, the checked
    /// transitions, both decision outcomes and non-inclusion, both expiry
    /// paths and the x402 obligation expiry.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn committed_batch_holds_every_state_edge() {
        use OperationState as S;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let mut seen = Vec::new();
        let mut check = |actual: Vec<(S, Option<u32>, u64)>,
                         expected: Vec<(S, Option<u32>, u64)>| {
            assert_eq!(actual, expected);
            seen.extend(actual.into_iter().map(|(state, _, _)| state));
        };

        let (opened, committed) = drained(&mut fx, |r| r.open(&request("order-1", canonical(1))));
        let OpenOutcome::New(handle) = opened.unwrap() else {
            panic!("expected a new record")
        };
        check(committed, vec![(S::Prepared, None, T0)]);
        fx.clock.set(T0 + 1);
        let (waited, committed) = drained(&mut fx, |r| {
            r.run(None, |session| {
                session.await_approval(
                    handle.id(),
                    [9; 32],
                    &super::super::approvals::PendingApprovalFacts {
                        nonce: "approval".to_owned(),
                        kind: stellar_agent_core::approval::witness::ApprovedKind::Payment,
                        subject_kind:
                            stellar_agent_core::approval::subject::SubjectKind::EnvelopeText,
                        subject: [1; 32],
                        intent_digest: [1; 32],
                        created_at_ms: T0,
                        waiting_expires_at_ms: T0 + 600_000,
                        rule_ttl_ms: 600_000,
                    },
                    PolicyDecision::RequireApproval,
                )
            })
        });
        waited.unwrap();
        check(committed, vec![(S::AwaitingApproval, None, T0 + 1)]);
        fx.clock.set(T0 + 2);
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let (started, committed) = drained(&mut fx, |r| {
            r.begin_attempt(&handle, &mint_attempt(&handle, &mint))
        });
        let started = started.unwrap();
        check(
            committed,
            vec![(S::Authorized, None, T0 + 2), (S::Sending, Some(1), T0 + 2)],
        );
        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.clock.set(T0 + 3);
        let (exposed, committed) = drained(&mut fx, |r| {
            r.expose(handle.id(), 1, &classic_exposure(1), Some(10))
        });
        exposed.unwrap();
        check(committed, vec![]);
        fx.clock.set(T0 + 4);
        let (unknown, committed) = drained(&mut fx, |r| {
            r.transition(
                handle.id(),
                Some(1),
                S::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
        });
        unknown.unwrap();
        check(committed, vec![(S::SentOutcomeUnknown, Some(1), T0 + 4)]);
        let (released, committed) = drained(&mut fx, |r| {
            r.record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    sequence_released: Some(SequenceReleaseInput {
                        primary_ledger: 300,
                        witness_ledger: 300,
                        min_close_time_ms: T0,
                    }),
                    ..EvidenceInput::default()
                },
            )
        });
        released.unwrap();
        check(committed, vec![]);
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[1 ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap();
        fx.clock.set(T0 + 5);
        let (decided, committed) = drained(&mut fx, |r| {
            r.commit_decision(&decide(&attempt, DecidedTransition::NotIncluded(proof())))
        });
        let decision_commit = decided.unwrap();
        check(committed, vec![(S::NotIncluded, Some(1), T0 + 5)]);
        let (projected, committed) = drained(&mut fx, |r| {
            r.acknowledge_projection(handle.id(), 1, decision_commit)
        });
        projected.unwrap();
        check(committed, vec![]);
        fx.clock.set(T0 + 6);
        let successor = fx.operation_mint_request(&handle, tx(2), fx.policy(), vec![]);
        let (started, committed) = drained(&mut fx, |r| {
            r.begin_attempt(&handle, &mint_attempt(&handle, &successor))
        });
        started.unwrap();
        check(committed, vec![(S::Sending, Some(2), T0 + 6)]);

        fx.clock.set(T0 + 7);
        let (handle, attempt) = decided_attempt(&mut fx, 3);
        let (decided, committed) = drained(&mut fx, |r| {
            r.commit_decision(&decide(
                &attempt,
                DecidedTransition::Succeeded(agreed(3, "SUCCESS")),
            ))
        });
        decided.unwrap();
        check(committed, vec![(S::Succeeded, Some(1), T0 + 7)]);
        assert_eq!(fx.record(handle.id()).state, S::Succeeded);
        let (_, attempt) = decided_attempt(&mut fx, 4);
        let (decided, committed) = drained(&mut fx, |r| {
            r.commit_decision(&decide(
                &attempt,
                DecidedTransition::Failed {
                    outcome: agreed(4, "FAILED"),
                    fee_charged: 100,
                },
            ))
        });
        decided.unwrap();
        check(committed, vec![(S::Failed, Some(1), T0 + 7)]);

        fx.clock.set(T0 + 8);
        let handle = unknown_named(&mut fx, 5);
        let (cleared, committed) = drained(&mut fx, |r| {
            r.transition(
                handle.id(),
                Some(1),
                S::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Untimed),
                    ..TransitionEvidence::default()
                },
            )
        });
        cleared.unwrap();
        check(committed, vec![(S::Cancelled, Some(1), T0 + 8)]);
        let handle = fx.open_new(&request("order-6", canonical(6)));
        exposed_attempt(&mut fx, &handle, 6, &classic_exposure(6), vec![]);
        fx.clock.set(T0 + 9);
        let (paid, committed) = drained(&mut fx, |r| {
            r.transition(
                handle.id(),
                Some(1),
                S::PayloadReleased,
                &TransitionEvidence::default(),
            )
        });
        paid.unwrap();
        check(committed, vec![(S::PayloadReleased, Some(1), T0 + 9)]);
        let handle = fx.open_new(&request("order-8", canonical(8)));
        let mint = fx.operation_mint_request(&handle, tx(8), fx.policy(), vec![]);
        fx.begin_mint(&handle, &mint).unwrap();
        fx.clock.set(T0 + 10);
        let (unsent, committed) = drained(&mut fx, |r| {
            r.transition(
                handle.id(),
                Some(1),
                S::NotSent,
                &TransitionEvidence::default(),
            )
        });
        unsent.unwrap();
        check(committed, vec![(S::NotSent, Some(1), T0 + 10)]);
        let handle = x402_exposed(&mut fx, 7, S::SentOutcomeUnknown);
        fx.clock.set(T0 + 11);
        let (obliged, committed) = drained(&mut fx, |r| {
            r.release_obligation(
                handle.id(),
                1,
                WindowObservation {
                    ledger: 501,
                    close_time_floor_ms: T0,
                    observed_at_ms: T0 + 11,
                },
                false,
            )
        });
        obliged.unwrap();
        check(committed, vec![(S::Expired, Some(1), T0 + 11)]);
        let handle = fx.open_new(&request("order-10", linkable(10)));
        let linked = linked_mint(&fx, &handle, tx(10), fx.policy(), 1);
        fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        fx.clock.set(T0 + 12);
        let business_id = BusinessId::parse("order-10").unwrap();
        let (found, committed) = drained(&mut fx, |r| r.lookup(&business_id));
        found.unwrap();
        check(committed, vec![(S::Authorized, None, T0 + 12)]);
        let mut waiting = request("order-11", canonical(11));
        waiting.rule_ttl_ms = Some(1);
        fx.open_new(&waiting);
        fx.clock.set(T0 + 14);
        let (ended, committed) = drained(&mut fx, |r| r.expire_due(T0 + 14));
        ended.unwrap();
        check(committed, vec![(S::Expired, None, T0 + 14)]);
        drop(fx);

        // An authorization that expired while linked adopts through the
        // sweep, as in `sweep_adopts_waiting_operation_before_restart`.
        let mut fx = Fx::new();
        let mut open = request("order-1", linkable(1));
        open.rule_ttl_ms = Some(300_000);
        let handle = fx.open_new(&open);
        fx.clock.set(T0 + 299_000);
        let linked = linked_mint(&fx, &handle, tx(1), fx.policy(), 1);
        fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        let swept_at = T0 + 299_000 + TTL_MS + 1;
        fx.clock.set(swept_at);
        let (ended, committed) = drained(&mut fx, |r| r.expire_due(swept_at));
        ended.unwrap();
        check(committed, vec![(S::Authorized, None, swept_at)]);
        drop(fx);

        // A link-only write adds no edge. An evidence write whose sweep
        // adopts a waiting record yields exactly that adoption's edge.
        let mut fx = Fx::new();
        let waiting = fx.open_new(&request("order-1", canonical(1)));
        step(&mut fx, &waiting, None, S::AwaitingApproval);
        let (linked, committed) = drained(&mut fx, |r| r.link_approval(waiting.id(), [9; 32]));
        linked.unwrap();
        check(committed, vec![]);
        assert_eq!(fx.record(waiting.id()).approval_record_id, Some([9; 32]));
        let handle = unknown_named(&mut fx, 2);
        let adoptable = fx.open_new(&request("order-3", linkable(3)));
        let linked = linked_mint(&fx, &adoptable, tx(3), fx.policy(), 1);
        fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        fx.clock.set(T0 + 20);
        let (evidenced, committed) = drained(&mut fx, |r| {
            r.record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![outcome_row(2, 10)],
                    ..EvidenceInput::default()
                },
            )
        });
        assert!(evidenced.unwrap().is_some());
        check(committed, vec![(S::Authorized, None, T0 + 20)]);

        let mut states: Vec<S> = seen;
        states.sort_by_key(|state| S::ALL.iter().position(|all| all == state));
        states.dedup();
        assert_eq!(states, S::ALL);
    }

    /// A refused edge, a replay, an observation, an append failure and a
    /// generation commit that returns an error publish nothing, also when
    /// the commit is durable. A failed optional compaction still returns
    /// success and publishes its edge.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn committed_batch_is_empty_without_a_commit() {
        use super::super::store::{
            COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, COMMIT_FAULT_COMPACTION,
            arm_accounting_fault,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let expire = |r: &mut OperationRecorder<'_>, id: OperationId| {
            r.transition(
                id,
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
        };
        for (seam, durable) in [
            (COMMIT_FAULT_AFTER_PREPARED, false),
            (COMMIT_FAULT_AFTER_COUNTER, true),
        ] {
            let mut fx = Fx::new();
            let handle = fx.open_new(&request("order-1", canonical(1)));
            let armed = arm_accounting_fault(seam);
            let (result, committed) = drained(&mut fx, |r| expire(r, handle.id()));
            drop(armed);
            assert!(result.is_err(), "seam {seam}");
            assert_eq!(committed, vec![], "seam {seam}");
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
            let wire = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
            let state = records(&wire)
                .iter()
                .find(|record| record.id == handle.id())
                .unwrap()
                .state;
            let expected = if durable {
                OperationState::Expired
            } else {
                OperationState::Prepared
            };
            assert_eq!(state, expected, "seam {seam}");
        }

        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let (refused, committed) = drained(&mut fx, |r| {
            r.transition(
                handle.id(),
                None,
                OperationState::Succeeded,
                &TransitionEvidence::default(),
            )
        });
        assert!(refused.is_err());
        assert_eq!(committed, vec![]);
        let (observed, committed) = drained(&mut fx, |r| {
            r.record_observation(WindowObservation {
                ledger: 10,
                close_time_floor_ms: T0,
                observed_at_ms: T0,
            })
        });
        observed.unwrap();
        assert_eq!(committed, vec![]);
        let armed = arm_accounting_fault(COMMIT_FAULT_COMPACTION);
        let (result, committed) = drained(&mut fx, |r| expire(r, handle.id()));
        drop(armed);
        result.unwrap();
        assert_eq!(committed, vec![(OperationState::Expired, None, T0)]);
        let (replayed, committed) = drained(&mut fx, |r| expire(r, handle.id()));
        replayed.unwrap();
        assert_eq!(committed, vec![]);
    }

    /// An expiry a lookup commits stays in the recorder's batch when the
    /// recorder's next step refuses.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn committed_batch_keeps_changes_before_a_later_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let mut open = request("order-1", canonical(1));
        open.rule_ttl_ms = Some(1_000);
        let handle = fx.open_new(&open);
        fx.clock.set(T0 + 1_000);
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let business_id = BusinessId::parse("order-1").unwrap();
        let mut recorder = fx.recorder();
        assert!(matches!(
            recorder.lookup(&business_id).unwrap(),
            Some(LookupOutcome::Replay(view)) if view.state == OperationState::Expired
        ));
        assert!(
            recorder
                .begin_attempt(&handle, &mint_attempt(&handle, &mint))
                .is_err()
        );
        assert_eq!(
            edges(recorder.take_committed()),
            vec![(OperationState::Expired, None, T0 + 1_000)]
        );
    }

    /// Each drain moves the accumulated edges out once, with the record's
    /// identity, business id and approval link.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recorder_drains_once() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let mut recorder = fx.recorder();
        let OpenOutcome::New(first) = recorder.open(&request("order-1", canonical(1))).unwrap()
        else {
            panic!("expected a new record")
        };
        let OpenOutcome::New(second) = recorder.open(&request("order-2", canonical(2))).unwrap()
        else {
            panic!("expected a new record")
        };
        let batch = recorder.take_committed();
        assert_eq!(batch.len(), 2);
        assert!(recorder.take_committed().is_empty());
        let ids: Vec<_> = batch
            .into_iter()
            .map(|edge| {
                (
                    edge.operation_id(),
                    edge.business_id().unwrap().as_str().to_owned(),
                    edge.approval_record_id(),
                )
            })
            .collect();
        assert_eq!(
            ids,
            vec![
                (first.id(), "order-1".to_owned(), None),
                (second.id(), "order-2".to_owned(), None)
            ]
        );
    }

    /// A transition another recorder commits reaches this recorder's
    /// verified reads, never its batch.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn external_commits_add_no_notice() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let (handle, attempt) = decided_attempt(&mut fx, 1);
        let external = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let mut external_rows = Sink::default();
        OperationRecorder::new(&external, &fx.profile, &mut external_rows, "cli")
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
            ))
            .unwrap();
        let business_id = BusinessId::parse("order-1").unwrap();
        let (found, committed) = drained(&mut fx, |r| r.lookup(&business_id));
        assert!(matches!(
            found.unwrap(),
            Some(LookupOutcome::Replay(view)) if view.state == OperationState::Succeeded
        ));
        assert_eq!(committed, vec![]);
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .watch_classes(T0)
                .unwrap(),
            vec![WatchedOperation {
                operation_id: handle.id(),
                class: WatchClass::Settled,
            }]
        );
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn record_observation_writes_no_audit_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        fx.sink.entries.clear();
        let observation = WindowObservation {
            ledger: 700,
            close_time_floor_ms: T0,
            observed_at_ms: T0 + 1,
        };
        fx.recorder().record_observation(observation).unwrap();
        assert_eq!(fx.wire().last_observation, Some(observation));
        let before = fx.generation();
        fx.recorder()
            .record_observation(WindowObservation {
                ledger: 699,
                ..observation
            })
            .unwrap();
        assert_eq!(fx.generation(), before);
        assert_eq!(fx.wire().last_observation, Some(observation));
        assert_eq!(
            fx.recorder()
                .record_evidence(
                    handle.id(),
                    1,
                    &EvidenceInput {
                        recovery: Some(RecoveryUpdate {
                            disagreements: 2,
                            last_outcome: Some("recovery.evidence_pending".to_owned()),
                            ..RecoveryUpdate::default()
                        }),
                        ..EvidenceInput::default()
                    },
                )
                .unwrap(),
            None
        );
        assert_eq!(fx.generation(), before + 1);
        assert!(fx.sink.entries.is_empty());
        assert_eq!(
            fx.record(handle.id()).attempts[0]
                .recovery
                .as_ref()
                .unwrap()
                .disagreements,
            2
        );
    }

    #[test]
    fn evidence_classification_covers_every_case() {
        use EvidenceSequenceClass as C;
        let c1 = CommitId::from_bytes([1; 16]);
        let c2 = CommitId::from_bytes([2; 16]);
        let other = CommitId::from_bytes([3; 16]);
        let release_commit = CommitId::from_bytes([4; 16]);
        let mut record = maximal_record(canonical(1));
        record.evidence_committed_seq = 5;
        record.attempts.truncate(1);
        let attempt = &mut record.attempts[0];
        attempt.index = 1;
        attempt.evidence.truncate(2);
        attempt.evidence[0].evidence_seq = 2;
        attempt.evidence[0].commit_id = c1;
        attempt.evidence[1].evidence_seq = 3;
        attempt.evidence[1].commit_id = c2;
        attempt.sequence_released.as_mut().unwrap().commit_id = release_commit;
        let row = |first: u64, last: u64, commit: CommitId| EvidenceAuditFacts {
            attempt_index: 1,
            evidence_seqs: Some((first, last)),
            sequence_released: false,
            commit_id: commit,
            appended_at_ms: T0,
        };
        let release = |commit: CommitId| EvidenceAuditFacts {
            attempt_index: 1,
            evidence_seqs: None,
            sequence_released: true,
            commit_id: commit,
            appended_at_ms: T0,
        };
        let rows = vec![
            row(2, 2, c1),
            row(3, 3, other),
            row(3, 3, c2),
            row(1, 1, other),
            row(6, 6, other),
            row(7, 8, other),
            release(release_commit),
            release(other),
            EvidenceAuditFacts {
                attempt_index: 2,
                ..row(4, 4, other)
            },
        ];
        let classified = classify(Some(&record), false, &rows, T0);
        let classes: Vec<_> = classified
            .verdicts
            .iter()
            .map(|verdict| match verdict {
                EvidenceVerdict::Retained { sequences, release } => (sequences.clone(), *release),
                other => panic!("expected a retained verdict, got {other:?}"),
            })
            .collect();
        assert_eq!(
            classes,
            vec![
                (vec![(2, C::Committed)], None),
                (vec![(3, C::Superseded)], None),
                (vec![(3, C::Committed)], None),
                (vec![(1, C::Evicted)], None),
                (vec![(6, C::Uncommitted)], None),
                (vec![(7, C::Tampered)], None),
                (vec![], Some(C::Committed)),
                (vec![], Some(C::Uncommitted)),
                (vec![(4, C::Tampered)], None),
            ]
        );
        assert_eq!(
            classified
                .verdicts
                .iter()
                .map(EvidenceVerdict::tampered)
                .collect::<Vec<_>>(),
            vec![false, false, false, false, false, true, false, false, true]
        );
        assert!(classified.unnamed_rows.is_empty());
        assert!(classified.unnamed_releases.is_empty());

        // Without the row that names the retained commit, the other commit's
        // claim and the retained row are tampered, and so is an unnamed
        // release.
        let partial = vec![row(2, 2, c1), row(3, 3, other)];
        let classified = classify(Some(&record), false, &partial, T0);
        assert_eq!(
            classified.verdicts[1],
            EvidenceVerdict::Retained {
                sequences: vec![(3, C::Tampered)],
                release: None
            }
        );
        assert_eq!(classified.unnamed_rows, vec![(1, 3)]);
        assert_eq!(classified.unnamed_releases, vec![1]);

        let old = EvidenceAuditFacts {
            appended_at_ms: T0,
            ..row(2, 2, c1)
        };
        assert_eq!(
            classify(None, true, &[old], T0).verdicts,
            vec![EvidenceVerdict::Compacted]
        );
        assert_eq!(
            classify(None, false, &[old], T0 + TOMBSTONE_RETENTION_MS + 1).verdicts,
            vec![EvidenceVerdict::BeyondRetention]
        );
        assert_eq!(
            classify(None, false, &[old], T0 + 1).verdicts,
            vec![EvidenceVerdict::Orphan]
        );
        assert!(!EvidenceVerdict::Orphan.tampered());
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn list_since_returns_open_and_recently_closed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let open = fx.open_new(&request("open", canonical(1)));
        let recent = fx.open_new(&request("recent", canonical(2)));
        let old = fx.open_new(&request("old", canonical(3)));
        for (handle, at) in [(&old, T0 + 5), (&recent, T0 + 10)] {
            fx.clock.set(at);
            fx.recorder()
                .transition(
                    handle.id(),
                    None,
                    OperationState::Expired,
                    &TransitionEvidence::default(),
                )
                .unwrap();
        }
        let status = OperationStatus::new(&fx.store, &fx.profile);
        let ids = |views: Vec<OperationView>| {
            let mut ids: Vec<String> = views
                .into_iter()
                .map(|view| {
                    format!(
                        "{}:{}",
                        view.business_id.as_ref().unwrap().as_str(),
                        view.compacted
                    )
                })
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(
            ids(status.list_since(T0 + 10).unwrap()),
            vec!["open:false", "recent:false"]
        );
        assert_eq!(
            ids(status.list_since(T0).unwrap()),
            vec!["old:false", "open:false", "recent:false"]
        );
        assert_eq!(
            status
                .view(&BusinessId::parse("open").unwrap())
                .unwrap()
                .unwrap()
                .operation_id,
            open.id()
        );

        fx.clock.set(T0 + 10 + TERMINAL_RETENTION_MS);
        assert_eq!(
            ids(status.list_since(T0 + 10).unwrap()),
            vec!["open:false", "recent:true"]
        );
    }

    /// Rewrites authorization `id` in the committed window.
    fn rewrite_auth(fx: &Fx, id: AuthorizationId, change: impl FnOnce(&mut WireAuthorization)) {
        fx.rewrite(|wire| {
            change(
                wire.authorizations
                    .iter_mut()
                    .find(|auth| auth.id == id)
                    .unwrap(),
            );
        });
    }

    /// A mint of `binding` under `authority` linked to `handle`'s attempt
    /// `attempt_index`.
    fn linked_mint(
        fx: &Fx,
        handle: &OperationHandle,
        binding: DomainBinding,
        authority: MintAuthority,
        attempt_index: u32,
    ) -> MintRequest {
        let mut request = fx.operation_mint_request(handle, binding, authority, vec![]);
        request.operation = Some(OperationLink {
            operation_id: handle.id(),
            attempt_index,
        });
        request
    }

    /// The committed file's bytes.
    fn file_bytes(fx: &Fx) -> Vec<u8> {
        fs::read(fx.store.path()).unwrap()
    }

    /// Every commit identifier an audit row of either operation kind names.
    fn audited_commits(fx: &Fx) -> Vec<String> {
        fx.sink
            .entries
            .iter()
            .filter_map(|entry| match &entry.event_kind {
                EventKind::OperationTransition { commit_id, .. }
                | EventKind::OperationEvidence { commit_id, .. } => Some(commit_id.clone()),
                _ => None,
            })
            .collect()
    }

    /// Runs `handle`'s first attempt under a claimed policy mint of `tx(n)`
    /// to an exposure of `identity`, and returns the authorization.
    fn exposed_attempt(
        fx: &mut Fx,
        handle: &OperationHandle,
        n: u8,
        identity: &ExposureIdentity,
        holds: Vec<WindowEntry>,
    ) -> AuthorizationId {
        let mint = fx.operation_mint_request(handle, tx(n), fx.policy(), holds);
        let started = fx.begin_mint(handle, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.recorder()
            .expose(handle.id(), started.attempt_index, identity, None)
            .unwrap();
        started.authorization_id
    }

    fn step(fx: &mut Fx, handle: &OperationHandle, attempt: Option<u32>, to: OperationState) {
        fx.recorder()
            .transition(handle.id(), attempt, to, &TransitionEvidence::default())
            .unwrap();
    }

    /// Rewrites an operation record to `Expired` in place without recording an authorization release.
    fn rewrite_expired_without_release(fx: &Fx, id: OperationId, now: u64) {
        fx.rewrite(|wire| {
            let record = section_mut(wire)
                .records
                .iter_mut()
                .find(|record| record.id == id)
                .unwrap();
            if let Some(current) = record.current_attempt().map(|attempt| attempt.index) {
                record.attempt_mut(current).unwrap().outcome = Some(OperationState::Expired);
            }
            record
                .step(
                    OperationState::Expired,
                    now,
                    None,
                    CommitId::from_bytes([0xee; 16]),
                )
                .unwrap();
        });
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn expose_refuses_an_unclaimed_authorization() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        let before = fx.generation();
        let bytes = file_bytes(&fx);
        let rows = fx.sink.entries.len();
        let error = fx
            .recorder()
            .expose(handle.id(), 1, &classic_exposure(1), None)
            .unwrap_err();
        assert!(
            matches!(&error, WindowStoreError::UnexpectedState { detail } if detail.contains("claimed or used")),
            "{error:?}"
        );
        assert_eq!(code(&error), "internal.unexpected_state");
        assert_eq!(fx.generation(), before);
        assert_eq!(file_bytes(&fx), bytes);
        assert_eq!(fx.sink.entries.len(), rows);
        assert_eq!(fx.record(handle.id()).attempts[0].exposure, None);

        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.recorder()
            .expose(handle.id(), 1, &classic_exposure(1), None)
            .unwrap();
        assert!(fx.record(handle.id()).attempts[0].exposure.is_some());
    }

    /// An authorization a committed exposure names gets no release row from
    /// the expiry sweep or a reset, even when it was never claimed; its record
    /// stays `Sending` or `SentOutcomeUnknown`.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn an_exposed_authorization_expires_without_a_release_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for unknown in [false, true] {
            let mut fx = Fx::new();
            let handle = fx.open_new(&request("order-1", canonical(1)));
            let auth_id = exposed_attempt(&mut fx, &handle, 1, &classic_exposure(1), vec![]);
            if unknown {
                step(
                    &mut fx,
                    &handle,
                    Some(1),
                    OperationState::SentOutcomeUnknown,
                );
            }
            let state = fx.record(handle.id()).state;
            rewrite_auth(&fx, auth_id, |auth| {
                auth.state = AuthorizationState::Open;
                auth.claimed_ms = None;
            });

            fx.clock.set(T0 + TTL_MS + 1);
            let now = fx.now();
            fx.recorder().expire_due(now).unwrap();
            assert_eq!(fx.record(handle.id()).state, state, "unknown: {unknown}");
            let expired = fx.auth(auth_id);
            assert_eq!(expired.state, AuthorizationState::Expired);
            assert_eq!(expired.disposition, None, "unknown: {unknown}");
            assert_eq!(expired.native_release, None, "unknown: {unknown}");

            let name = stellar_agent_core::profile::name::profile_name_for_approval(&fx.profile);
            let refused = fx.store.reset(
                &fx.profile,
                &name,
                now,
                "repair",
                "reset-request",
                |_| Ok::<_, ()>(ResetConsent::default()),
                |_, _| Ok(()),
            );
            assert!(
                matches!(
                    refused,
                    Err(ResetError::Store {
                        error: WindowStoreError::OperationsOpen { open: 1 },
                        ..
                    })
                ),
                "{refused:?}"
            );
            assert_eq!(fx.record(handle.id()).state, state, "unknown: {unknown}");
            assert_eq!(fx.auth(auth_id).native_release, None, "unknown: {unknown}");
        }
    }

    /// A reset of an ended operation keeps an exposed authorization that
    /// still holds capacity without a release row.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_reset_writes_no_row_for_an_exposed_authorization() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let auth_id = exposed_attempt(&mut fx, &handle, 1, &classic_exposure(1), vec![]);
        step(
            &mut fx,
            &handle,
            Some(1),
            OperationState::SentOutcomeUnknown,
        );
        rewrite_expired_without_release(&fx, handle.id(), fx.now());
        let mut wire = fx.wire();
        let auth = wire
            .authorizations
            .iter_mut()
            .find(|auth| auth.id == auth_id)
            .unwrap();
        auth.state = AuthorizationState::Open;
        auth.claimed_ms = None;
        let survivors = super::super::ledger::reset_survivors(&mut wire, fx.now());
        let kept = survivors.iter().find(|auth| auth.id == auth_id).unwrap();
        assert_eq!(kept.state, AuthorizationState::Expired);
        assert_eq!(kept.disposition, None);
        assert_eq!(kept.native_release, None);
    }

    /// An approval nonce whose earlier authorization was claimed carries no
    /// remint, even after that authorization expired.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn remint_refuses_after_a_claimed_expired_carrier() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::with_approvals();
        let handle = fx.open_new(&request("order-1", linkable(1)));
        let authority = fx.approve(handle.id());
        let carrier = linked_mint(&fx, &handle, tx(1), authority.clone(), 1);
        let minted = fx.store.mint_authorization(&fx.profile, &carrier).unwrap();
        fx.claim(&carrier, &minted);
        fx.clock.set(T0 + TTL_MS + 1);
        let before = fx.generation();
        let bytes = file_bytes(&fx);
        let remint = fx.operation_mint_request(&handle, tx(2), authority, vec![]);
        let error = fx.begin_mint(&handle, &remint).unwrap_err();
        assert!(
            matches!(
                error,
                WindowStoreError::AuthorizationRefused {
                    precondition: MainnetPrecondition::ApprovalNonceReused
                }
            ),
            "{error:?}"
        );
        assert_eq!(fx.generation(), before);
        assert_eq!(file_bytes(&fx), bytes);
        assert_eq!(fx.record(handle.id()).attempts.len(), 0);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn sent_outcome_unknown_needs_a_committed_exposure() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        let before = fx.generation();
        let error = fx
            .recorder()
            .transition(
                handle.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap_err();
        assert!(
            matches!(&error, WindowStoreError::UnexpectedState { detail } if detail.contains("committed exposure")),
            "{error:?}"
        );
        assert_eq!(fx.generation(), before);
        assert_eq!(fx.record(handle.id()).state, OperationState::Sending);
        fx.recorder()
            .expose(handle.id(), 1, &classic_exposure(1), None)
            .unwrap();
        step(
            &mut fx,
            &handle,
            Some(1),
            OperationState::SentOutcomeUnknown,
        );
        assert_eq!(
            fx.record(handle.id()).state,
            OperationState::SentOutcomeUnknown
        );
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn payload_released_needs_a_committed_exposure() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        let before = fx.generation();
        let error = fx
            .recorder()
            .transition(
                handle.id(),
                Some(1),
                OperationState::PayloadReleased,
                &TransitionEvidence::default(),
            )
            .unwrap_err();
        assert!(
            matches!(&error, WindowStoreError::UnexpectedState { detail } if detail.contains("committed exposure")),
            "{error:?}"
        );
        assert_eq!(fx.generation(), before);
        assert_eq!(fx.record(handle.id()).state, OperationState::Sending);
        fx.recorder()
            .expose(handle.id(), 1, &classic_exposure(1), None)
            .unwrap();
        step(&mut fx, &handle, Some(1), OperationState::PayloadReleased);
        assert_eq!(
            fx.record(handle.id()).state,
            OperationState::PayloadReleased
        );
    }

    /// A linked authorization its holder invalidated gets its release row in
    /// the commit that ends its operation; seven days and one retention later
    /// the record compacts and the authorization is pruned.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn an_invalidated_linked_authorization_is_released_when_its_operation_ends() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", linkable(1)));
        let linked = linked_mint(&fx, &handle, tx(1), fx.fresh_policy(), 1);
        let minted = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        assert!(
            fx.store
                .invalidate_authorization(&fx.profile, minted.id, "abandoned")
                .unwrap()
        );
        let invalidated = fx.auth(minted.id);
        assert_eq!(invalidated.state, AuthorizationState::Invalidated);
        assert_eq!(invalidated.native_release, None);

        fx.recorder()
            .transition(
                handle.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let commit = *fx.record(handle.id()).commit_ids.last().unwrap();
        let released = fx.auth(minted.id);
        assert_eq!(released.state, AuthorizationState::Invalidated);
        assert_eq!(released.disposition, Some(Disposition::Unused));
        assert_eq!(
            released.native_release,
            Some(ReleaseRow::always(ReleaseClass::ProvedUnspent, commit))
        );

        fx.clock
            .set(T0 + TERMINAL_RETENTION_MS + RETENTION_MS + APPROVAL_MS + 1);
        fx.prune_now();
        let wire = fx.wire();
        let section = wire.operations.as_ref().unwrap();
        assert!(section.records.is_empty());
        assert_eq!(
            section
                .tombstones
                .iter()
                .map(|tombstone| tombstone.id)
                .collect::<Vec<_>>(),
            vec![handle.id()]
        );
        assert!(wire.authorizations.iter().all(|auth| auth.id != minted.id));
    }

    /// A waiting record whose waiting expiry passed refuses a new attempt
    /// without a write; adoption through a linked open authorization still
    /// starts one.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn begin_attempt_refuses_after_the_waiting_expiry() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let mut open = request("order-1", canonical(1));
        open.rule_ttl_ms = Some(300_000);
        let handle = fx.open_new(&open);
        fx.clock.set(T0 + 400_000);
        let before = fx.generation();
        let bytes = file_bytes(&fx);
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let error = fx.begin_mint(&handle, &mint).unwrap_err();
        assert!(
            matches!(
                error,
                WindowStoreError::AuthorizationRefused {
                    precondition: MainnetPrecondition::Expired
                }
            ),
            "{error:?}"
        );
        assert_eq!(fx.generation(), before);
        assert_eq!(file_bytes(&fx), bytes);
        assert_eq!(fx.record(handle.id()).state, OperationState::Prepared);

        let mut open = request("order-2", linkable(2));
        open.rule_ttl_ms = Some(300_000);
        let adopted = fx.open_new(&open);
        fx.clock.set(T0 + 699_000);
        let linked = linked_mint(&fx, &adopted, tx(2), fx.fresh_policy(), 1);
        let minted = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        fx.clock.set(T0 + 701_000);
        let started = fx
            .recorder()
            .begin_attempt(
                &adopted,
                &AttemptRequest {
                    envelope: Some(AttemptEnvelope {
                        xdr: "AAAAENVELOPE".to_owned(),
                        unsigned_envelope_sha256: [2; 32],
                    }),
                    authorization: AttemptAuthorization::Linked,
                    send_by_ms: u64::MAX,
                },
            )
            .unwrap();
        assert_eq!(started.authorization_id, minted.id);
        assert_eq!(fx.record(adopted.id()).state, OperationState::Sending);
    }

    /// The operator clear writes the unknown release row in its own commit:
    /// `Always` for an exposure without `max_time`, `CloseTime` at `max_time`
    /// in milliseconds for one with it. Each form refuses the other exposure,
    /// and a cancellation without a clear refuses.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn clear_writes_the_unknown_row_in_its_commit() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let bounded = ExposureIdentity::Classic {
            envelope_sha256: [0x5b; 32],
            tx_hash: [0x81; 32],
            sequence: 101,
            max_time: 1_800_000_900,
            receipt: stellar_agent_core::hex::encode(&[0x5b; 32]),
        };
        for (identity, form, wrong, bound) in [
            (
                classic_exposure(1),
                ClearForm::Untimed,
                ClearForm::Timed,
                ReleaseBound::Always,
            ),
            (
                bounded,
                ClearForm::Timed,
                ClearForm::Untimed,
                ReleaseBound::CloseTime(1_800_000_900_000),
            ),
        ] {
            let mut fx = Fx::new();
            let handle = fx.open_new(&request("order-1", canonical(1)));
            let auth_id = exposed_attempt(&mut fx, &handle, 1, &identity, vec![]);
            step(
                &mut fx,
                &handle,
                Some(1),
                OperationState::SentOutcomeUnknown,
            );
            let before = fx.generation();
            for clear in [None, Some(wrong)] {
                let error = fx
                    .recorder()
                    .transition(
                        handle.id(),
                        Some(1),
                        OperationState::Cancelled,
                        &TransitionEvidence {
                            clear,
                            ..TransitionEvidence::default()
                        },
                    )
                    .unwrap_err();
                assert_eq!(code(&error), "internal.unexpected_state", "{clear:?}");
                assert_eq!(fx.generation(), before, "{clear:?}");
                assert_eq!(fx.auth(auth_id).native_release, None, "{clear:?}");
            }
            let commit = fx
                .recorder()
                .transition(
                    handle.id(),
                    Some(1),
                    OperationState::Cancelled,
                    &TransitionEvidence {
                        clear: Some(form),
                        ..TransitionEvidence::default()
                    },
                )
                .unwrap();
            assert_eq!(fx.record(handle.id()).state, OperationState::Cancelled);
            assert_eq!(fx.record(handle.id()).commit_ids.last(), Some(&commit));
            assert_eq!(
                fx.auth(auth_id).native_release,
                Some(ReleaseRow {
                    class: ReleaseClass::Unknown,
                    bound,
                    observed_ledger: None,
                    commit_id: commit,
                }),
                "{form:?}"
            );
        }
    }

    /// An unknown outcome keeps its reservation unreleased through expiry
    /// passes and every other step until the operator clear.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn no_unknown_row_without_the_clear() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        let auth_id = fx.record(handle.id()).attempts[0].authorization_id;
        fx.clock.set(T0 + TERMINAL_RETENTION_MS);
        let now = fx.now();
        fx.recorder().expire_due(now).unwrap();
        fx.prune_now();
        assert_eq!(
            fx.record(handle.id()).state,
            OperationState::SentOutcomeUnknown
        );
        assert_eq!(fx.auth(auth_id).native_release, None);
        let error = fx
            .recorder()
            .transition(
                handle.id(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence::default(),
            )
            .unwrap_err();
        assert_eq!(code(&error), "internal.unexpected_state");
        assert_eq!(fx.auth(auth_id).native_release, None);
    }

    /// Writers that keep no operation audit leave the authorizations of a
    /// record that has not ended untouched, so every commit identifier a
    /// record holds has its audit row after another operation's mint, an
    /// expiry pass and a reset.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn transition_rows_match_commit_ids() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let waiting = fx.open_new(&request("order-1", linkable(1)));
        let mut linked = linked_mint(&fx, &waiting, tx(1), fx.fresh_policy(), 1);
        linked.holds = vec![hold(10)];
        let minted = fx.store.mint_authorization(&fx.profile, &linked).unwrap();

        fx.clock.set(T0 + TTL_MS + 1);
        let other = fx.mint_request(tx(0x40), fx.fresh_policy(), vec![]);
        fx.store.mint_authorization(&fx.profile, &other).unwrap();
        assert_eq!(fx.record(waiting.id()).state, OperationState::Prepared);
        let untouched = fx.auth(minted.id);
        assert_eq!(untouched.state, AuthorizationState::Open);
        assert_eq!(untouched.native_release, None);
        assert!(
            fx.wire()
                .holds
                .iter()
                .any(|hold| hold.authorization_id == minted.id)
        );

        let now = fx.now();
        fx.recorder().expire_due(now).unwrap();
        assert_eq!(fx.record(waiting.id()).state, OperationState::Authorized);
        fx.clock.set(T0 + APPROVAL_MS + 1);
        let now = fx.now();
        fx.recorder().expire_due(now).unwrap();
        assert_eq!(fx.record(waiting.id()).state, OperationState::Expired);
        let name = stellar_agent_core::profile::name::profile_name_for_approval(&fx.profile);
        fx.store
            .reset(
                &fx.profile,
                &name,
                now,
                "repair",
                "reset-request",
                |row| Ok::<_, ()>(signed_by(11, row)),
                |_, _| Ok(()),
            )
            .unwrap();

        let audited = audited_commits(&fx);
        let wire = fx.wire();
        for record in records(&wire) {
            for commit in &record.commit_ids {
                assert!(
                    audited.contains(&commit.to_hex()),
                    "{} has no audit row for {commit:?}",
                    record.business_id.as_ref().unwrap().as_str()
                );
            }
        }
        assert_eq!(records(&wire).len(), 1);
    }

    /// A claimed authorization linked to an operation that has not ended
    /// stays through one more full retention after it expired.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_claimed_expired_link_outlives_the_retention() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.clock.set(T0 + TTL_MS + 1);
        let now = fx.now();
        fx.recorder().expire_due(now).unwrap();
        let expired = fx.auth(started.authorization_id);
        assert_eq!(expired.state, AuthorizationState::Expired);
        assert_eq!(expired.native_release, None);

        fx.clock
            .set(T0 + TTL_MS + 1 + RETENTION_MS + APPROVAL_MS + 1);
        fx.prune_now();
        assert!(
            fx.wire()
                .authorizations
                .iter()
                .any(|auth| auth.id == started.authorization_id)
        );
        assert_eq!(fx.record(handle.id()).state, OperationState::Sending);
    }

    /// A reset after a linked authorization's authority ended keeps it while
    /// it has no release row.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_reset_keeps_a_link_whose_authority_ended() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let auth_id = exposed_attempt(&mut fx, &handle, 1, &classic_exposure(1), vec![]);
        step(
            &mut fx,
            &handle,
            Some(1),
            OperationState::SentOutcomeUnknown,
        );
        rewrite_expired_without_release(&fx, handle.id(), fx.now());
        fx.clock.set(T0 + APPROVAL_MS + 1);
        let now = fx.now();
        assert!(fx.auth(auth_id).authority_end_ms() <= now);
        let name = stellar_agent_core::profile::name::profile_name_for_approval(&fx.profile);
        fx.store
            .reset(
                &fx.profile,
                &name,
                now,
                "repair",
                "reset-request",
                |row| Ok::<_, ()>(signed_by(11, row)),
                |_, _| Ok(()),
            )
            .unwrap();
        let wire = fx.wire();
        let kept = wire.authorizations.iter().find(|auth| auth.id == auth_id);
        assert!(kept.is_some(), "the reset dropped the linked authorization");
        assert_eq!(kept.and_then(|auth| auth.native_release), None);
        assert_eq!(fx.record(handle.id()).state, OperationState::Expired);
    }

    /// Plain transitions out of an exposed `SentOutcomeUnknown` record refuse without changing state or authorization release.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn plain_exits_from_exposed_unknown_outcome_are_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        let auth_id = fx.record(handle.id()).attempts[0].authorization_id;
        let before = fx.generation();
        for to in [
            OperationState::Expired,
            OperationState::Succeeded,
            OperationState::Failed,
            OperationState::NotIncluded,
        ] {
            let error = fx
                .recorder()
                .transition(handle.id(), Some(1), to, &TransitionEvidence::default())
                .unwrap_err();
            assert_eq!(
                code(&error),
                "internal.unexpected_state",
                "{to:?}: {error:?}"
            );
            let expected_detail = if to == OperationState::NotIncluded {
                "a non-inclusion commits only through a checked recovery decision".to_owned()
            } else {
                format!(
                    "leaving sent_outcome_unknown to {} requires checked recovery evidence",
                    to.wire_name()
                )
            };
            assert!(
                matches!(
                    &error,
                    WindowStoreError::UnexpectedState { detail } if detail == &expected_detail
                ),
                "{to:?}: {error:?}"
            );
            assert_eq!(fx.generation(), before, "{to:?}");
            assert_eq!(
                fx.record(handle.id()).state,
                OperationState::SentOutcomeUnknown,
                "{to:?}"
            );
            let auth = fx.auth(auth_id);
            assert_eq!(auth.disposition, None, "{to:?}");
            assert_eq!(auth.native_release, None, "{to:?}");
        }
    }

    /// Evidence-backed recovery decisions, x402 expiry, and explicit operator clears all exit `SentOutcomeUnknown`.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn evidence_backed_exits_from_sent_outcome_unknown_succeed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // Succeeded via checked recovery decision.
        {
            let mut fx = Fx::new();
            let (handle, attempt) = decided_attempt(&mut fx, 1);
            fx.recorder()
                .commit_decision(&decide(
                    &attempt,
                    DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
                ))
                .unwrap();
            assert_eq!(fx.record(handle.id()).state, OperationState::Succeeded);
        }
        // Failed via checked recovery decision.
        {
            let mut fx = Fx::new();
            let (handle, attempt) = decided_attempt(&mut fx, 2);
            fx.recorder()
                .commit_decision(&decide(
                    &attempt,
                    DecidedTransition::Failed {
                        outcome: agreed(2, "FAILED"),
                        fee_charged: 100,
                    },
                ))
                .unwrap();
            assert_eq!(fx.record(handle.id()).state, OperationState::Failed);
        }
        // NotIncluded via checked recovery decision.
        {
            let mut fx = Fx::new();
            let (handle, attempt) = decided_attempt(&mut fx, 3);
            fx.recorder()
                .commit_decision(&decide(
                    &attempt,
                    DecidedTransition::NotIncluded(not_included_proof()),
                ))
                .unwrap();
            assert_eq!(fx.record(handle.id()).state, OperationState::NotIncluded);
        }
        // x402 Expired via release_obligation past signature_expiration_ledger.
        {
            let mut fx = Fx::new();
            let mut req = request(
                "x402-expire",
                IntentSlot::X402 {
                    intent_digest: [0x44; 32],
                    intent: X402Intent {
                        network: "stellar:pubnet".to_owned(),
                        asset: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
                            .to_owned(),
                        payer: SOURCE.to_owned(),
                        pay_to: SOURCE.to_owned(),
                        amount: "100".to_owned(),
                    },
                },
            );
            req.tool = OperationTool::X402CreatePayment;
            req.kind = OperationKind::X402Payment;
            req.envelope_xdr = None;
            let handle = fx.open_new(&req);
            let mint = fx.operation_mint_request(
                &handle,
                DomainBinding::Soroban {
                    intent_digest: [0x44; 32],
                },
                fx.policy(),
                vec![],
            );
            let started = fx.begin_mint(&handle, &mint).unwrap();
            fx.claim(&mint, started.minted.as_ref().unwrap());
            let exposure = ExposureIdentity::X402 {
                authorization_id: started.authorization_id,
                auth_entry_sha256: [0x46; 32],
                signature_expiration_ledger: 100,
            };
            fx.recorder()
                .expose(handle.id(), started.attempt_index, &exposure, None)
                .unwrap();
            step(
                &mut fx,
                &handle,
                Some(1),
                OperationState::SentOutcomeUnknown,
            );
            let observation = WindowObservation {
                ledger: 101,
                close_time_floor_ms: T0 + 1_000,
                observed_at_ms: T0 + 1_000,
            };
            fx.recorder()
                .release_obligation(handle.id(), 1, observation, false)
                .unwrap();
            assert_eq!(fx.record(handle.id()).state, OperationState::Expired);
        }
        // Cancelled via explicit operator clear.
        {
            let mut fx = Fx::new();
            let handle = unknown_outcome(&mut fx);
            fx.recorder()
                .transition(
                    handle.id(),
                    Some(1),
                    OperationState::Cancelled,
                    &TransitionEvidence {
                        clear: Some(ClearForm::Untimed),
                        ..TransitionEvidence::default()
                    },
                )
                .unwrap();
            assert_eq!(fx.record(handle.id()).state, OperationState::Cancelled);
        }
    }

    /// `ClearForm::for_max_time` and `SubmissionProgress::max_time` distinguish timed, untimed, x402, and absent exposures.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn clear_form_and_submission_progress_max_time() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_eq!(ClearForm::for_max_time(0), ClearForm::Untimed);
        assert_eq!(ClearForm::for_max_time(1), ClearForm::Timed);
        assert_eq!(ClearForm::for_max_time(1_700_000_000), ClearForm::Timed);

        let mut fx = Fx::new();
        let mut x402_req = request("x402-skip", x402([0x55; 32]));
        x402_req.tool = OperationTool::X402CreatePayment;
        x402_req.kind = OperationKind::X402Payment;
        x402_req.envelope_xdr = None;
        let x402_op = fx.open_new(&x402_req);
        let x402_mint = fx.operation_mint_request(&x402_op, soroban(55), fx.fresh_policy(), vec![]);
        let x402_started = fx.begin_mint(&x402_op, &x402_mint).unwrap();
        fx.claim(&x402_mint, x402_started.minted.as_ref().unwrap());
        fx.recorder()
            .expose(
                x402_op.id(),
                x402_started.attempt_index,
                &ExposureIdentity::X402 {
                    authorization_id: x402_started.authorization_id,
                    auth_entry_sha256: [0x56; 32],
                    signature_expiration_ledger: 200,
                },
                None,
            )
            .unwrap();

        let timed = fx.open_new(&request("timed-progress", canonical(1)));
        let timed_exp = ExposureIdentity::Classic {
            envelope_sha256: [0x11; 32],
            tx_hash: [0x21; 32],
            sequence: 101,
            max_time: 1_700_000_123,
            receipt: stellar_agent_core::hex::encode(&[0x11; 32]),
        };
        exposed_attempt(&mut fx, &timed, 1, &timed_exp, vec![]);
        step(&mut fx, &timed, Some(1), OperationState::SentOutcomeUnknown);

        let untimed = fx.open_new(&request("untimed-progress", canonical(2)));
        let untimed_exp = ExposureIdentity::Classic {
            envelope_sha256: [0x12; 32],
            tx_hash: [0x22; 32],
            sequence: 102,
            max_time: 0,
            receipt: stellar_agent_core::hex::encode(&[0x12; 32]),
        };
        exposed_attempt(&mut fx, &untimed, 2, &untimed_exp, vec![]);
        step(
            &mut fx,
            &untimed,
            Some(1),
            OperationState::SentOutcomeUnknown,
        );

        let status = OperationStatus::new(&fx.store, &fx.profile);
        let found_timed = status.submission_progress(&[0x21; 32]).unwrap().unwrap();
        assert_eq!(found_timed.max_time, 1_700_000_123);
        assert_eq!(
            ClearForm::for_max_time(found_timed.max_time),
            ClearForm::Timed
        );

        let found_untimed = status.submission_progress(&[0x22; 32]).unwrap().unwrap();
        assert_eq!(found_untimed.max_time, 0);
        assert_eq!(
            ClearForm::for_max_time(found_untimed.max_time),
            ClearForm::Untimed
        );
        assert!(status.submission_progress(&[0x99; 32]).unwrap().is_none());
    }

    /// The window evidence an unlinked testnet exposure cannot rule out reads
    /// each retained source on its own: an operation record, a tombstone or
    /// an approval whose provenance is protected shows protection alone in
    /// the image, and standard records and tombstones show none.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn protection_evidence_reads_records_tombstones_and_approvals() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::with_approvals();
        let handle = fx.open_new(&request("evidence-1", linkable(1)));
        fx.approve(handle.id());
        let mut image = None;
        fx.rewrite(|wire| image = Some(wire.clone()));
        let full = image.unwrap();
        let standard = Some(OperationProvenance::for_requirements(
            stellar_agent_core::profile::ProtectionRequirements::derive(Caip2::Testnet, None)
                .unwrap(),
        ));
        let protected = Some(OperationProvenance::for_requirements(
            fx.profile.protection_requirements(),
        ));
        let only =
            |records: Vec<WireOperation>, tombstones: Vec<WireTombstone>, approvals: bool| {
                let mut wire = full.clone();
                wire.operations = Some(OperationsSection {
                    records,
                    tombstones,
                });
                if !approvals {
                    wire.approvals = None;
                }
                retains_protected_provenance(&wire)
            };
        let record = |provenance| {
            let mut record = records(&full)[0].clone();
            record.provenance = provenance;
            record
        };
        let tombstone = |provenance| {
            let mut tombstone = tombstone(1, T0);
            tombstone.provenance = provenance;
            tombstone
        };
        assert!(!retains_protected_provenance(&WireFile::default()));
        assert!(!only(vec![], vec![], false), "nothing retained");
        assert!(
            !only(vec![record(standard)], vec![], false),
            "standard record"
        );
        assert!(
            only(vec![record(protected)], vec![], false),
            "protected record"
        );
        assert!(
            !only(vec![], vec![tombstone(standard)], false),
            "standard tombstone"
        );
        assert!(
            only(vec![], vec![tombstone(protected)], false),
            "protected tombstone"
        );
        assert!(
            full.approvals
                .as_ref()
                .is_some_and(|section| !section.records.is_empty())
        );
        assert!(only(vec![], vec![], true), "a retained approval");
    }

    /// `OperationStatus::check_transition` validates edges, clear forms, capacity, and pruning without modifying disk or audit state.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn check_transition_validates_without_writing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        // Absent store refuses unknown operation without creating a file.
        let missing_err = OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                OperationId::random(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Untimed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap_err();
        assert_eq!(code(&missing_err), "internal.unexpected_state");
        assert!(!fx.store.path().exists());

        // A testnet profile gets the answer its transition owner gives for
        // the same input, and nothing is written.
        let testnet = Profile::builder_testnet_named("tn", "s", "tn", "n", "tn").build();
        let unknown = OperationId::random();
        let evidence = TransitionEvidence {
            clear: Some(ClearForm::Untimed),
            ..TransitionEvidence::default()
        };
        let checked = OperationStatus::new(&fx.store, &testnet)
            .check_transition(unknown, Some(1), OperationState::Cancelled, &evidence)
            .unwrap_err();
        let entries = fx.sink.entries.len();
        let transitioned = OperationRecorder::new(&fx.store, &testnet, &mut fx.sink, REQUEST_ID)
            .transition(unknown, Some(1), OperationState::Cancelled, &evidence)
            .unwrap_err();
        assert_eq!(checked.to_string(), transitioned.to_string());
        assert_eq!(code(&checked), code(&transitioned));
        assert_eq!(code(&checked), "internal.unexpected_state");
        assert!(!fx.store.path().exists());
        assert_eq!(fx.sink.entries.len(), entries);

        let handle = unknown_outcome(&mut fx);
        let gen_before = fx.generation();
        let bytes_before = file_bytes(&fx);
        let audit_before = fx.sink.entries.len();

        // Matching clear form passes and writes nothing.
        OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                handle.id(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Untimed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap();
        assert_eq!(fx.generation(), gen_before);
        assert_eq!(file_bytes(&fx), bytes_before);
        assert_eq!(fx.sink.entries.len(), audit_before);
        assert_eq!(
            fx.record(handle.id()).state,
            OperationState::SentOutcomeUnknown
        );

        // Mismatched ClearForm and stale attempt index refuse without writing.
        for (attempt, form) in [(Some(1), ClearForm::Timed), (Some(2), ClearForm::Untimed)] {
            let err = OperationStatus::new(&fx.store, &fx.profile)
                .check_transition(
                    handle.id(),
                    attempt,
                    OperationState::Cancelled,
                    &TransitionEvidence {
                        clear: Some(form),
                        ..TransitionEvidence::default()
                    },
                )
                .unwrap_err();
            assert_eq!(code(&err), "internal.unexpected_state");
            assert_eq!(fx.generation(), gen_before);
            assert_eq!(file_bytes(&fx), bytes_before);
        }

        // Timed exposure accepts Timed and refuses Untimed without writing.
        let timed = fx.open_new(&request("timed-check", canonical(9)));
        let timed_exp = ExposureIdentity::Classic {
            envelope_sha256: [0x31; 32],
            tx_hash: [0x41; 32],
            sequence: 109,
            max_time: 1_700_000_500,
            receipt: stellar_agent_core::hex::encode(&[0x31; 32]),
        };
        exposed_attempt(&mut fx, &timed, 9, &timed_exp, vec![]);
        step(&mut fx, &timed, Some(1), OperationState::SentOutcomeUnknown);
        let timed_gen = fx.generation();
        let timed_bytes = file_bytes(&fx);
        OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                timed.id(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Timed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap();
        assert_eq!(fx.generation(), timed_gen);
        assert_eq!(file_bytes(&fx), timed_bytes);
        let mismatch = OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                timed.id(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Untimed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap_err();
        assert_eq!(code(&mismatch), "internal.unexpected_state");

        // Full commit_ids refuses without writing.
        fx.recorder().fill_commit_ids_for_test(timed.id()).unwrap();
        assert_eq!(fx.record(timed.id()).commit_ids.len(), COMMIT_IDS_MAX);
        let full_gen = fx.generation();
        let full_bytes = file_bytes(&fx);
        let full_err = OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                timed.id(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Timed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap_err();
        assert_eq!(code(&full_err), "internal.unexpected_state");
        assert_eq!(fx.generation(), full_gen);
        assert_eq!(file_bytes(&fx), full_bytes);

        // A failing prune_stale refuses a state-changing check_transition without writing,
        // while an idempotent no-op transition (session.changed == false) skips prune_stale.
        fx.rewrite(|wire| {
            let epoch = [0xee; 32];
            wire.entries.push(super::super::store::WireBucket {
                scope_specificity: 0,
                bucket: "total:native".to_owned(),
                window_secs: 0,
                records: vec![super::super::store::WireRecord {
                    ts_ms: 1,
                    amount: 1,
                    status: super::super::store::RecordStatus::FinalTotal,
                    epoch: Some(epoch),
                    ..super::super::store::WireRecord::confirmed_defaults()
                }],
            });
            wire.total_sums.push(super::super::store::WireTotalSum {
                scope_specificity: 0,
                bucket: "total:native".to_owned(),
                epoch,
                amount: i128::MAX,
                settled_until_ms: 1,
            });
        });
        let prune_bytes = file_bytes(&fx);
        OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                handle.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let prune_err = OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                handle.id(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Untimed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap_err();
        assert!(matches!(prune_err, WindowStoreError::Invalid { .. }));
        assert_eq!(file_bytes(&fx), prune_bytes);

        // Corrupt store propagates its read error without writing.
        fs::write(fx.store.path(), b"corrupt").unwrap();
        let read_err = OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                timed.id(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Timed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap_err();
        assert_ne!(code(&read_err), "internal.unexpected_state");
    }

    /// Consumption exposure and recorder sessions carry the caller request ID, profile chain ID, and store clock into audit rows and exposure state.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn session_construction_carries_request_id_chain_id_and_clock() {
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            session_construction_on_chain(chain);
        }
    }

    fn session_construction_on_chain(chain: Caip2) {
        use crate::mainnet::types::{AuditFacts, RecomputedFacts};
        use crate::policy_state::ledger::{ConsumeExpect, SubmissionBinding};

        /// Audit facts carried through consumption in the session construction test.
        const AUDIT: AuditFacts = AuditFacts {
            segment: [0; 32],
            log_path_digest: [5; 32],
            anchored_count: 0,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = if chain == Caip2::Mainnet {
            Fx::new()
        } else {
            provenance::testnet_fx(
                stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent,
            )
        };
        let handle = fx.open_new(&request("order-session-audit", canonical(7)));
        let binding = DomainBinding::Transaction {
            unsigned_envelope_sha256: [7; 32],
            tx_hash: [7 ^ 0x80; 32],
            source: SOURCE.to_owned(),
            sequence: 107,
            max_time: None,
        };
        let mint = fx.operation_mint_request(&handle, binding, fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        assert!(!fx.sink.entries.is_empty());
        for entry in &fx.sink.entries {
            assert_eq!(entry.request_id, REQUEST_ID);
            assert_eq!(entry.chain_id.as_deref(), Some(chain.caip2_str()));
        }

        let minted = started.minted.as_ref().unwrap();
        fx.claim(&mint, minted);
        let auth = fx.auth(minted.id);
        let envelope_sha256: [u8; 32] = Sha256::digest(envelope_text(7)).into();
        let expose_time = T0 + 4_321;
        fx.clock.set(expose_time);
        let mut consume_sink = Sink::default();
        let exposure_identity = ExposureIdentity::Classic {
            envelope_sha256,
            tx_hash: [7 ^ 0x80; 32],
            sequence: 107,
            max_time: expose_time / 1_000 + 60,
            receipt: envelope_id(7),
        };
        fx.store
            .consume_authorization_exposing(
                &fx.profile,
                minted.id,
                &ConsumeExpect::new(
                    auth.profile.clone(),
                    auth.chain,
                    auth.consumer,
                    auth.binding.clone(),
                    auth.policy_sequence,
                    auth.policy_digest,
                    mint.authority.clone(),
                    auth.reservation,
                    auth.bindings_digest,
                    AUDIT,
                    &RecomputedFacts {
                        content_digest: auth.content_digest,
                        entries_digest: auth.entries_digest,
                        audit: AUDIT,
                    },
                ),
                &ConsumptionBinding::Transaction(SubmissionBinding {
                    destinations: Default::default(),
                    chain_scope: Some(ChainScope::for_chain(chain)),
                    fee_bump: None,
                    envelope_hash: envelope_sha256,
                    tx_hash: [7 ^ 0x80; 32],
                    source: SOURCE.to_owned(),
                    sequence: 107,
                    max_time: expose_time / 1_000 + 60,
                    pending_since_ms: expose_time,
                    submission_ledger: CONSUMED_LEDGER,
                    submission_anchor: None,
                }),
                ConsumptionExposure {
                    operation_id: handle.id(),
                    attempt_index: started.attempt_index,
                    identity: exposure_identity.clone(),
                    pre_exposure_ledger: Some(10),
                    source: Some(SOURCE.to_owned()),
                    submission_ledger: Some(CONSUMED_LEDGER),
                    audit: &mut consume_sink,
                    request_id: "req-consume-expose-4636",
                },
            )
            .unwrap();
        assert_eq!(consume_sink.entries.len(), 1);
        assert_eq!(
            consume_sink.entries[0].request_id,
            "req-consume-expose-4636"
        );
        assert_eq!(
            consume_sink.entries[0].chain_id.as_deref(),
            Some(chain.caip2_str())
        );
        let record = fx.record(handle.id());
        let stored_exposure = record.attempts[0].exposure.as_ref().unwrap();
        assert_eq!(stored_exposure.exposed_at_ms, expose_time);
        assert_eq!(stored_exposure.identity, exposure_identity);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn exposing_consumption_overflow_appends_no_audit() {
        use crate::mainnet::types::{AuditFacts, RecomputedFacts};
        use crate::policy_state::ledger::{ConsumeExpect, SubmissionBinding};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for holds in [vec![], vec![hold(5)]] {
            let mut fx = Fx::new();
            let handle = fx.open_new(&request("overflow-exposure", canonical(7)));
            let mint = fx.operation_mint_request(&handle, tx(7), fx.policy(), holds);
            let started = fx.begin_mint(&handle, &mint).unwrap();
            let minted = started.minted.as_ref().unwrap();
            fx.claim(&mint, minted);
            let auth = fx.auth(minted.id);
            let audit = AuditFacts {
                segment: [0; 32],
                log_path_digest: [5; 32],
                anchored_count: 0,
            };
            let expect = ConsumeExpect::new(
                auth.profile.clone(),
                auth.chain,
                auth.consumer,
                auth.binding.clone(),
                auth.policy_sequence,
                auth.policy_digest,
                mint.authority.clone(),
                auth.reservation,
                auth.bindings_digest,
                audit,
                &RecomputedFacts {
                    content_digest: auth.content_digest,
                    entries_digest: auth.entries_digest,
                    audit,
                },
            );
            let envelope_sha256: [u8; 32] = Sha256::digest(envelope_text(7)).into();
            let binding = ConsumptionBinding::Transaction(SubmissionBinding {
                destinations: Default::default(),
                chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
                fee_bump: None,
                envelope_hash: envelope_sha256,
                tx_hash: [7 ^ 0x80; 32],
                source: SOURCE.to_owned(),
                sequence: 107,
                max_time: u64::MAX,
                pending_since_ms: T0,
                submission_ledger: 10,
                submission_anchor: None,
            });
            let before = file_bytes(&fx);
            let generation = fx.generation();
            let mut sink = Sink::default();
            for unsent in [false, true] {
                let exposure = ConsumptionExposure {
                    operation_id: handle.id(),
                    attempt_index: started.attempt_index,
                    identity: ExposureIdentity::Classic {
                        envelope_sha256,
                        tx_hash: [7 ^ 0x80; 32],
                        sequence: 107,
                        max_time: u64::MAX,
                        receipt: envelope_id(7),
                    },
                    pre_exposure_ledger: Some(10),
                    source: Some(SOURCE.to_owned()),
                    submission_ledger: Some(10),
                    audit: &mut sink,
                    request_id: "overflow",
                };
                let result = if unsent {
                    fx.store
                        .consume_authorization_unsent(
                            &fx.profile,
                            minted.id,
                            &expect,
                            &binding,
                            Some(exposure),
                        )
                        .map(|_| ())
                } else {
                    fx.store
                        .consume_authorization_exposing(
                            &fx.profile,
                            minted.id,
                            &expect,
                            &binding,
                            exposure,
                        )
                        .map(|_| ())
                };
                assert!(
                    matches!(result, Err(WindowStoreError::AccountingOverflow)),
                    "{result:?}"
                );
                assert_eq!(file_bytes(&fx), before);
                assert_eq!(fx.generation(), generation);
                assert!(sink.entries.is_empty());
                assert!(fx.record(handle.id()).attempts[0].exposure.is_none());
            }
        }
    }

    /// `OperationStatus::check_transition` passes the store clock into its session so live authorization adoption reflects current time.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn check_transition_uses_session_clock_for_adoption() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-check-clock", linkable(1)));
        let mut linked = fx.operation_mint_request(&handle, tx(1), fx.fresh_policy(), vec![]);
        linked.operation = Some(OperationLink {
            operation_id: handle.id(),
            attempt_index: 1,
        });
        let _minted = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        assert_eq!(fx.record(handle.id()).state, OperationState::Prepared);

        let before_bytes = file_bytes(&fx);
        OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                handle.id(),
                None,
                OperationState::Authorized,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let err = OperationStatus::new(&fx.store, &fx.profile)
            .check_transition(
                handle.id(),
                None,
                OperationState::Prepared,
                &TransitionEvidence::default(),
            )
            .unwrap_err();
        assert_eq!(code(&err), "internal.unexpected_state");
        assert_eq!(file_bytes(&fx), before_bytes);
    }

    /// An expiry pass over an ended record leaves an open authorization an
    /// exposure names without a release row.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn expire_due_keeps_an_exposed_open_link_of_an_ended_record() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = unknown_outcome(&mut fx);
        let auth_id = fx.record(handle.id()).attempts[0].authorization_id;
        rewrite_expired_without_release(&fx, handle.id(), fx.now());
        rewrite_auth(&fx, auth_id, |auth| {
            auth.state = AuthorizationState::Open;
            auth.claimed_ms = None;
        });
        let now = fx.now();
        fx.recorder().expire_due(now).unwrap();
        let auth = fx.auth(auth_id);
        assert_eq!(auth.state, AuthorizationState::Open);
        assert_eq!(auth.disposition, None);
        assert_eq!(auth.native_release, None);
    }

    /// An exposed `Sending` attempt stays `Sending` once its authorization
    /// ended unused.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn an_exposed_sending_attempt_stays_sending_after_its_authorization_ended() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let auth_id = exposed_attempt(&mut fx, &handle, 1, &classic_exposure(1), vec![]);
        let now = fx.now();
        rewrite_auth(&fx, auth_id, |auth| {
            auth.state = AuthorizationState::Expired;
            auth.claimed_ms = None;
            auth.settled_ms = Some(now);
            auth.disposition = Some(Disposition::Unused);
        });
        fx.recorder().expire_due(now).unwrap();
        assert_eq!(fx.record(handle.id()).state, OperationState::Sending);
        assert_eq!(fx.auth(auth_id).native_release, None);
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_mint_linking_an_ended_operation_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let handle = fx.open_new(&request("order-1", linkable(1)));
        step(&mut fx, &handle, None, OperationState::Expired);
        let before = fx.generation();
        let bytes = file_bytes(&fx);
        let linked = linked_mint(&fx, &handle, tx(1), fx.fresh_policy(), 1);
        let error = fx
            .store
            .mint_authorization(&fx.profile, &linked)
            .unwrap_err();
        assert!(
            matches!(&error, WindowStoreError::UnexpectedState { detail } if detail.contains("ended operation")),
            "{error:?}"
        );
        assert_eq!(fx.generation(), before);
        assert_eq!(file_bytes(&fx), bytes);
    }

    /// A mint link names the operation's next attempt and no other.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_mint_link_names_the_next_attempt() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let fresh = fx.open_new(&request("order-1", linkable(1)));
        let before = fx.generation();
        let bytes = file_bytes(&fx);
        let ahead = linked_mint(&fx, &fresh, tx(1), fx.fresh_policy(), 2);
        let error = fx
            .store
            .mint_authorization(&fx.profile, &ahead)
            .unwrap_err();
        assert!(
            matches!(&error, WindowStoreError::UnexpectedState { detail } if detail.contains("next one")),
            "{error:?}"
        );
        assert_eq!(fx.generation(), before);
        assert_eq!(file_bytes(&fx), bytes);
        let next = linked_mint(&fx, &fresh, tx(1), fx.fresh_policy(), 1);
        fx.store.mint_authorization(&fx.profile, &next).unwrap();

        let retried = fx.open_new(&request("order-2", linkable(2)));
        fx.not_included_attempt(&retried, 2);
        let current = linked_mint(&fx, &retried, tx(3), fx.policy(), 1);
        let error = fx
            .store
            .mint_authorization(&fx.profile, &current)
            .unwrap_err();
        assert_eq!(code(&error), "internal.unexpected_state");
        let successor = linked_mint(&fx, &retried, tx(4), fx.policy(), 2);
        fx.store
            .mint_authorization(&fx.profile, &successor)
            .unwrap();
    }

    /// A reset counts a record the expiry edges end at its clock as ended,
    /// keeps it and the authorizations it links as stored, and the next
    /// operation step commits the expiry and the adoption with their audit
    /// rows.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn reset_counts_a_record_its_expiry_edge_ends() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let mut open = request("order-1", canonical(1));
        open.rule_ttl_ms = Some(300_000);
        let waiting = fx.open_new(&open);
        let adopted = fx.open_new(&request("order-2", linkable(2)));
        let linked = linked_mint(&fx, &adopted, tx(2), fx.fresh_policy(), 1);
        let minted = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        let stored = [fx.record(waiting.id()), fx.record(adopted.id())];
        let link = fx.auth(minted.id);
        fx.clock.set(T0 + APPROVAL_MS);
        let now = fx.now();
        let name = stellar_agent_core::profile::name::profile_name_for_approval(&fx.profile);
        fx.store
            .reset(
                &fx.profile,
                &name,
                now,
                "repair",
                "reset-request",
                |row| Ok::<_, ()>(signed_by(11, row)),
                |_, _| Ok(()),
            )
            .unwrap();
        assert_eq!([fx.record(waiting.id()), fx.record(adopted.id())], stored);
        assert_eq!(fx.auth(minted.id), link);

        assert_eq!(fx.recorder().expire_due(now).unwrap(), 2);
        let audited = audited_commits(&fx);
        for id in [waiting.id(), adopted.id()] {
            let expired = fx.record(id);
            assert_eq!(expired.state, OperationState::Expired);
            for commit in &expired.commit_ids {
                assert!(audited.contains(&commit.to_hex()));
            }
        }
        assert_eq!(
            fx.record(adopted.id()).history[1].to,
            OperationState::Authorized
        );
        let released = fx.auth(minted.id);
        assert_eq!(released.disposition, Some(Disposition::Unused));
        assert!(released.native_release.is_some());
    }

    // ── Checked recovery decisions ───────────────────────────────────────

    /// The signed envelope text of attempt `n`; its SHA-256 is the
    /// exposure's envelope digest.
    pub(crate) fn envelope_text(n: u8) -> String {
        format!("AAAAENVELOPE{n:02}")
    }

    /// The window id of attempt `n`'s reservation records.
    pub(crate) fn envelope_id(n: u8) -> String {
        stellar_agent_core::hex::encode(&Sha256::digest(envelope_text(n)))
    }

    /// An unknown classic attempt of `order-{n}` with native amounts 25 and
    /// fee 100. Its envelope id names a native record of 25 and a `usdc`
    /// record of 40; it holds a native entry and a committed sequence
    /// release. Returns the handle and the attempt's outcome-stage snapshot.
    pub(crate) fn decided_attempt(fx: &mut Fx, n: u8) -> (OperationHandle, RecoveryAttempt) {
        let authority = fx.policy();
        decided_attempt_under(fx, n, authority, 100 + i64::from(n))
    }

    /// [`decided_attempt`] under `authority`, consuming `sequence`.
    pub(crate) fn decided_attempt_under(
        fx: &mut Fx,
        n: u8,
        authority: MintAuthority,
        sequence: i64,
    ) -> (OperationHandle, RecoveryAttempt) {
        decided_attempt_in(fx, n, canonical(n), authority, sequence)
    }

    /// [`decided_attempt_under`] of a record holding `slot`.
    pub(crate) fn decided_attempt_in(
        fx: &mut Fx,
        n: u8,
        slot: IntentSlot,
        authority: MintAuthority,
        sequence: i64,
    ) -> (OperationHandle, RecoveryAttempt) {
        let handle = fx.open_new(&request(&format!("order-{n}"), slot));
        let binding = DomainBinding::Transaction {
            unsigned_envelope_sha256: [n; 32],
            tx_hash: [n ^ 0x80; 32],
            source: SOURCE.to_owned(),
            sequence,
            max_time: None,
        };
        let attempt = decidable_attempt(fx, &handle, n, binding, authority);
        (handle, attempt)
    }

    /// Opens the next attempt of `handle` under a claimed mint of `binding`
    /// and exposes envelope `n`. The attempt reaches an unknown outcome with
    /// reservation records and a committed sequence release.
    fn decidable_attempt(
        fx: &mut Fx,
        handle: &OperationHandle,
        n: u8,
        binding: DomainBinding,
        authority: MintAuthority,
    ) -> RecoveryAttempt {
        let DomainBinding::Transaction { sequence, .. } = binding else {
            panic!("a classic binding is required");
        };
        let mut mint = fx.operation_mint_request(handle, binding, authority, vec![hold(5)]);
        mint.native_reservation = Some(super::super::ledger::NativeReservation {
            debit_stroops: 25,
            fee_stroops: 100,
        });
        let started = fx.begin_mint(handle, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        let exposure = ExposureIdentity::Classic {
            envelope_sha256: Sha256::digest(envelope_text(n)).into(),
            tx_hash: [n ^ 0x80; 32],
            sequence,
            max_time: T0 / 1_000 + 60,
            receipt: envelope_id(n),
        };
        fx.recorder()
            .expose(handle.id(), started.attempt_index, &exposure, Some(10))
            .unwrap();
        fx.recorder()
            .transition(
                handle.id(),
                Some(started.attempt_index),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let id = envelope_id(n);
        fx.rewrite(|wire| {
            // The submission ledger a consumption commit records beside the
            // exposure; the source comes from the transaction binding.
            attempt_of(wire, [n ^ 0x80; 32])
                .exposure
                .as_mut()
                .unwrap()
                .submission_ledger = Some(PROJECTED_LEDGER);
            let scope = wire.chain_scope;
            for (bucket, amount) in [("native", 25), ("usdc", 40)] {
                let key = StateKey::new("ops", 1, bucket, 86_400);
                super::super::store::find_or_insert_bucket(&mut wire.entries, &key)
                    .records
                    .push(super::super::store::WireRecord {
                        chain_scope: scope,
                        ts_ms: T0,
                        amount,
                        id: id.clone(),
                        status: super::super::store::RecordStatus::Pending,
                        tx_hash: stellar_agent_core::hex::encode(&[n ^ 0x80; 32]),
                        source: SOURCE.to_owned(),
                        sequence,
                        max_time: T0 / 1_000 + 60,
                        pending_since_ms: T0,
                        ..super::super::store::WireRecord::confirmed_defaults()
                    });
            }
        });
        fx.recorder()
            .record_evidence(
                handle.id(),
                started.attempt_index,
                &EvidenceInput {
                    sequence_released: Some(SequenceReleaseInput {
                        primary_ledger: 90,
                        witness_ledger: 90,
                        min_close_time_ms: T0,
                    }),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[n ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap()
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn claimed_pair_recovery_preserves_holds_and_projection() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for linked in [false, true] {
            for swept in [false, true] {
                for holds in [vec![], vec![hold(70)]] {
                    let mut fx = Fx::new();
                    let handle = linked.then(|| fx.open_new(&request("claimed", canonical(1))));
                    let binding = DomainBinding::Transaction {
                        unsigned_envelope_sha256: [1; 32],
                        tx_hash: [0x81; 32],
                        source: SOURCE.to_owned(),
                        sequence: 101,
                        max_time: Some(T0 / 1_000 + 60),
                    };
                    let mint = match &handle {
                        Some(handle) => {
                            fx.operation_mint_request(handle, binding, fx.policy(), holds.clone())
                        }
                        None => fx.mint_request(binding, fx.policy(), holds.clone()),
                    };
                    let minted = match &handle {
                        Some(handle) => fx.begin_mint(handle, &mint).unwrap().minted.unwrap(),
                        None => fx.store.mint_authorization(&fx.profile, &mint).unwrap(),
                    };
                    fx.claim(&mint, &minted);
                    if swept {
                        fx.clock.set(T0 + TTL_MS + 1);
                        fx.prune_now();
                    }
                    let (generation, subjects) = OperationStatus::new(&fx.store, &fx.profile)
                        .detached_snapshot(Some(&[0x81; 32]))
                        .unwrap();
                    assert_eq!(subjects.len(), 1);
                    let subject = &subjects[0];
                    assert_eq!(subject.authorization, Some(minted.id));
                    assert_eq!(subject.signed, None);
                    assert_eq!(subject.max_time, Some(T0 / 1_000 + 60));
                    let run = super::super::WireRecoveryRun {
                        version: 1,
                        exposure: "01".repeat(32),
                        phase: super::super::RecoveryRunPhase::Resolved,
                        run_started_ms: fx.now(),
                        run_deadline_ms: fx.now() + 20_000,
                        automatic_runs: 1,
                        consecutive_stops: 0,
                        stop: None,
                        scan: None,
                    };
                    let proof = super::super::recovery::CheckedSubjectDecision {
                        subject: subject.key,
                        generation,
                        transition: Some(DecidedTransition::Succeeded(agreed(1, "SUCCESS"))),
                        sequence: None,
                        digest: [0xd1; 32],
                        ledgers: (130, 131),
                    };
                    fx.recorder()
                        .write_detached_recovery(generation, subject, &run, Some(&proof))
                        .unwrap();
                    let wire = fx.wire();
                    assert!(
                        wire.holds
                            .iter()
                            .all(|hold| hold.authorization_id != minted.id)
                    );
                    let rows: Vec<_> = wire
                        .entries
                        .iter()
                        .flat_map(|bucket| &bucket.records)
                        .filter(|row| row.authorization_id == Some(minted.id))
                        .collect();
                    assert_eq!(rows.len(), holds.len());
                    for row in rows {
                        assert_eq!(row.id, envelope_id(1));
                        assert_eq!(row.unsigned_envelope_sha256, Some([1; 32]));
                        assert_eq!(
                            row.signed_envelope_sha256,
                            Some(Sha256::digest(envelope_text(1)).into())
                        );
                    }
                    if let Some(handle) = handle {
                        let record = fx.record(handle.id());
                        assert_eq!(record.state, OperationState::Succeeded);
                        assert!(
                            record
                                .history
                                .iter()
                                .any(|step| step.to == OperationState::SentOutcomeUnknown)
                        );
                        assert!(
                            OperationStatus::new(&fx.store, &fx.profile)
                                .detached_projections(Some(&[0x81; 32]))
                                .unwrap()
                                .is_empty()
                        );
                        let projections = OperationStatus::new(&fx.store, &fx.profile)
                            .committed_decisions(Some(&[0x81; 32]))
                            .unwrap();
                        assert_eq!(projections.len(), 1);
                        assert_eq!(projections[0].ledger, Some(120));
                        fx.recorder()
                            .acknowledge_projection(handle.id(), 1, projections[0].commit_id)
                            .unwrap();
                    } else {
                        assert!(records(&wire).is_empty());
                        let projections = OperationStatus::new(&fx.store, &fx.profile)
                            .detached_projections(Some(&[0x81; 32]))
                            .unwrap();
                        assert_eq!(projections.len(), 1);
                        assert_eq!(projections[0].ledger, 120);
                        fx.recorder()
                            .acknowledge_detached_projection(subject.key, projections[0].commit)
                            .unwrap();
                        let bytes = std::fs::read(fx.store.path()).unwrap();
                        fx.recorder()
                            .acknowledge_detached_projection(subject.key, projections[0].commit)
                            .unwrap();
                        assert_eq!(std::fs::read(fx.store.path()).unwrap(), bytes);
                    }
                }
            }
        }
    }

    /// The outcome both endpoints agree on for attempt `n`.
    pub(crate) fn agreed(n: u8, status: &str) -> AgreedOutcome {
        AgreedOutcome {
            status: status.to_owned(),
            ledger: 120,
            created_at: T0 / 1_000 - 30,
            result_xdr: "AAAB".to_owned(),
            envelope_xdr_sha256: Sha256::digest(envelope_text(n)).into(),
        }
    }

    /// A decision about `attempt` under evidence digest `[0xd1; 32]` and
    /// deciding ledgers 130 and 131, carrying three disagreements.
    pub(crate) fn decide(
        attempt: &RecoveryAttempt,
        transition: DecidedTransition,
    ) -> CheckedRecoveryDecision {
        CheckedRecoveryDecision::new(
            attempt,
            [0xd1; 32],
            (130, 131),
            transition,
            RecoveryUpdate {
                disagreements: 3,
                last_outcome: Some("concurring".to_owned()),
                ..attempt.recovery.clone()
            },
        )
        .unwrap()
    }

    /// The bucket, status, amount and timestamp of each record of
    /// attempt `n`'s reservation.
    pub(in crate::policy_state) fn bucket_rows(
        fx: &Fx,
        n: u8,
    ) -> Vec<(String, super::super::store::RecordStatus, i128, u64)> {
        let id = envelope_id(n);
        fx.wire()
            .entries
            .iter()
            .flat_map(|bucket| {
                bucket
                    .records
                    .iter()
                    .filter(|record| record.id == id)
                    .map(|record| {
                        (
                            bucket.bucket.clone(),
                            record.status,
                            record.amount,
                            record.ts_ms,
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn transition_rows(fx: &Fx) -> Vec<EventKind> {
        fx.sink
            .entries
            .iter()
            .filter(|entry| matches!(entry.event_kind, EventKind::OperationTransition { .. }))
            .map(|entry| entry.event_kind.clone())
            .collect()
    }

    pub(crate) fn not_included_proof() -> NotIncludedProof {
        NotIncludedProof::AccountSequence {
            primary: EndpointCoverage {
                first_ledger: 10,
                last_ledger: 140,
                latest_ledger: 140,
                oldest_ledger: 1,
            },
            witness: EndpointCoverage {
                first_ledger: 10,
                last_ledger: 141,
                latest_ledger: 141,
                oldest_ledger: 1,
            },
        }
    }

    /// Counting follows each row's bound. Absent observations keep bounded
    /// rows, `Always` releases at once, and both equalities release. An
    /// older observation keeps the row, and the stored observation stands
    /// in for a caller that passes none.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_release_counting_boundaries() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let (_handle, attempt) = decided_attempt(&mut fx, 1);
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert_eq!(status.native_reserved_stroops(None).unwrap(), 125);
        fx.recorder()
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
            ))
            .unwrap();
        let at = |ledger: u32, close: u64| WindowObservation {
            ledger,
            close_time_floor_ms: close,
            observed_at_ms: T0,
        };
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert_eq!(status.native_reserved_stroops(None).unwrap(), 125);
        assert_eq!(
            status
                .native_reserved_stroops(Some(at(119, u64::MAX)))
                .unwrap(),
            125
        );
        assert_eq!(status.native_reserved_stroops(Some(at(120, 0))).unwrap(), 0);
        fx.recorder().record_observation(at(120, T0)).unwrap();
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .native_reserved_stroops(None)
                .unwrap(),
            0
        );
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .native_reserved_stroops(Some(at(119, T0)))
                .unwrap(),
            125
        );
        fx.rewrite(|wire| {
            for auth in &mut wire.authorizations {
                if let Some(row) = &mut auth.native_release {
                    row.bound = ReleaseBound::CloseTime(T0 + 500);
                    row.observed_ledger = None;
                }
            }
        });
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert_eq!(
            status
                .native_reserved_stroops(Some(at(u32::MAX, T0 + 499)))
                .unwrap(),
            125
        );
        assert_eq!(
            status
                .native_reserved_stroops(Some(at(0, T0 + 500)))
                .unwrap(),
            0
        );
        fx.rewrite(|wire| {
            for auth in &mut wire.authorizations {
                auth.native_release = Some(ReleaseRow::always(
                    ReleaseClass::ProvedUnspent,
                    CommitId::from_bytes([9; 16]),
                ));
            }
        });
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .native_reserved_stroops(Some(at(0, 0)))
                .unwrap(),
            0
        );
    }

    /// A commit that stops before its generation commit point leaves the
    /// complete old state; its appended row names a commit the record does
    /// not retain. An append failure persists nothing.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_transition_before_commit_point_keeps_old_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::store::{COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault};
        let mut fx = Fx::new();
        let (handle, attempt) = decided_attempt(&mut fx, 1);
        let decision = decide(&attempt, DecidedTransition::Succeeded(agreed(1, "SUCCESS")));
        let before = fx.wire();
        fx.sink.fail = true;
        assert_eq!(
            code(&fx.recorder().commit_decision(&decision).unwrap_err()),
            "audit.append_failed"
        );
        fx.sink.fail = false;
        assert_eq!(
            serde_json::to_vec(&fx.wire()).unwrap(),
            serde_json::to_vec(&before).unwrap()
        );
        let rows_before = fx.sink.entries.len();
        let armed = arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED);
        assert!(fx.recorder().commit_decision(&decision).is_err());
        drop(armed);
        assert_eq!(fx.sink.entries.len(), rows_before + 1);
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let wire = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
        assert_eq!(wire.generation, before.generation);
        let record = records(&wire).iter().find(|r| r.id == handle.id()).unwrap();
        assert_eq!(record.state, OperationState::SentOutcomeUnknown);
        assert!(record.attempts[0].decision.is_none());
        assert!(record.attempts[0].agreed_outcome.is_none());
        assert!(
            wire.authorizations
                .iter()
                .all(|auth| auth.native_release.is_none())
        );
        assert_eq!(
            bucket_rows(&fx, 1)
                .iter()
                .map(|row| row.1)
                .collect::<Vec<_>>(),
            vec![super::super::store::RecordStatus::Pending; 2]
        );
        let EventKind::OperationTransition { commit_id, .. } =
            &fx.sink.entries.last().unwrap().event_kind
        else {
            panic!("a transition row");
        };
        assert!(!record.commit_ids.iter().any(|id| &id.to_hex() == commit_id));
        // The same decision commits once the seam is gone.
        fx.recorder().commit_decision(&decision).unwrap();
        assert_eq!(fx.record(handle.id()).state, OperationState::Succeeded);
    }

    /// A commit that stops after its counter moves reopens the complete new
    /// state: outcome, decision, accounting and release row together.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_transition_after_commit_point_reopens_new_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::store::{COMMIT_FAULT_AFTER_COUNTER, arm_accounting_fault};
        let mut fx = Fx::new();
        let (handle, attempt) = decided_attempt(&mut fx, 1);
        let decision = decide(
            &attempt,
            DecidedTransition::NotIncluded(not_included_proof()),
        );
        let before = fx.wire().generation;
        let armed = arm_accounting_fault(COMMIT_FAULT_AFTER_COUNTER);
        let _ = fx.recorder().commit_decision(&decision);
        drop(armed);
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let wire = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
        assert_eq!(wire.generation, before + 1);
        let record = records(&wire).iter().find(|r| r.id == handle.id()).unwrap();
        assert_eq!(record.state, OperationState::NotIncluded);
        let decided = record.attempts[0].decision.as_ref().unwrap();
        assert_eq!(record.last_commit_id, Some(decided.commit_id));
        assert_eq!(record.attempts[0].not_included, Some(not_included_proof()));
        assert!(bucket_rows(&fx, 1).is_empty());
        let auth = &wire.authorizations[0];
        assert_eq!(
            auth.native_release,
            Some(ReleaseRow::always(
                ReleaseClass::ProvedUnspent,
                decided.commit_id
            ))
        );
    }

    /// A checked non-inclusion of an attempt whose authorization is still
    /// claimed releases the reservation records and writes the
    /// `proved_unspent` row. The claimed authorization keeps its state and
    /// its holds.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_non_inclusion_keeps_a_claimed_authorizations_holds() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let (handle, attempt) = decided_attempt(&mut fx, 1);
        let auth_id = fx.record(handle.id()).attempts[0].authorization_id;
        let holds_before: Vec<_> = fx
            .wire()
            .holds
            .into_iter()
            .filter(|hold| hold.authorization_id == auth_id)
            .collect();
        assert!(!holds_before.is_empty());
        let commit = fx
            .recorder()
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::NotIncluded(not_included_proof()),
            ))
            .unwrap();
        let wire = fx.wire();
        let holds_after: Vec<_> = wire
            .holds
            .iter()
            .filter(|hold| hold.authorization_id == auth_id)
            .cloned()
            .collect();
        assert_eq!(holds_after, holds_before);
        let auth = fx.auth(auth_id);
        assert_eq!(auth.state, AuthorizationState::Claimed);
        assert_eq!(
            auth.native_release,
            Some(ReleaseRow::always(ReleaseClass::ProvedUnspent, commit))
        );
        assert!(bucket_rows(&fx, 1).is_empty());
    }

    /// Stale generations, substituted attempts or envelopes, a
    /// non-inclusion without its sequence release and direct proofs all
    /// refuse and write nothing.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_checked_decision_refuses_stale_substituted_or_direct_proofs() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let (handle, attempt) = decided_attempt(&mut fx, 1);
        let success = DecidedTransition::Succeeded(agreed(1, "SUCCESS"));
        let refusals: Vec<(&str, CheckedRecoveryDecision)> = vec![
            ("stale", {
                let mut stale = attempt.clone();
                stale.generation -= 1;
                decide(&stale, success.clone())
            }),
            ("another attempt", {
                let mut other = attempt.clone();
                other.attempt_index = 2;
                decide(&other, success.clone())
            }),
            ("another envelope", {
                let mut other = attempt.clone();
                other.exposure = classic_exposure(1);
                decide(&other, success.clone())
            }),
            ("another operation", {
                let mut other = attempt.clone();
                other.operation_id = OperationId::from_bytes([0xee; 16]);
                decide(&other, success.clone())
            }),
            (
                "outcome of another envelope",
                decide(&attempt, DecidedTransition::Succeeded(agreed(2, "SUCCESS"))),
            ),
            (
                "negative fee",
                decide(
                    &attempt,
                    DecidedTransition::Failed {
                        outcome: agreed(1, "FAILED"),
                        fee_charged: -1,
                    },
                ),
            ),
        ];
        let before = fs::read(fx.store.path()).unwrap();
        for (label, decision) in &refusals {
            assert!(fx.recorder().commit_decision(decision).is_err(), "{label}");
            assert_eq!(fs::read(fx.store.path()).unwrap(), before, "{label}");
        }
        let direct = fx
            .recorder()
            .transition(
                handle.id(),
                Some(1),
                OperationState::Succeeded,
                &TransitionEvidence {
                    agreed_outcome: Some(agreed(1, "SUCCESS")),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap_err();
        assert_eq!(code(&direct), "internal.unexpected_state");
        assert_eq!(fs::read(fx.store.path()).unwrap(), before);
        for (to, not_included) in [
            (OperationState::NotIncluded, Some(proof())),
            (OperationState::NotIncluded, None),
            (OperationState::Cancelled, Some(proof())),
        ] {
            let direct = fx
                .recorder()
                .transition(
                    handle.id(),
                    Some(1),
                    to,
                    &TransitionEvidence {
                        not_included,
                        clear: Some(ClearForm::Untimed),
                        ..TransitionEvidence::default()
                    },
                )
                .unwrap_err();
            assert_eq!(code(&direct), "internal.unexpected_state", "{to:?}");
            assert_eq!(fs::read(fx.store.path()).unwrap(), before);
        }

        let (_other, unreleased) = {
            let handle = unknown_named(&mut fx, 3);
            let attempt = OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(Some(&[3 ^ 0x80; 32]))
                .unwrap()
                .pop()
                .unwrap();
            (handle, attempt)
        };
        assert!(unreleased.sequence_release.is_none());
        let before = fs::read(fx.store.path()).unwrap();
        assert!(
            fx.recorder()
                .commit_decision(&decide(
                    &unreleased,
                    DecidedTransition::NotIncluded(not_included_proof())
                ))
                .is_err()
        );
        assert_eq!(fs::read(fx.store.path()).unwrap(), before);

        // A fresh snapshot after an unrelated commit decides; the consumed
        // generation then refuses a second, different decision's reuse.
        fx.recorder()
            .record_observation(WindowObservation {
                ledger: 200,
                close_time_floor_ms: T0,
                observed_at_ms: T0,
            })
            .unwrap();
        assert!(
            fx.recorder()
                .commit_decision(&decide(&attempt, success.clone()))
                .is_err()
        );
        let fresh = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[1 ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap();
        assert!(fresh.generation > attempt.generation);
        fx.recorder()
            .commit_decision(&decide(&fresh, success))
            .unwrap();
        assert_eq!(fx.record(handle.id()).state, OperationState::Succeeded);
    }

    /// A committed outcome keeps a 2,048-byte result, the digest of a
    /// 2,049-byte or escaped overlong result, and the exposed envelope's
    /// digest across restart and evidence eviction. Endpoint evidence keeps
    /// XDR digests only, and envelope bounds hold at 8,192 and 8,193.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_persisted_outcome_keeps_bounded_result_and_original_envelope_digest() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (result, kept) in [
            ("A".repeat(RESULT_XDR_MAX), true),
            ("A".repeat(RESULT_XDR_MAX + 1), false),
            (format!("{}\"", "A".repeat(RESULT_XDR_MAX - 1)), false),
        ] {
            let mut fx = Fx::new();
            let (handle, attempt) = decided_attempt(&mut fx, 1);
            let mut outcome = agreed(1, "FAILED");
            outcome.result_xdr.clone_from(&result);
            fx.recorder()
                .commit_decision(&decide(
                    &attempt,
                    DecidedTransition::Failed {
                        outcome,
                        fee_charged: 100,
                    },
                ))
                .unwrap();
            for ledger in 0..u32::try_from(MAX_EVIDENCE_ROWS + 2).unwrap() {
                fx.recorder()
                    .record_evidence(
                        handle.id(),
                        1,
                        &EvidenceInput {
                            rows: vec![ledger_row(EvidenceEndpoint::Primary, 500 + ledger)],
                            ..EvidenceInput::default()
                        },
                    )
                    .unwrap();
            }
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
            let wire = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
            let record = records(&wire).iter().find(|r| r.id == handle.id()).unwrap();
            let stored = record.attempts[0].agreed_outcome.as_ref().unwrap();
            assert_eq!(stored.result_xdr.truncated(), !kept, "{}", result.len());
            if kept {
                assert_eq!(stored.result_xdr.text(), result);
            } else {
                assert_eq!(stored.result_xdr.text(), sha256_hex(result.as_bytes()));
            }
            assert_eq!(
                stored.envelope_xdr_sha256,
                <[u8; 32]>::from(Sha256::digest(envelope_text(1)))
            );
            assert_eq!(record.attempts[0].evidence.len(), MAX_EVIDENCE_ROWS);
            assert_eq!(
                record.attempts[0].decision.as_ref().unwrap().fee_charged,
                Some(100)
            );
            assert!(serialized_len(record) <= RECORD_MAX);
        }

        let mut fx = Fx::new();
        let (handle, _attempt) = decided_attempt(&mut fx, 1);
        let answer = super::super::recovery::OutcomeAnswer {
            status: Some("SUCCESS".to_owned()),
            envelope_xdr: Some(envelope_text(1)),
            result_xdr: Some("RESULTXDRTEXT".to_owned()),
            latest_ledger: Some(150),
            ..super::super::recovery::OutcomeAnswer::default()
        };
        let row = answer
            .row(EvidenceEndpoint::Primary, [4; 32], None)
            .unwrap();
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows: vec![row],
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        let bytes = String::from_utf8_lossy(&fs::read(fx.store.path()).unwrap()).into_owned();
        assert!(!bytes.contains("RESULTXDRTEXT"));
        assert!(bytes.contains(&sha256_hex(b"RESULTXDRTEXT")));

        for (len, fits) in [(ENVELOPE_XDR_MAX, true), (ENVELOPE_XDR_MAX + 1, false)] {
            let mut fx = Fx::new();
            let handle = fx.open_new(&request("order-9", canonical(9)));
            let mint = fx.operation_mint_request(&handle, tx(9), fx.policy(), vec![]);
            let started = fx.recorder().begin_attempt(
                &handle,
                &AttemptRequest {
                    envelope: Some(AttemptEnvelope {
                        xdr: "A".repeat(len),
                        unsigned_envelope_sha256: [0xee; 32],
                    }),
                    authorization: AttemptAuthorization::Mint(Box::new(mint)),
                    send_by_ms: u64::MAX,
                },
            );
            match started {
                Ok(_) => assert!(fits),
                Err(error) => {
                    assert!(!fits, "{error}");
                    assert_eq!(code(&error), "operation.capacity");
                }
            }
        }
    }

    /// Decisions stay readable after restart and attempt selection, a hash
    /// selects one, and only the decision's own commit writes its
    /// projection marker, once.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_committed_decisions_survive_restart_and_gate_retry() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let (first, _) = decided_attempt(&mut fx, 1);
        let (second, two) = decided_attempt(&mut fx, 2);
        let one = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[1 ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap();
        let succeeded = fx
            .recorder()
            .commit_decision(&decide(
                &one,
                DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
            ))
            .unwrap();
        let two = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[2 ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap_or(two);
        let not_included = fx
            .recorder()
            .commit_decision(&decide(
                &two,
                DecidedTransition::NotIncluded(not_included_proof()),
            ))
            .unwrap();
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let status = OperationStatus::new(&reopened, &fx.profile);
        assert!(status.outcome_snapshot(None).unwrap().is_empty());
        let decisions = status.committed_decisions(None).unwrap();
        assert_eq!(decisions.len(), 2);
        let by_op = |id: OperationId| decisions.iter().find(|d| d.operation_id == id).unwrap();
        let ok = by_op(first.id());
        assert_eq!(
            (
                ok.state,
                ok.commit_id,
                ok.ledger,
                ok.ledgers,
                ok.evidence_digest,
                ok.projected
            ),
            (
                OperationState::Succeeded,
                succeeded,
                Some(120),
                (130, 131),
                [0xd1; 32],
                false
            )
        );
        let gone = by_op(second.id());
        assert_eq!(
            (gone.state, gone.commit_id, gone.not_included),
            (
                OperationState::NotIncluded,
                not_included,
                Some(not_included_proof())
            )
        );
        assert_eq!(gone.tx_hash, [2 ^ 0x80; 32]);
        assert_eq!(
            status
                .committed_decisions(Some(&[2 ^ 0x80; 32]))
                .unwrap()
                .len(),
            1
        );
        assert!(
            status
                .committed_decisions(Some(&[0x77; 32]))
                .unwrap()
                .is_empty()
        );

        let early = fx.operation_mint_request(&second, tx(41), fx.policy(), vec![]);
        assert_eq!(
            code(&fx.begin_mint(&second, &early).unwrap_err()),
            "recovery.retry_refused"
        );
        let rows = fx.sink.entries.len();
        let generation = fx.wire().generation;
        assert!(
            fx.recorder()
                .acknowledge_projection(second.id(), 1, succeeded)
                .is_err()
        );
        fx.recorder()
            .acknowledge_projection(second.id(), 1, not_included)
            .unwrap();
        assert_eq!(fx.wire().generation, generation + 1);
        fx.recorder()
            .acknowledge_projection(second.id(), 1, not_included)
            .unwrap();
        assert_eq!(fx.wire().generation, generation + 1);
        assert_eq!(fx.sink.entries.len(), rows);
        let projected = OperationStatus::new(&fx.store, &fx.profile)
            .committed_decisions(Some(&[2 ^ 0x80; 32]))
            .unwrap();
        assert!(projected[0].projected);
        let successor = fx.operation_mint_request(&second, tx(42), fx.policy(), vec![]);
        assert!(fx.begin_mint(&second, &successor).is_ok());
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn every_rebuilt_receipt_keeps_its_destination() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let _ = decided_attempt(&mut fx, 1);
        let destinations = crate::submit::destination_tests::destination_provenance();
        fx.rewrite(|wire| {
            for record in wire
                .entries
                .iter_mut()
                .flat_map(|bucket| &mut bucket.records)
            {
                if record.id == envelope_id(1) {
                    record.destinations = (&destinations).into();
                }
            }
        });
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[1 ^ 0x80; 32]))
            .unwrap()
            .remove(0);
        fx.recorder()
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
            ))
            .unwrap();
        for _ in 0..2 {
            let decision = OperationStatus::new(&fx.store, &fx.profile)
                .committed_decisions(None)
                .unwrap()
                .remove(0);
            assert_eq!(
                decision.receipt_projection().unwrap().receipt.destinations,
                destinations
            );
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn unusable_provenance_projects_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::store::StoredDestinations;
        use stellar_agent_core::profile::receipt::PaymentDestinations;
        let mut fx = Fx::new();
        let _ = decided_attempt(&mut fx, 1);
        let destinations = crate::submit::destination_tests::destination_provenance();
        let mut wire = fx.wire();
        let attempt = attempt_of(&mut wire, [1 ^ 0x80; 32]).clone();
        for record in wire
            .entries
            .iter_mut()
            .flat_map(|bucket| &mut bucket.records)
        {
            if record.id == envelope_id(1) {
                record.destinations = (&destinations).into();
            }
        }
        assert_eq!(
            projection_identity(&wire, &attempt).unwrap().destinations,
            destinations
        );
        let records: Vec<_> = wire
            .entries
            .iter_mut()
            .flat_map(|bucket| &mut bucket.records)
            .filter(|record| record.id == envelope_id(1))
            .collect();
        records.into_iter().next().unwrap().destinations =
            StoredDestinations::Value(serde_json::json!(42));
        let before = serde_json::to_vec(&wire).unwrap();
        assert_eq!(
            projection_identity(&wire, &attempt).unwrap().destinations,
            PaymentDestinations::None
        );
        assert_eq!(serde_json::to_vec(&wire).unwrap(), before);
        for record in wire
            .entries
            .iter_mut()
            .flat_map(|bucket| &mut bucket.records)
        {
            if record.id == envelope_id(1) {
                record.destinations = (&destinations).into();
            }
        }
        let exposure = attempt.exposure.as_ref().unwrap();
        let ExposureIdentity::Classic {
            tx_hash,
            sequence,
            max_time,
            ..
        } = &exposure.identity
        else {
            unreachable!()
        };
        let auth = wire
            .authorizations
            .iter_mut()
            .find(|auth| auth.id == attempt.authorization_id)
            .unwrap();
        auth.consumption = Some(ConsumptionBinding::Transaction(
            super::super::ledger::SubmissionBinding {
                destinations: (&PaymentDestinations::Single(
                    crate::submit::destination_tests::muxed_destination(0),
                ))
                    .into(),
                chain_scope: wire.chain_scope,
                fee_bump: None,
                envelope_hash: stellar_agent_core::hex::decode_hex32(&envelope_id(1)).unwrap(),
                tx_hash: *tx_hash,
                source: SOURCE.to_owned(),
                sequence: *sequence,
                max_time: *max_time,
                pending_since_ms: T0,
                submission_ledger: PROJECTED_LEDGER,
                submission_anchor: None,
            },
        ));
        let before = serde_json::to_vec(&wire).unwrap();
        assert_eq!(
            projection_identity(&wire, &attempt).unwrap().destinations,
            PaymentDestinations::None
        );
        assert_eq!(serde_json::to_vec(&wire).unwrap(), before);
    }

    /// Without its projection marker a checked non-inclusion refuses the
    /// successor with `recovery.retry_refused`, and the marker alone admits
    /// it; a receipt claims nothing here.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_committed_decisions_gate_the_successor_on_projection() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let (handle, commit) = checked_not_included(&mut fx, 4);
        let mint = fx.operation_mint_request(&handle, tx(40), fx.policy(), vec![]);
        let refused = fx.begin_mint(&handle, &mint).unwrap_err();
        assert!(matches!(refused, WindowStoreError::RetryRefused));
        assert_eq!(code(&refused), "recovery.retry_refused");
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let mut sink = Sink::default();
        OperationRecorder::new(&reopened, &fx.profile, &mut sink, REQUEST_ID)
            .acknowledge_projection(handle.id(), 1, commit)
            .unwrap();
        assert!(fx.begin_mint(&handle, &mint).is_ok());
    }

    /// A repeated decision, the same or a different one, returns the first
    /// commit. The proof, accounting, release row and audit rows stay as
    /// the first commit writes them, before and after restart.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_transition_replay_is_idempotent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let (handle, attempt) = decided_attempt(&mut fx, 1);
        let first = decide(
            &attempt,
            DecidedTransition::Failed {
                outcome: agreed(1, "FAILED"),
                fee_charged: 100,
            },
        );
        let commit = fx.recorder().commit_decision(&first).unwrap();
        let bytes = fs::read(fx.store.path()).unwrap();
        let rows = fx.sink.entries.len();
        let mut other_outcome = agreed(1, "FAILED");
        other_outcome.ledger = 999;
        let replays = [
            first.clone(),
            decide(&attempt, DecidedTransition::Succeeded(agreed(1, "SUCCESS"))),
            decide(
                &attempt,
                DecidedTransition::NotIncluded(not_included_proof()),
            ),
            decide(
                &attempt,
                DecidedTransition::Failed {
                    outcome: other_outcome,
                    fee_charged: 7,
                },
            ),
        ];
        for replay in &replays {
            assert_eq!(fx.recorder().commit_decision(replay).unwrap(), commit);
            assert_eq!(fs::read(fx.store.path()).unwrap(), bytes);
            assert_eq!(fx.sink.entries.len(), rows);
        }
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let mut sink = Sink::default();
        for replay in &replays {
            assert_eq!(
                OperationRecorder::new(&reopened, &fx.profile, &mut sink, REQUEST_ID)
                    .commit_decision(replay)
                    .unwrap(),
                commit
            );
        }
        assert!(sink.entries.is_empty());
        assert_eq!(fs::read(fx.store.path()).unwrap(), bytes);
        let record = fx.record(handle.id());
        assert_eq!(
            record.attempts[0].agreed_outcome.as_ref().unwrap().ledger,
            120
        );
        assert_eq!(
            record.attempts[0].decision.as_ref().unwrap().fee_charged,
            Some(100)
        );
        assert_eq!(
            transition_rows(&fx)
                .iter()
                .filter(|row| matches!(row, EventKind::OperationTransition { step, .. } if step == "failed"))
                .count(),
            1
        );
    }

    /// The transition row names the evidence digest, both deciding ledgers,
    /// the retained commit and, for non-inclusion, the receipt code; the
    /// request id stays outer. All six evidence kinds audit, an uncovered
    /// answer falls back to the shared ledger, and no row names an endpoint.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_transition_and_evidence_audit_rows_name_the_committed_proofs() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::recovery::{AccountAnswer, OutcomeAnswer};
        let mut fx = Fx::new();
        let (handle, attempt) = decided_attempt(&mut fx, 1);
        let uncovered = OutcomeAnswer {
            status: Some("NOT_FOUND".to_owned()),
            ..OutcomeAnswer::default()
        };
        let account = AccountAnswer {
            sequence: Some(99),
            latest_ledger: Some(160),
        };
        let rows = vec![
            uncovered
                .row(EvidenceEndpoint::Primary, [1; 32], Some(150))
                .unwrap(),
            uncovered
                .row(EvidenceEndpoint::Witness, [1; 32], Some(151))
                .unwrap(),
            account
                .row(EvidenceEndpoint::Primary, [2; 32], Some(1))
                .unwrap(),
            account
                .row(EvidenceEndpoint::Witness, [2; 32], Some(1))
                .unwrap(),
            ledger_row(EvidenceEndpoint::Primary, 170),
            ledger_row(EvidenceEndpoint::Witness, 171),
        ];
        assert_eq!(rows[0].observed_ledger, 150);
        assert_eq!(rows[2].observed_ledger, 160);
        let before = fx.sink.entries.len();
        fx.recorder()
            .record_evidence(
                handle.id(),
                1,
                &EvidenceInput {
                    rows,
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        let EventKind::OperationEvidence { rows, .. } = &fx.sink.entries[before].event_kind else {
            panic!("an evidence row");
        };
        let mut kinds: Vec<String> = rows
            .iter()
            .filter_map(|row| row.kind)
            .map(|kind| serde_json::to_string(&kind).unwrap())
            .collect();
        kinds.sort();
        kinds.dedup();
        assert_eq!(kinds.len(), 6, "{kinds:?}");
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[1 ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap_or(attempt);
        let commit = fx
            .recorder()
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::NotIncluded(not_included_proof()),
            ))
            .unwrap();
        let entry = fx.sink.entries.last().unwrap();
        assert_eq!(entry.request_id, REQUEST_ID);
        let EventKind::OperationTransition {
            step,
            from_state,
            commit_id,
            evidence_digest,
            primary_ledger,
            witness_ledger,
            release_code,
            ..
        } = &entry.event_kind
        else {
            panic!("a transition row");
        };
        assert_eq!(step, "not_included");
        assert_eq!(from_state.as_deref(), Some("sent_outcome_unknown"));
        assert_eq!(commit_id, &commit.to_hex());
        assert_eq!(evidence_digest.as_deref(), Some("d1".repeat(32).as_str()));
        assert_eq!((*primary_ledger, *witness_ledger), (Some(130), Some(131)));
        assert_eq!(
            release_code.as_deref(),
            Some("accounting.released_on_evidence")
        );
        assert!(fx.record(handle.id()).commit_ids.contains(&commit));
        let json = serde_json::to_string(&fx.sink.entries).unwrap();
        assert!(
            !json.contains("rpc.example") && !json.contains("http"),
            "{json}"
        );
        // A success names no receipt code.
        let (_other, two) = decided_attempt(&mut fx, 2);
        fx.recorder()
            .commit_decision(&decide(
                &two,
                DecidedTransition::Succeeded(agreed(2, "SUCCESS")),
            ))
            .unwrap();
        let EventKind::OperationTransition { release_code, .. } =
            &fx.sink.entries.last().unwrap().event_kind
        else {
            panic!("a transition row");
        };
        assert_eq!(release_code, &None);
    }

    /// Evidence and decisions keep contiguous ranges, the watermark, eviction
    /// and reverse linkage: every audit row classifies as committed or
    /// evicted, and a projection marker writes no audit row.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_evidence_ranges_preserve_every_class() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let (handle, attempt) = decided_attempt(&mut fx, 1);
        for ledger in 0..12 {
            fx.recorder()
                .record_evidence(
                    handle.id(),
                    1,
                    &EvidenceInput {
                        rows: vec![
                            ledger_row(EvidenceEndpoint::Primary, 300 + ledger),
                            ledger_row(EvidenceEndpoint::Witness, 300 + ledger),
                        ],
                        ..EvidenceInput::default()
                    },
                )
                .unwrap();
        }
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[1 ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap_or(attempt);
        let commit = fx
            .recorder()
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::NotIncluded(not_included_proof()),
            ))
            .unwrap();
        let rows_before = fx.sink.entries.len();
        fx.recorder()
            .acknowledge_projection(handle.id(), 1, commit)
            .unwrap();
        assert_eq!(fx.sink.entries.len(), rows_before);
        let ranges = evidence_rows(&fx);
        let mut next = 1;
        for (range, seqs, _, _) in &ranges {
            if let Some(range) = range {
                assert_eq!(range.first, next);
                assert_eq!(seqs, &(range.first..=range.last).collect::<Vec<_>>());
                next = range.last + 1;
            }
        }
        let record = fx.record(handle.id());
        assert_eq!(record.evidence_committed_seq, next - 1);
        assert_eq!(record.attempts[0].evidence.len(), MAX_EVIDENCE_ROWS);
        let facts: Vec<EvidenceAuditFacts> = fx
            .sink
            .entries
            .iter()
            .filter_map(|entry| match &entry.event_kind {
                EventKind::OperationEvidence {
                    attempt_index,
                    evidence_seqs,
                    sequence_released,
                    commit_id,
                    ..
                } => Some(EvidenceAuditFacts {
                    attempt_index: *attempt_index,
                    evidence_seqs: evidence_seqs.map(|range| (range.first, range.last)),
                    sequence_released: *sequence_released,
                    commit_id: CommitId::from_hex(commit_id).unwrap(),
                    appended_at_ms: T0,
                }),
                _ => None,
            })
            .collect();
        let classified = OperationStatus::new(&fx.store, &fx.profile)
            .classify_evidence(handle.id(), &facts, T0)
            .unwrap();
        assert!(classified.unnamed_rows.is_empty());
        assert!(classified.unnamed_releases.is_empty());
        let mut evicted = 0;
        for verdict in &classified.verdicts {
            assert!(!verdict.tampered(), "{verdict:?}");
            if let EvidenceVerdict::Retained { sequences, .. } = verdict {
                evicted += sequences
                    .iter()
                    .filter(|(_, class)| *class == EvidenceSequenceClass::Evicted)
                    .count();
            }
        }
        assert_eq!(evicted, 24 - MAX_EVIDENCE_ROWS);
    }

    /// Commits a checked non-inclusion of `order-{n}`'s first attempt and
    /// returns its handle and commit.
    fn checked_not_included(fx: &mut Fx, n: u8) -> (OperationHandle, CommitId) {
        checked_not_included_in(fx, n, canonical(n))
    }

    /// [`checked_not_included`] of a record holding `slot`.
    fn checked_not_included_in(
        fx: &mut Fx,
        n: u8,
        slot: IntentSlot,
    ) -> (OperationHandle, CommitId) {
        let authority = fx.policy();
        let (handle, _) = decided_attempt_in(fx, n, slot, authority, 100 + i64::from(n));
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[n ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap();
        let commit = fx
            .recorder()
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::NotIncluded(not_included_proof()),
            ))
            .unwrap();
        (handle, commit)
    }

    // ── Receipt projection fixtures ──────────────────────────────────────

    /// A checked outcome a projection test commits.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Checked {
        Succeeded,
        Failed,
        NotIncluded,
    }

    /// The stable code of [`failed_result_xdr`].
    pub(crate) const FAILED_CODE: &str = "ledger.insufficient_balance";

    /// The submission ledger a decidable attempt's exposure records.
    pub(crate) const PROJECTED_LEDGER: u32 = 77;

    /// The base64 result of a failed transaction charging 100 stroops: an
    /// underfunded payment, then, for `claims > 0`, a deleted sell offer
    /// that crossed `claims` offers.
    pub(crate) fn failed_result_xdr(claims: usize) -> String {
        use stellar_xdr::{
            Asset, ClaimAtom, ClaimOfferAtomV0, Limits, ManageOfferSuccessResult,
            ManageOfferSuccessResultOffer, ManageSellOfferResult, OperationResult as OpResult,
            OperationResultTr, PaymentResult, TransactionResult, TransactionResultExt,
            TransactionResultResult, Uint256, WriteXdr as _,
        };
        let mut results = vec![OpResult::OpInner(OperationResultTr::Payment(
            PaymentResult::Underfunded,
        ))];
        if claims > 0 {
            let atom = ClaimAtom::V0(ClaimOfferAtomV0 {
                seller_ed25519: Uint256([7; 32]),
                offer_id: i64::MAX,
                asset_sold: Asset::Native,
                amount_sold: i64::MAX,
                asset_bought: Asset::Native,
                amount_bought: i64::MAX,
            });
            results.push(OpResult::OpInner(OperationResultTr::ManageSellOffer(
                ManageSellOfferResult::Success(ManageOfferSuccessResult {
                    offers_claimed: vec![atom; claims].try_into().unwrap(),
                    offer: ManageOfferSuccessResultOffer::Deleted,
                }),
            )));
        }
        TransactionResult {
            fee_charged: 100,
            result: TransactionResultResult::TxFailed(results.try_into().unwrap()),
            ext: TransactionResultExt::V0,
        }
        .to_xdr_base64(Limits::none())
        .unwrap()
    }

    /// The transition `checked` names for attempt `n`; a failure carries the
    /// typed result `result_xdr`.
    pub(crate) fn checked_transition(
        n: u8,
        checked: Checked,
        result_xdr: &str,
    ) -> DecidedTransition {
        match checked {
            Checked::Succeeded => DecidedTransition::Succeeded(agreed(n, "SUCCESS")),
            Checked::Failed => DecidedTransition::Failed {
                outcome: AgreedOutcome {
                    result_xdr: result_xdr.to_owned(),
                    ..agreed(n, "FAILED")
                },
                fee_charged: 100,
            },
            Checked::NotIncluded => DecidedTransition::NotIncluded(not_included_proof()),
        }
    }

    /// Commits `transition` on the unknown attempt with transaction hash
    /// `tx_hash`, through [`CheckedRecoveryDecision::new`] and the recorder.
    pub(crate) fn commit_on(
        fx: &mut Fx,
        tx_hash: [u8; 32],
        transition: DecidedTransition,
    ) -> CommitId {
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&tx_hash))
            .unwrap()
            .pop()
            .unwrap();
        fx.recorder()
            .commit_decision(&decide(&attempt, transition))
            .unwrap()
    }

    /// Commits `checked` on `order-{n}`'s first attempt under a policy
    /// authority; a failure carries the short typed result.
    pub(crate) fn commit_checked(
        fx: &mut Fx,
        n: u8,
        checked: Checked,
    ) -> (OperationHandle, CommitId) {
        let (handle, _) = decided_attempt(fx, n);
        let commit = commit_on(
            fx,
            [n ^ 0x80; 32],
            checked_transition(n, checked, &failed_result_xdr(0)),
        );
        (handle, commit)
    }

    /// [`commit_checked`] under an approval authority, with its nonce.
    pub(crate) fn commit_approved(
        fx: &mut Fx,
        n: u8,
        checked: Checked,
    ) -> (OperationHandle, CommitId, String) {
        commit_approved_in(fx, n, canonical(n), checked)
    }

    /// [`commit_approved`] of a record holding `slot`.
    pub(crate) fn commit_approved_in(
        fx: &mut Fx,
        n: u8,
        slot: IntentSlot,
        checked: Checked,
    ) -> (OperationHandle, CommitId, String) {
        let handle = fx.open_new(&request(&format!("order-{n}"), slot));
        let authority = fx.approve(handle.id());
        let MintAuthority::Approval { nonce, .. } = &authority else {
            panic!("an approval authority is required");
        };
        let nonce = nonce.clone();
        let binding = DomainBinding::Transaction {
            unsigned_envelope_sha256: [n; 32],
            tx_hash: [n ^ 0x80; 32],
            source: SOURCE.to_owned(),
            sequence: 100 + i64::from(n),
            max_time: None,
        };
        decidable_attempt(fx, &handle, n, binding, authority);
        let commit = commit_on(
            fx,
            [n ^ 0x80; 32],
            checked_transition(n, checked, &failed_result_xdr(0)),
        );
        (handle, commit, nonce)
    }

    /// Continues [`commit_approved`]'s operation of envelope `previous`, whose
    /// checked non-inclusion is projected, under the same approval `nonce`:
    /// the predecessor's authorization is consumed as its send consumed it,
    /// and attempt envelope `n` runs to the checked outcome `checked`, or
    /// stays `SentOutcomeUnknown` without one.
    pub(crate) fn approved_successor(
        fx: &mut Fx,
        handle: &OperationHandle,
        nonce: &str,
        previous: u8,
        n: u8,
        checked: Option<Checked>,
    ) -> Option<CommitId> {
        use crate::policy_state::ledger::{ConsumptionBinding, SubmissionBinding};
        let first = fx
            .record(handle.id())
            .current_attempt()
            .unwrap()
            .authorization_id;
        fx.rewrite(|wire| {
            wire.holds.retain(|hold| hold.authorization_id != first);
            let auth = wire
                .authorizations
                .iter_mut()
                .find(|auth| auth.id == first)
                .unwrap();
            auth.state = AuthorizationState::Used;
            auth.settled_ms = Some(T0);
            auth.disposition = Some(Disposition::Used);
            auth.consumption = Some(ConsumptionBinding::Transaction(SubmissionBinding {
                destinations: Default::default(),
                chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
                fee_bump: None,
                envelope_hash: Sha256::digest(envelope_text(previous)).into(),
                tx_hash: [previous ^ 0x80; 32],
                source: SOURCE.to_owned(),
                sequence: 100 + i64::from(previous),
                max_time: T0 / 1_000 + 60,
                pending_since_ms: T0,
                submission_ledger: 1,
                submission_anchor: None,
            }));
        });
        let authority = MintAuthority::Approval {
            nonce: nonce.to_owned(),
            expires_at_ms: T0 + APPROVAL_MS,
        };
        let binding = DomainBinding::Transaction {
            unsigned_envelope_sha256: [n; 32],
            tx_hash: [n ^ 0x80; 32],
            source: SOURCE.to_owned(),
            sequence: 100 + i64::from(n),
            max_time: None,
        };
        decidable_attempt(fx, handle, n, binding, authority);
        checked.map(|checked| {
            commit_on(
                fx,
                [n ^ 0x80; 32],
                checked_transition(n, checked, &failed_result_xdr(0)),
            )
        })
    }

    /// Expires the accounting of envelope `n`'s reservation past its
    /// horizon, projecting onto `receipts` when given, and returns the
    /// committed expiry's decision identifier.
    pub(crate) fn expire_reservation(
        fx: &mut Fx,
        n: u8,
        receipts: Option<&stellar_agent_core::profile::receipt::ReceiptStore>,
    ) -> String {
        let id = envelope_id(n);
        let max_time = T0 / 1_000 + 60;
        fx.rewrite(|wire| {
            for record in wire
                .entries
                .iter_mut()
                .flat_map(|bucket| &mut bucket.records)
                .filter(|record| record.id == id)
            {
                record.max_time = max_time;
            }
        });
        let after = max_time * 1_000 + 86_400_000 + 1;
        fx.clock.set(after);
        let hold = fx
            .store
            .pending_reservations(&fx.profile)
            .unwrap()
            .into_iter()
            .find(|hold| hold.id == id)
            .unwrap();
        assert!(
            fx.store
                .expire_accounting(&fx.profile, receipts, &hold, after)
                .unwrap()
                .is_some()
        );
        fx.store
            .accounting_expiry_for(&fx.profile, &id)
            .unwrap()
            .unwrap()
    }

    /// Brings `order-{n}`'s first attempt to an unknown outcome at
    /// `sequence`, without a decision.
    pub(crate) fn unknown_at(fx: &mut Fx, n: u8, sequence: i64) -> OperationHandle {
        let authority = fx.policy();
        decided_attempt_under(fx, n, authority, sequence).0
    }

    /// Opens `handle`'s successor attempt for envelope `m` at the
    /// predecessor's source and sequence `sequence`, under the policy, and
    /// brings it to an unknown outcome.
    pub(crate) fn successor_attempt(fx: &mut Fx, handle: &OperationHandle, m: u8, sequence: i64) {
        let binding = DomainBinding::Transaction {
            unsigned_envelope_sha256: [m; 32],
            tx_hash: [m ^ 0x80; 32],
            source: SOURCE.to_owned(),
            sequence,
            max_time: None,
        };
        let authority = fx.policy();
        decidable_attempt(fx, handle, m, binding, authority);
    }

    /// The refusal code of a policy successor attempt of `handle`.
    pub(crate) fn successor_refusal(fx: &mut Fx, handle: &OperationHandle) -> &'static str {
        let mint = fx.operation_mint_request(handle, tx(0x7e), fx.policy(), vec![]);
        fx.begin_mint(handle, &mint)
            .map_or_else(|error| code(&error), |_| "none")
    }

    /// Rewrites `store`'s committed window through the generation commit.
    #[cfg(feature = "mainnet-write")]
    fn rewrite_store(
        store: &PersistedWindowStore,
        profile: &Profile,
        change: impl FnOnce(&mut WireFile),
    ) {
        let lock = WindowStoreLock::acquire_for(store.path(), &profile.policy_window_state_key_id)
            .unwrap();
        let (key, _) = store.load_or_mint_key(profile).unwrap();
        let gen_entry = generation_entry_ref(profile);
        let original = store.read_verified(profile, &key, &gen_entry).unwrap();
        let mut next = original.clone();
        change(&mut next);
        store
            .commit_generation(&key, &gen_entry, original, next)
            .unwrap();
        drop(lock);
    }

    /// The attempt whose exposure names `tx_hash`.
    fn attempt_of(wire: &mut WireFile, tx_hash: [u8; 32]) -> &mut WireAttempt {
        section_mut(wire)
            .records
            .iter_mut()
            .flat_map(|record| &mut record.attempts)
            .find(|attempt| {
                matches!(
                    attempt.exposure.as_ref().map(|exposure| &exposure.identity),
                    Some(ExposureIdentity::Classic { tx_hash: stored, .. }) if *stored == tx_hash
                )
            })
            .unwrap()
    }

    /// Drops the reservation records of envelope `n`.
    fn drop_reservation(wire: &mut WireFile, n: u8) {
        let id = envelope_id(n);
        for bucket in &mut wire.entries {
            bucket.records.retain(|record| record.id != id);
        }
    }

    /// Drops the exposure's submission ledger and envelope `n`'s
    /// reservation records.
    fn drop_ledger(wire: &mut WireFile, n: u8) {
        attempt_of(wire, [n ^ 0x80; 32])
            .exposure
            .as_mut()
            .unwrap()
            .submission_ledger = None;
        drop_reservation(wire, n);
    }

    /// Commits `checked` on `order-{n}`, then removes the authenticated
    /// projection fact `field` in an authenticated successor. `source` drops
    /// the attempt's authorization with its holds and the reservation
    /// records. `submission_ledger` drops the exposure's ledger and the
    /// records. `failure_code` keeps an undecodable result. Verified
    /// inspection accepts the result.
    pub(crate) fn historical_without(
        fx: &mut Fx,
        n: u8,
        checked: Checked,
        field: &str,
    ) -> (OperationHandle, CommitId) {
        let (handle, _) = decided_attempt(fx, n);
        let result = if field == "failure_code" {
            "AAAB".to_owned()
        } else {
            failed_result_xdr(0)
        };
        let commit = commit_on(fx, [n ^ 0x80; 32], checked_transition(n, checked, &result));
        let tx_hash = [n ^ 0x80; 32];
        match field {
            "source" => fx.rewrite(|wire| {
                let auth = attempt_of(wire, tx_hash).authorization_id;
                wire.authorizations.retain(|record| record.id != auth);
                wire.holds.retain(|hold| hold.authorization_id != auth);
                drop_reservation(wire, n);
            }),
            "submission_ledger" => fx.rewrite(|wire| drop_ledger(wire, n)),
            "failure_code" => {}
            other => panic!("no historical fixture omits {other}"),
        }
        assert!(fx.store.read_for_inspection(&fx.profile).unwrap().is_some());
        (handle, commit)
    }

    /// Commits `checked` on `order-{n}` whose identity comes from the
    /// exposure alone: a zero-entry exposure carrying `source` and
    /// [`PROJECTED_LEDGER`], with no reservation records.
    pub(crate) fn zero_entry_committed(
        fx: &mut Fx,
        n: u8,
        checked: Checked,
    ) -> (OperationHandle, CommitId) {
        let (handle, commit) = commit_checked(fx, n, checked);
        fx.rewrite(|wire| {
            drop_reservation(wire, n);
            let exposure = attempt_of(wire, [n ^ 0x80; 32]).exposure.as_mut().unwrap();
            exposure.source = Some(SOURCE.to_owned());
            exposure.submission_ledger = Some(PROJECTED_LEDGER);
        });
        (handle, commit)
    }

    /// The ledger a [`consumed_zero_entry`] consumption records.
    pub(crate) const CONSUMED_LEDGER: u32 = 100;

    /// Brings `order-{n}`'s first attempt to an unknown outcome at sequence
    /// `100 + n` through the store's own zero-entry consumption, recorded at
    /// [`CONSUMED_LEDGER`], under an approval or a policy authority.
    ///
    /// The exposure follows through [`OperationRecorder::expose`], which
    /// stores no projection facts, so the window has the shape of a window
    /// without them. No reservation record names the envelope. Returns the
    /// handle and the approval nonce.
    pub(crate) fn consumed_zero_entry(
        fx: &mut Fx,
        n: u8,
        approval: bool,
    ) -> (OperationHandle, Option<String>) {
        consumed_zero_entry_to(fx, n, approval, Default::default())
    }

    fn consumed_zero_entry_to(
        fx: &mut Fx,
        n: u8,
        approval: bool,
        destinations: super::super::store::StoredDestinations,
    ) -> (OperationHandle, Option<String>) {
        use crate::mainnet::types::{AuditFacts, RecomputedFacts};
        use crate::policy_state::ledger::{ConsumeExpect, SubmissionBinding};
        const AUDIT: AuditFacts = AuditFacts {
            segment: [0; 32],
            log_path_digest: [5; 32],
            anchored_count: 0,
        };
        let sequence = 100 + i64::from(n);
        let handle = fx.open_new(&request(&format!("order-{n}"), canonical(n)));
        let binding = DomainBinding::Transaction {
            unsigned_envelope_sha256: [n; 32],
            tx_hash: [n ^ 0x80; 32],
            source: SOURCE.to_owned(),
            sequence,
            max_time: None,
        };
        let authority = if approval {
            fx.approve(handle.id())
        } else {
            fx.policy()
        };
        let nonce = match &authority {
            MintAuthority::Approval { nonce, .. } => Some(nonce.clone()),
            MintAuthority::Policy(_) => None,
        };
        let mint = fx.operation_mint_request(&handle, binding, authority, vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        let minted = started.minted.as_ref().unwrap();
        fx.claim(&mint, minted);
        let auth = fx.auth(minted.id);
        let envelope_sha256: [u8; 32] = Sha256::digest(envelope_text(n)).into();
        fx.store
            .consume_authorization(
                &fx.profile,
                minted.id,
                &ConsumeExpect::new(
                    auth.profile.clone(),
                    auth.chain,
                    auth.consumer,
                    auth.binding.clone(),
                    auth.policy_sequence,
                    auth.policy_digest,
                    mint.authority.clone(),
                    auth.reservation,
                    auth.bindings_digest,
                    AUDIT,
                    &RecomputedFacts {
                        content_digest: auth.content_digest,
                        entries_digest: auth.entries_digest,
                        audit: AUDIT,
                    },
                ),
                &ConsumptionBinding::Transaction(SubmissionBinding {
                    destinations,
                    chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
                    fee_bump: None,
                    envelope_hash: envelope_sha256,
                    tx_hash: [n ^ 0x80; 32],
                    source: SOURCE.to_owned(),
                    sequence,
                    max_time: T0 / 1_000 + 60,
                    pending_since_ms: T0,
                    submission_ledger: CONSUMED_LEDGER,
                    submission_anchor: None,
                }),
            )
            .unwrap();
        let exposure = ExposureIdentity::Classic {
            envelope_sha256,
            tx_hash: [n ^ 0x80; 32],
            sequence,
            max_time: T0 / 1_000 + 60,
            receipt: envelope_id(n),
        };
        fx.recorder()
            .expose(handle.id(), started.attempt_index, &exposure, Some(10))
            .unwrap();
        fx.recorder()
            .transition(
                handle.id(),
                Some(started.attempt_index),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        fx.recorder()
            .record_evidence(
                handle.id(),
                started.attempt_index,
                &EvidenceInput {
                    sequence_released: Some(SequenceReleaseInput {
                        primary_ledger: 90,
                        witness_ledger: 90,
                        min_close_time_ms: T0,
                    }),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        (handle, nonce)
    }

    /// The source and submission ledger the verified window's exposure of the
    /// attempt with transaction hash `tx_hash` stores.
    pub(crate) fn exposure_facts(
        store: &PersistedWindowStore,
        profile: &Profile,
        tx_hash: [u8; 32],
    ) -> (Option<String>, Option<u32>) {
        let mut wire = store.read_for_inspection(profile).unwrap().unwrap();
        let exposure = attempt_of(&mut wire, tx_hash).exposure.clone().unwrap();
        (exposure.source, exposure.submission_ledger)
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_mainnet_consumption_carries_destinations() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let destinations = crate::submit::destination_tests::destination_provenance();
        consumed_zero_entry_to(&mut fx, 1, false, (&destinations).into());
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[1 ^ 0x80; 32]))
            .unwrap()
            .remove(0);
        fx.recorder()
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
            ))
            .unwrap();
        let receipts = stellar_agent_core::profile::receipt::ReceiptStore::open_at(
            fx._dir.path(),
            "destinations",
        )
        .unwrap();
        for _ in 0..2 {
            let decision = OperationStatus::new(&fx.store, &fx.profile)
                .committed_decisions(None)
                .unwrap()
                .remove(0);
            let projection = decision.receipt_projection().unwrap();
            assert_eq!(projection.receipt.destinations, destinations);
            receipts.replace_checked(&projection).unwrap();
            assert_eq!(
                receipts.get(&envelope_id(1)).unwrap().unwrap().destinations,
                destinations
            );
        }
    }

    /// The submission ledger the verified window's consumption of the
    /// attempt with transaction hash `tx_hash` records.
    pub(crate) fn consumed_ledger(
        store: &PersistedWindowStore,
        profile: &Profile,
        tx_hash: [u8; 32],
    ) -> Option<u32> {
        let mut wire = store.read_for_inspection(profile).unwrap().unwrap();
        let id = attempt_of(&mut wire, tx_hash).authorization_id;
        wire.authorizations
            .iter()
            .find(|auth| auth.id == id)
            .and_then(|auth| match &auth.consumption {
                Some(ConsumptionBinding::Transaction(submission)) => {
                    Some(submission.submission_ledger)
                }
                _ => None,
            })
    }

    /// Removes the stored failure code of the attempt with transaction hash
    /// `tx_hash`, leaving an authenticated decision without a stored code.
    pub(crate) fn forget_failure_code(fx: &Fx, tx_hash: [u8; 32]) {
        fx.rewrite(|wire| {
            attempt_of(wire, tx_hash)
                .decision
                .as_mut()
                .unwrap()
                .failure_code = None;
        });
    }

    /// The retained result text and its truncation flag of the attempt with
    /// transaction hash `tx_hash`.
    pub(crate) fn retained_result(
        store: &PersistedWindowStore,
        profile: &Profile,
        tx_hash: [u8; 32],
    ) -> (String, bool, Option<String>) {
        let mut wire = store.read_for_inspection(profile).unwrap().unwrap();
        let attempt = attempt_of(&mut wire, tx_hash);
        let outcome = attempt.agreed_outcome.as_ref().unwrap();
        (
            outcome.result_xdr.text().to_owned(),
            outcome.result_xdr.truncated(),
            attempt.decision.as_ref().unwrap().failure_code.clone(),
        )
    }

    /// The accounting, release and expiry state of the verified window, and
    /// its generation.
    pub(crate) fn accounting_state(
        store: &PersistedWindowStore,
        profile: &Profile,
    ) -> (serde_json::Value, u64) {
        let wire = store.read_for_inspection(profile).unwrap().unwrap();
        let releases: Vec<_> = wire
            .authorizations
            .iter()
            .map(|auth| (auth.id, auth.native_release, auth.state))
            .collect();
        (
            serde_json::json!({
                "entries": serde_json::to_value(&wire.entries).unwrap(),
                "releases": serde_json::to_value(&releases).unwrap(),
                "expiries": serde_json::to_value(&wire.accounting_expiries).unwrap(),
            }),
            wire.generation,
        )
    }

    /// The exposure keys the window file stores for the attempt with
    /// transaction hash `tx_hash`.
    pub(crate) fn exposure_keys(store: &PersistedWindowStore, tx_hash: [u8; 32]) -> Vec<String> {
        let bytes = fs::read(store.path()).unwrap();
        let wire: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
        let hex = stellar_agent_core::hex::encode(&tx_hash);
        let attempt = wire["operations"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|record| record["attempts"].as_array().unwrap())
            .find(|attempt| attempt["exposure"]["identity"]["classic"]["tx_hash"] == hex.as_str())
            .unwrap();
        let mut keys: Vec<String> = attempt["exposure"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    }

    /// Replaces the authority of the attempt with transaction hash
    /// `tx_hash` with a policy authority in an authenticated successor.
    #[cfg(feature = "mainnet-write")]
    pub(crate) fn policy_authority(
        store: &PersistedWindowStore,
        profile: &Profile,
        tx_hash: [u8; 32],
    ) {
        rewrite_store(store, profile, |wire| {
            attempt_of(wire, tx_hash).authority = OperationAuthority::Policy {
                policy_digest: [7; 32],
                rule_index: 0,
            };
        });
    }

    /// A successor needs a checked non-inclusion with its projection
    /// marker, live authority and the predecessor's policy. A premature,
    /// unprojected, confirmed-failure or changed-policy successor refuses.
    /// The projected one starts the next attempt.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_retry_permission_requires_evidenced_non_inclusion_and_live_authority() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let mut fx = Fx::new();
        let (premature, _) = decided_attempt(&mut fx, 1);
        let mint = fx.operation_mint_request(&premature, tx(11), fx.policy(), vec![]);
        assert!(fx.begin_mint(&premature, &mint).is_err());

        let (failed, _) = decided_attempt(&mut fx, 2);
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[2 ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap();
        fx.recorder()
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::Failed {
                    outcome: agreed(2, "FAILED"),
                    fee_charged: 100,
                },
            ))
            .unwrap();
        let mint = fx.operation_mint_request(&failed, tx(12), fx.policy(), vec![]);
        assert!(fx.begin_mint(&failed, &mint).is_err());

        let (handle, commit) = checked_not_included(&mut fx, 3);
        let before = fs::read(fx.store.path()).unwrap();
        assert_eq!(
            progress::progress(&fx, 3).retry_refusal.as_deref(),
            Some("recovery.retry_refused")
        );
        let mint = fx.operation_mint_request(&handle, tx(13), fx.policy(), vec![]);
        let refused = fx.begin_mint(&handle, &mint).unwrap_err();
        assert_eq!(code(&refused), "recovery.retry_refused");
        assert_eq!(fs::read(fx.store.path()).unwrap(), before);
        fx.recorder()
            .acknowledge_projection(handle.id(), 1, commit)
            .unwrap();
        // Each changed policy is pinned first, so the mint's own prechecks
        // pass and the successor's policy check alone refuses.
        let repin = |fx: &Fx, sequence: i64, digest: [u8; 32]| {
            let lock = WindowStoreLock::acquire_for(
                fx.store.path(),
                &fx.profile.policy_window_state_key_id,
            )
            .unwrap();
            pin::write_for_test(
                &lock,
                &PinScope::for_profile(fx.store.path(), &fx.profile),
                &Pin::new(sequence, digest, owner_of(11)).unwrap(),
            )
            .unwrap();
        };
        for (sequence, digest) in [(7, [8; 32]), (8, [7; 32])] {
            repin(&fx, sequence, digest);
            let mut changed = fx.operation_mint_request(&handle, tx(13), fx.policy(), vec![]);
            changed.policy_sequence = sequence;
            changed.policy_digest = digest;
            if let MintAuthority::Policy(binding) = &mut changed.authority {
                binding.policy_sequence = sequence;
                binding.policy_digest = digest;
            }
            let error = fx.begin_mint(&handle, &changed).unwrap_err();
            assert!(
                matches!(&error, WindowStoreError::UnexpectedState { detail }
                    if detail.contains("another policy")),
                "{sequence}: {error:?}"
            );
        }
        repin(&fx, 7, [7; 32]);
        assert!(progress::progress(&fx, 3).retry_eligible);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        assert_eq!(started.attempt_index, 2);
        assert_eq!(fx.record(handle.id()).state, OperationState::Sending);
        let open = fx.operation_mint_request(&handle, tx(14), fx.policy(), vec![]);
        assert_eq!(
            code(&fx.begin_mint(&handle, &open).unwrap_err()),
            "operation.attempt_open"
        );
    }

    /// A linked successor authorization under another policy digest or
    /// sequence refuses as a minted one does; one under the predecessor's
    /// policy starts the next attempt.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_linked_successor_requires_the_predecessor_policy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let repin = |fx: &Fx, sequence: i64, digest: [u8; 32]| {
            let lock = WindowStoreLock::acquire_for(
                fx.store.path(),
                &fx.profile.policy_window_state_key_id,
            )
            .unwrap();
            pin::write_for_test(
                &lock,
                &PinScope::for_profile(fx.store.path(), &fx.profile),
                &Pin::new(sequence, digest, owner_of(11)).unwrap(),
            )
            .unwrap();
        };
        let linked_begin = |fx: &mut Fx, handle: &OperationHandle| {
            fx.recorder().begin_attempt(
                handle,
                &AttemptRequest {
                    envelope: Some(AttemptEnvelope {
                        xdr: "AAAAENVELOPE".to_owned(),
                        unsigned_envelope_sha256: handle
                            .unsigned_envelope_sha256()
                            .unwrap_or([0xee; 32]),
                    }),
                    authorization: AttemptAuthorization::Linked,
                    send_by_ms: u64::MAX,
                },
            )
        };
        for (n, sequence, digest) in [(1_u8, 7, [8; 32]), (2, 8, [7; 32])] {
            let mut fx = Fx::new();
            let (handle, commit) = checked_not_included_in(&mut fx, n, linkable(n));
            fx.recorder()
                .acknowledge_projection(handle.id(), 1, commit)
                .unwrap();
            repin(&fx, sequence, digest);
            let mut linked = fx.operation_mint_request(&handle, tx(n + 20), fx.policy(), vec![]);
            linked.policy_sequence = sequence;
            linked.policy_digest = digest;
            if let MintAuthority::Policy(binding) = &mut linked.authority {
                binding.policy_sequence = sequence;
                binding.policy_digest = digest;
            }
            linked.operation = Some(OperationLink {
                operation_id: handle.id(),
                attempt_index: 2,
            });
            fx.store.mint_authorization(&fx.profile, &linked).unwrap();
            let before = fs::read(fx.store.path()).unwrap();
            let error = linked_begin(&mut fx, &handle).unwrap_err();
            assert!(
                matches!(&error, WindowStoreError::UnexpectedState { detail }
                    if detail.contains("another policy")),
                "{sequence}: {error:?}"
            );
            assert_eq!(fs::read(fx.store.path()).unwrap(), before);
        }

        let mut fx = Fx::new();
        let (handle, commit) = checked_not_included_in(&mut fx, 3, linkable(3));
        fx.recorder()
            .acknowledge_projection(handle.id(), 1, commit)
            .unwrap();
        let mut linked = fx.operation_mint_request(&handle, tx(23), fx.policy(), vec![]);
        linked.operation = Some(OperationLink {
            operation_id: handle.id(),
            attempt_index: 2,
        });
        fx.store.mint_authorization(&fx.profile, &linked).unwrap();
        assert_eq!(linked_begin(&mut fx, &handle).unwrap().attempt_index, 2);
    }

    /// Pins `sequence` and `digest` as another writer does, under its own
    /// acquisition of the window-state lock.
    fn repin_policy(fx: &Fx, sequence: i64, digest: [u8; 32]) {
        let lock =
            WindowStoreLock::acquire_for(fx.store.path(), &fx.profile.policy_window_state_key_id)
                .unwrap();
        pin::write_for_test(
            &lock,
            &PinScope::for_profile(fx.store.path(), &fx.profile),
            &Pin::new(sequence, digest, owner_of(11)).unwrap(),
        )
        .unwrap();
    }

    /// Opens the next attempt of `handle` under its linked authorization.
    fn begin_linked(
        fx: &mut Fx,
        handle: &OperationHandle,
    ) -> Result<AttemptStarted, WindowStoreError> {
        fx.recorder().begin_attempt(
            handle,
            &AttemptRequest {
                envelope: Some(AttemptEnvelope {
                    xdr: "AAAAENVELOPE".to_owned(),
                    unsigned_envelope_sha256: handle
                        .unsigned_envelope_sha256()
                        .unwrap_or([0xee; 32]),
                }),
                authorization: AttemptAuthorization::Linked,
                send_by_ms: u64::MAX,
            },
        )
    }

    /// Links a minted authorization of `authority` to attempt 2 of `handle`.
    fn link_next(
        fx: &Fx,
        handle: &OperationHandle,
        n: u8,
        authority: MintAuthority,
    ) -> MintedRecord {
        let mut linked = fx.operation_mint_request(handle, tx(n), authority, vec![]);
        linked.operation = Some(OperationLink {
            operation_id: handle.id(),
            attempt_index: 2,
        });
        fx.store.mint_authorization(&fx.profile, &linked).unwrap()
    }

    /// [`projected_not_included`] of an approved operation: the durable
    /// record opens while the operation is prepared, and the first attempt
    /// runs under the policy. Returns the handle and the approval authority.
    fn approved_not_included(fx: &mut Fx, n: u8) -> (OperationHandle, MintAuthority) {
        approved_not_included_in(fx, n, canonical(n))
    }

    /// [`approved_not_included`] of a record holding `slot`.
    fn approved_not_included_in(
        fx: &mut Fx,
        n: u8,
        slot: IntentSlot,
    ) -> (OperationHandle, MintAuthority) {
        let handle = fx.open_new(&request(&format!("order-{n}"), slot));
        let approval = fx.approve(handle.id());
        let binding = DomainBinding::Transaction {
            unsigned_envelope_sha256: [n; 32],
            tx_hash: [n ^ 0x80; 32],
            source: SOURCE.to_owned(),
            sequence: 100 + i64::from(n),
            max_time: None,
        };
        let policy = fx.policy();
        decidable_attempt(fx, &handle, n, binding, policy);
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[n ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap();
        let commit = fx
            .recorder()
            .commit_decision(&decide(
                &attempt,
                DecidedTransition::NotIncluded(not_included_proof()),
            ))
            .unwrap();
        fx.recorder()
            .acknowledge_projection(handle.id(), 1, commit)
            .unwrap();
        (handle, approval)
    }

    /// A checked, projected classic non-inclusion of `order-{n}`.
    fn projected_not_included(fx: &mut Fx, n: u8) -> OperationHandle {
        projected_not_included_in(fx, n, canonical(n))
    }

    /// [`projected_not_included`] of a record holding `slot`.
    pub(crate) fn projected_not_included_in(
        fx: &mut Fx,
        n: u8,
        slot: IntentSlot,
    ) -> OperationHandle {
        let (handle, commit) = checked_not_included_in(fx, n, slot);
        fx.recorder()
            .acknowledge_projection(handle.id(), 1, commit)
            .unwrap();
        handle
    }

    /// A reader-accepted classic `NotIncluded` record without a current
    /// attempt, or whose current attempt holds no non-inclusion proof,
    /// refuses a policy successor as `recovery.retry_refused`, repeatedly
    /// and without a write. The attempt cap, the execution expiry and an
    /// open attempt keep their codes.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn successor_without_attempt_or_proof_refuses_retry() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        type Strip = fn(&mut WireOperation);
        let strips: [(&str, Strip); 2] = [
            ("no current attempt", |record| record.attempts.clear()),
            ("no non-inclusion proof", |record| {
                let attempt = record.attempts.last_mut().unwrap();
                attempt.not_included = None;
                attempt.decision = None;
            }),
        ];
        for (n, (case, strip)) in (1_u8..).zip(strips) {
            let mut fx = Fx::new();
            let handle = projected_not_included(&mut fx, n);
            let id = handle.id();
            let edit = |fx: &Fx, change: &dyn Fn(&mut WireOperation)| {
                fx.rewrite(|wire| {
                    change(
                        section_mut(wire)
                            .records
                            .iter_mut()
                            .find(|record| record.id == id)
                            .unwrap(),
                    );
                });
            };
            edit(&fx, &|record| strip(record));
            assert_eq!(fx.record(id).state, OperationState::NotIncluded, "{case}");
            let before = fs::read(fx.store.path()).unwrap();
            let generation = fx.generation();
            for _ in 0..2 {
                assert_eq!(
                    successor_refusal(&mut fx, &handle),
                    "recovery.retry_refused",
                    "{case}"
                );
            }
            assert_eq!(fs::read(fx.store.path()).unwrap(), before, "{case}");
            assert_eq!(fx.generation(), generation, "{case}");

            if !fx.record(id).attempts.is_empty() {
                // Eight attempts without proof meet the cap first.
                edit(&fx, &|record| {
                    let first = record.attempts[0].clone();
                    for index in 2..=8 {
                        record.attempts.push(WireAttempt {
                            index,
                            evidence: Vec::new(),
                            exposure: None,
                            ..first.clone()
                        });
                    }
                });
                assert_eq!(
                    successor_refusal(&mut fx, &handle),
                    "operation.attempt_limit",
                    "{case}"
                );
                edit(&fx, &|record| record.attempts.truncate(1));
            }

            // A passed execution end refuses before the proof check.
            let now = fx.now();
            edit(&fx, &|record| record.execution_expires_at_ms = Some(now));
            let mint = fx.operation_mint_request(&handle, tx(0x7e), fx.policy(), vec![]);
            let expired = fx.begin_mint(&handle, &mint).unwrap_err();
            assert!(
                matches!(
                    expired,
                    WindowStoreError::AuthorizationRefused {
                        precondition: MainnetPrecondition::Expired
                    }
                ),
                "{case}: {expired:?}"
            );
            assert_eq!(
                crate::operation_entry::operation_refusal(expired).code(),
                "network.mainnet_authorization_refused",
                "{case}"
            );
        }

        let mut fx = Fx::new();
        let handle = projected_not_included(&mut fx, 3);
        assert_eq!(successor_refusal(&mut fx, &handle), "none");
        assert_eq!(
            successor_refusal(&mut fx, &handle),
            "operation.attempt_open"
        );
    }

    /// A policy authorization linked to attempt 2 under the predecessor's
    /// policy refuses as `policy_pin_mismatch` after another writer changed
    /// the pin. The refusal repeats, writes nothing, keeps the
    /// authorization, and leaves nothing to repair after a restart; with
    /// the pin unchanged the same admission starts attempt 2.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn linked_successor_refuses_a_changed_policy_pin() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let pin_refused = |error: WindowStoreError| {
            let WindowStoreError::AuthorizationRefused { precondition } = error else {
                panic!("expected an authorization refusal, got {error:?}");
            };
            assert_eq!(precondition.label(), "policy_pin_mismatch");
            assert_eq!(
                crate::operation_entry::operation_refusal(error).code(),
                "network.mainnet_authorization_refused"
            );
        };
        let mut fx = Fx::new();
        let handle = projected_not_included_in(&mut fx, 1, linkable(1));
        let minted = link_next(&fx, &handle, 21, fx.policy());
        repin_policy(&fx, 8, [8; 32]);
        assert!(
            progress::progress(&fx, 1).retry_eligible,
            "the prospective pin remains an admission check"
        );
        let before = fs::read(fx.store.path()).unwrap();
        let generation = fx.generation();
        let attempts = serde_json::to_vec(&fx.record(handle.id()).attempts).unwrap();
        let authorization = fx.auth(minted.id);
        for _ in 0..2 {
            pin_refused(begin_linked(&mut fx, &handle).unwrap_err());
            assert_eq!(fs::read(fx.store.path()).unwrap(), before);
            assert_eq!(fx.generation(), generation);
            assert_eq!(
                serde_json::to_vec(&fx.record(handle.id()).attempts).unwrap(),
                attempts
            );
            assert_eq!(fx.auth(minted.id), authorization);
        }
        // The mint path refuses the same pin in its prechecks.
        let mint = fx.operation_mint_request(&handle, tx(22), fx.policy(), vec![]);
        pin_refused(fx.begin_mint(&handle, &mint).unwrap_err());
        assert_eq!(fs::read(fx.store.path()).unwrap(), before);

        // A fresh store at the same path reads the refused state unchanged.
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
        let wire = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
        assert_eq!(wire.generation, generation);
        let record = records(&wire)
            .iter()
            .find(|record| record.id == handle.id())
            .unwrap();
        assert_eq!(record.state, OperationState::NotIncluded);
        assert_eq!(serde_json::to_vec(&record.attempts).unwrap(), attempts);

        let mut fx = Fx::new();
        let handle = projected_not_included_in(&mut fx, 2, linkable(2));
        let minted = link_next(&fx, &handle, 23, fx.policy());
        let started = begin_linked(&mut fx, &handle).unwrap();
        assert_eq!(started.attempt_index, 2);
        let record = fx.record(handle.id());
        assert_eq!(record.state, OperationState::Sending);
        assert_eq!(record.attempts[1].authorization_id, minted.id);
    }

    /// A canonical successor under a fresh approval authorization admits,
    /// minted in the admission, while the pin names its policy; a public
    /// mint linked to it before the admission refuses.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn approval_successor_admits_under_an_unchanged_pin() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let mut fx = Fx::with_approvals();
        let (handle, approval) = approved_not_included(&mut fx, 1);
        let mint = fx.operation_mint_request(&handle, tx(21), approval.clone(), vec![]);
        assert_eq!(fx.begin_mint(&handle, &mint).unwrap().attempt_index, 2);
        assert_eq!(fx.record(handle.id()).state, OperationState::Sending);
        // A public mint of other content under the same nonce, naming the
        // canonical operation as its approval identity, refuses after the
        // record check and before the retained authorization's nonce
        // decides: only the begin mints for that operation.
        let mut reuse = fx.mint_request(tx(23), approval, vec![]);
        reuse.approval_operation = Some(handle.id());
        let before = file_bytes(&fx);
        assert!(matches!(
            fx.store.mint_authorization(&fx.profile, &reuse),
            Err(WindowStoreError::AuthorizationRefused {
                precondition: MainnetPrecondition::IntentMismatch
            })
        ));
        assert_eq!(file_bytes(&fx), before);

        // A canonical successor is minted only inside its begin: a public
        // mint linked before it refuses and writes nothing.
        let mut fx = Fx::with_approvals();
        let (handle, approval) = approved_not_included(&mut fx, 2);
        let mut linked = fx.operation_mint_request(&handle, tx(22), approval, vec![]);
        linked.operation = Some(OperationLink {
            operation_id: handle.id(),
            attempt_index: 2,
        });
        let before = file_bytes(&fx);
        assert!(matches!(
            fx.store.mint_authorization(&fx.profile, &linked),
            Err(WindowStoreError::AuthorizationRefused {
                precondition: MainnetPrecondition::IntentMismatch
            })
        ));
        assert_eq!(file_bytes(&fx), before);
    }

    /// The nonce of an approval authority.
    fn approval_nonce(authority: &MintAuthority) -> String {
        let MintAuthority::Approval { nonce, .. } = authority else {
            panic!("an approval authority is required");
        };
        nonce.clone()
    }

    /// The disposition of `nonce`'s durable record in `store`.
    fn approval_disposition(
        store: &PersistedWindowStore,
        profile: &Profile,
        nonce: &str,
    ) -> stellar_agent_core::approval::witness::ApprovalDisposition {
        crate::policy_state::ApprovalStatus::new(store, profile)
            .facts_by_nonce(nonce)
            .unwrap()
            .unwrap()
            .record()
            .disposition
    }

    /// A canonical operation's authorization is minted only inside its
    /// attempt's begin: the public mint refuses a linked request with and
    /// without the intent digest and an unlinked one naming the operation as
    /// its approval operation, and writes nothing; the begin commits the mint, the
    /// approval's consumption and the `Sending` attempt in one generation. A
    /// crash after the prepared image leaves none of them after a restart;
    /// a crash after the counter leaves all three.
    #[test]
    #[serial]
    fn canonical_begin_mints_consumes_and_opens_once() {
        use super::super::store::{
            COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault,
        };
        use stellar_agent_core::approval::witness::ApprovalDisposition;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for (seam, durable) in [
            (None, true),
            (Some(COMMIT_FAULT_AFTER_PREPARED), false),
            (Some(COMMIT_FAULT_AFTER_COUNTER), true),
        ] {
            let mut fx = Fx::with_approvals();
            let handle = fx.open_new(&request("order-1", canonical(1)));
            let approval = fx.approve(handle.id());
            let nonce = approval_nonce(&approval);
            let mint = fx.operation_mint_request(&handle, tx(1), approval, vec![]);
            let mut without_digest = mint.clone();
            without_digest.intent_digest = None;
            // An unlinked request naming the operation through its approval
            // identity.
            let mut unlinked = without_digest.clone();
            unlinked.operation = None;
            unlinked.predecessor = None;
            unlinked.approval_operation = Some(handle.id());
            let before = file_bytes(&fx);
            for (case, raw) in [
                ("linked", &mint),
                ("linked without digest", &without_digest),
                ("approval operation", &unlinked),
            ] {
                assert!(
                    matches!(
                        fx.store.mint_authorization(&fx.profile, raw),
                        Err(WindowStoreError::AuthorizationRefused {
                            precondition: MainnetPrecondition::IntentMismatch
                        })
                    ),
                    "a public canonical mint refuses: {case}"
                );
                assert_eq!(file_bytes(&fx), before, "{case}");
            }
            let armed = seam.map(arm_accounting_fault);
            let started = fx.begin_mint(&handle, &mint);
            drop(armed);
            assert_eq!(started.is_ok(), seam.is_none(), "seam {seam:?}");
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
            let wire = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
            let record = records(&wire)
                .iter()
                .find(|record| record.id == handle.id())
                .unwrap();
            let minted: Vec<_> = wire
                .authorizations
                .iter()
                .filter(|auth| auth.approval_nonce.as_deref() == Some(nonce.as_str()))
                .collect();
            let disposition = approval_disposition(&reopened, &fx.profile, &nonce);
            if durable {
                assert_eq!(record.state, OperationState::Sending, "seam {seam:?}");
                assert_eq!(minted.len(), 1, "seam {seam:?}");
                assert_eq!(record.attempts.len(), 1, "seam {seam:?}");
                assert_eq!(record.attempts[0].authorization_id, minted[0].id);
                assert_eq!(disposition, ApprovalDisposition::Consumed);
            } else {
                assert!(record.attempts.is_empty(), "seam {seam:?}");
                assert!(minted.is_empty(), "seam {seam:?}");
                assert_eq!(disposition, ApprovalDisposition::Pending);
            }
        }
    }

    /// A successor attempt reuses its canonical operation's approval nonce
    /// after each predecessor's checked, projected non-inclusion: three
    /// attempts under one nonce, with the first consumption time kept. An
    /// unprojected predecessor refuses `recovery.retry_refused`; a claimed
    /// holder, an older attempt without its projection and a holder that is
    /// no attempt's authorization refuse `approval_nonce_reused`. A refusal
    /// writes nothing.
    #[test]
    #[serial]
    fn same_nonce_successor_requires_complete_lineage() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut fx = Fx::with_approvals();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let approval = fx.approve(handle.id());
        let nonce = approval_nonce(&approval);
        assert_eq!(
            fx.not_included_attempt_under(&handle, 1, approval.clone()),
            1
        );
        let consumed_at = fx.wire().approvals.unwrap().records[0].consumed_at_ms;
        assert!(consumed_at.is_some());
        assert_eq!(
            fx.not_included_attempt_under(&handle, 2, approval.clone()),
            2
        );
        let mint = fx.operation_mint_request(&handle, tx(3), approval.clone(), vec![]);
        assert_eq!(fx.begin_mint(&handle, &mint).unwrap().attempt_index, 3);
        // A second process begins from the same non-inclusion under the same
        // nonce after the first one's begin committed.
        let mut racing = mint.clone();
        racing.binding = tx(4);
        let before = file_bytes(&fx);
        let refused = fx.begin_mint(&handle, &racing).unwrap_err();
        assert_eq!(refused.submission_code(), "operation.attempt_open");
        assert_eq!(file_bytes(&fx), before);
        let wire = fx.wire();
        let record = records(&wire)
            .iter()
            .find(|record| record.id == handle.id())
            .unwrap();
        assert_eq!(record.state, OperationState::Sending);
        assert_eq!(
            wire.authorizations
                .iter()
                .filter(|auth| auth.approval_nonce.as_deref() == Some(nonce.as_str()))
                .count(),
            3
        );
        assert_eq!(
            wire.approvals.unwrap().records[0].consumed_at_ms,
            consumed_at
        );

        for case in ["unprojected", "claimed", "older-unprojected", "foreign"] {
            let mut fx = Fx::with_approvals();
            let handle = fx.open_new(&request("order-1", canonical(1)));
            let approval = fx.approve(handle.id());
            fx.not_included_attempt_under(&handle, 1, approval.clone());
            fx.not_included_attempt_under(&handle, 2, approval.clone());
            let first = fx.record(handle.id()).attempts[0].authorization_id;
            fx.rewrite(|wire| {
                let index = section_mut(wire)
                    .records
                    .iter()
                    .position(|record| record.id == handle.id())
                    .unwrap();
                let attempts = &mut section_mut(wire).records[index].attempts;
                match case {
                    "unprojected" => attempts[1].decision.as_mut().unwrap().projected = false,
                    "older-unprojected" => {
                        attempts[0].decision.as_mut().unwrap().projected = false;
                    }
                    "claimed" => {
                        let auth = wire
                            .authorizations
                            .iter_mut()
                            .find(|auth| auth.id == first)
                            .unwrap();
                        // An exposed attempt whose authorization was never
                        // consumed, as after a crash before the send.
                        auth.state = AuthorizationState::Claimed;
                        auth.disposition = None;
                        auth.consumption = None;
                        auth.settled_ms = None;
                    }
                    _ => {
                        let mut holder = wire
                            .authorizations
                            .iter()
                            .find(|auth| auth.id == first)
                            .unwrap()
                            .clone();
                        holder.id = AuthorizationId::from_bytes([0x3c; 32]);
                        holder.operation = None;
                        holder.binding = tx(0x3c);
                        holder.content_digest = holder.binding.content_digest();
                        wire.authorizations.push(holder);
                    }
                }
            });
            let before = file_bytes(&fx);
            let mint = fx.operation_mint_request(&handle, tx(3), approval, vec![]);
            let refused = match fx.begin_mint(&handle, &mint) {
                Ok(started) => panic!("{case}: the successor was admitted: {started:?}"),
                Err(refused) => refused,
            };
            if case == "unprojected" {
                assert!(
                    matches!(refused, WindowStoreError::RetryRefused),
                    "{case}: {refused:?}"
                );
            } else {
                assert!(
                    matches!(
                        refused,
                        WindowStoreError::AuthorizationRefused {
                            precondition: MainnetPrecondition::ApprovalNonceReused
                        }
                    ),
                    "{case}: {refused:?}"
                );
            }
            assert_eq!(file_bytes(&fx), before, "{case}");
        }
    }

    /// Eight attempts of one canonical operation run under one approval
    /// nonce; the ninth refuses `operation.attempt_limit` and writes nothing.
    #[test]
    #[serial]
    fn same_nonce_successor_stops_at_attempt_limit() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut fx = Fx::with_approvals();
        let handle = fx.open_new(&request("order-1", canonical(1)));
        let approval = fx.approve(handle.id());
        for n in 1..=8_u8 {
            assert_eq!(
                fx.not_included_attempt_under(&handle, n, approval.clone()),
                u32::from(n)
            );
        }
        let before = file_bytes(&fx);
        let mint = fx.operation_mint_request(&handle, tx(9), approval, vec![]);
        let refused = fx.begin_mint(&handle, &mint).unwrap_err();
        assert!(
            matches!(refused, WindowStoreError::AttemptLimit),
            "{refused:?}"
        );
        assert_eq!(refused.submission_code(), "operation.attempt_limit");
        assert_eq!(file_bytes(&fx), before);
    }

    /// The successor's `not_included -> sending` row names the permitting
    /// decision's evidence and ledgers once; a racing second begin refuses
    /// and writes no second row.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_retry_audit_row_from_begin_attempt() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let (handle, commit) = checked_not_included(&mut fx, 1);
        fx.recorder()
            .acknowledge_projection(handle.id(), 1, commit)
            .unwrap();
        let rows_before = fx.sink.entries.len();
        let mint = fx.operation_mint_request(&handle, tx(21), fx.policy(), vec![]);
        fx.begin_mint(&handle, &mint).unwrap();
        let racing = fx.operation_mint_request(&handle, tx(22), fx.policy(), vec![]);
        assert!(fx.begin_mint(&handle, &racing).is_err());
        let permissions: Vec<_> = fx.sink.entries[rows_before..]
            .iter()
            .filter_map(|entry| match &entry.event_kind {
                EventKind::OperationTransition {
                    from_state,
                    step,
                    evidence_digest,
                    primary_ledger,
                    witness_ledger,
                    ..
                } if from_state.as_deref() == Some("not_included") && step == "sending" => {
                    Some((evidence_digest.clone(), *primary_ledger, *witness_ledger))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            permissions,
            vec![(Some("d1".repeat(32)), Some(130), Some(131))]
        );
        assert_eq!(fx.record(handle.id()).attempts.len(), 2);
    }

    /// An x402 operation `order-x{n}` exposed with entries expiring after
    /// ledger 500 and moved to `to`, without window entries.
    pub(crate) fn x402_exposed(fx: &mut Fx, n: u8, to: OperationState) -> OperationHandle {
        let handle = fx.open_new(&request(&format!("order-x{n}"), x402([n; 32])));
        let mint = fx.operation_mint_request(&handle, soroban(n), fx.fresh_policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.recorder()
            .expose(
                handle.id(),
                1,
                &ExposureIdentity::X402 {
                    authorization_id: started.authorization_id,
                    auth_entry_sha256: [n; 32],
                    signature_expiration_ledger: 500,
                },
                Some(400),
            )
            .unwrap();
        fx.recorder()
            .transition(handle.id(), Some(1), to, &TransitionEvidence::default())
            .unwrap();
        handle
    }

    /// A classic operation exposed with `max_time` and moved from its
    /// unknown outcome to `Expired`.
    pub(crate) fn terminal_classic(fx: &mut Fx, n: u8, max_time: u64) -> OperationHandle {
        let handle = unknown_with(fx, n, max_time, vec![]);
        rewrite_expired_without_release(fx, handle.id(), fx.now());
        handle
    }

    /// The operation and kind of every obligation at `observation`, sorted.
    fn obligations_at(
        fx: &Fx,
        observation: WindowObservation,
    ) -> Vec<(OperationId, ObligationKind)> {
        let mut found: Vec<_> = OperationStatus::new(&fx.store, &fx.profile)
            .release_obligations(Some(observation))
            .unwrap()
            .into_iter()
            .map(|obligation| (obligation.operation_id, obligation.kind))
            .collect();
        found.sort_by_key(|(id, _)| id.to_hex());
        found
    }

    fn release_row(fx: &Fx, handle: &OperationHandle) -> Option<ReleaseRow> {
        let auth_id = fx.record(handle.id()).attempts[0].authorization_id;
        fx.auth(auth_id).native_release
    }

    /// Each obligation's release crosses the generation commit as one unit.
    /// A crash after the prepared file reopens the complete old state. A
    /// crash after the counter reopens the complete new state: the release
    /// row and, for live x402, the `Expired` state together.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_obligation_release_crosses_the_commit_point_as_one_unit() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::store::{
            COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault,
        };
        let observation = WindowObservation {
            ledger: 501,
            close_time_floor_ms: (T0 / 1_000 + 10) * 1_000 + 1,
            observed_at_ms: T0,
        };
        type Build = fn(&mut Fx) -> (OperationHandle, OperationState, bool);
        let proofs: [(&str, Build); 4] = [
            ("live x402", |fx| {
                (
                    x402_exposed(fx, 1, OperationState::SentOutcomeUnknown),
                    OperationState::Expired,
                    false,
                )
            }),
            ("terminal x402", |fx| {
                (
                    x402_exposed(fx, 2, OperationState::PayloadReleased),
                    OperationState::PayloadReleased,
                    false,
                )
            }),
            ("timed classic", |fx| {
                (
                    terminal_classic(fx, 3, T0 / 1_000 + 10),
                    OperationState::Expired,
                    false,
                )
            }),
            ("untimed classic", |fx| {
                (terminal_classic(fx, 4, 0), OperationState::Expired, true)
            }),
        ];
        for (label, build) in proofs {
            for seam in [COMMIT_FAULT_AFTER_PREPARED, COMMIT_FAULT_AFTER_COUNTER] {
                let mut fx = Fx::new();
                let (handle, released_state, ack) = build(&mut fx);
                let before = fx.record(handle.id()).state;
                let armed = arm_accounting_fault(seam);
                let result = fx
                    .recorder()
                    .release_obligation(handle.id(), 1, observation, ack);
                drop(armed);
                assert!(result.is_err(), "{label} at seam {seam}");
                let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
                let wire = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
                let record = records(&wire).iter().find(|r| r.id == handle.id()).unwrap();
                let auth_id = record.attempts[0].authorization_id;
                let row = wire
                    .authorizations
                    .iter()
                    .find(|auth| auth.id == auth_id)
                    .unwrap()
                    .native_release;
                if seam == COMMIT_FAULT_AFTER_PREPARED {
                    assert_eq!(
                        (record.state, row),
                        (before, None),
                        "{label}: the complete old state"
                    );
                } else {
                    assert_eq!(record.state, released_state, "{label}: the new state");
                    let row = row.unwrap_or_else(|| panic!("{label}: the release row"));
                    assert_eq!(row.class, ReleaseClass::Unknown, "{label}");
                    if released_state != before {
                        assert_eq!(record.last_commit_id, Some(row.commit_id), "{label}");
                    }
                }
            }
        }
    }

    /// Obligations are enumerated from the verified window only when their
    /// proof holds strictly. An x402 needs its expiration ledger passed, a
    /// timed classic its `max_time` passed, an untimed one its acknowledged
    /// clear. Each release commits its row atomically. A live x402 also
    /// becomes `Expired` with one transition row. Terminal states stay,
    /// obligations take no classic slot, and a repeated pass releases
    /// nothing again.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn recovery_obligation_enumeration_and_release_rows_are_verified_and_atomic() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let live = x402_exposed(&mut fx, 1, OperationState::SentOutcomeUnknown);
        let released = x402_exposed(&mut fx, 2, OperationState::PayloadReleased);
        let timed = terminal_classic(&mut fx, 3, T0 / 1_000 + 10);
        let untimed = terminal_classic(&mut fx, 4, 0);
        let unknown = unknown_named(&mut fx, 5);
        let at = |ledger: u32, close_ms: u64| WindowObservation {
            ledger,
            close_time_floor_ms: close_ms,
            observed_at_ms: T0,
        };
        let deadline = (T0 / 1_000 + 10) * 1_000;
        let kinds = obligations_at;
        assert_eq!(
            kinds(&fx, at(500, deadline)),
            vec![(untimed.id(), ObligationKind::TerminalUntimed)]
        );
        let mut due = vec![
            (
                live.id(),
                ObligationKind::X402Expired {
                    signature_expiration_ledger: 500,
                },
            ),
            (
                released.id(),
                ObligationKind::X402Expired {
                    signature_expiration_ledger: 500,
                },
            ),
            (
                timed.id(),
                ObligationKind::TerminalTimed {
                    release_after_ms: deadline,
                },
            ),
            (untimed.id(), ObligationKind::TerminalUntimed),
        ];
        due.sort_by_key(|(id, _)| id.to_hex());
        assert_eq!(kinds(&fx, at(501, deadline + 1)), due);
        let classic: Vec<_> = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap()
            .into_iter()
            .map(|attempt| attempt.operation_id)
            .collect();
        assert_eq!(classic, vec![unknown.id()]);

        let bytes = fs::read(fx.store.path()).unwrap();
        for (handle, observation, ack) in [
            (&live, at(500, deadline + 1), false),
            (&timed, at(501, deadline), false),
            (&untimed, at(501, deadline + 1), false),
            (&unknown, at(501, deadline + 1), true),
        ] {
            assert!(
                fx.recorder()
                    .release_obligation(handle.id(), 1, observation, ack)
                    .is_err()
            );
            assert_eq!(fs::read(fx.store.path()).unwrap(), bytes);
        }
        fx.sink.fail = true;
        assert!(
            fx.recorder()
                .release_obligation(live.id(), 1, at(501, deadline + 1), false)
                .is_err()
        );
        fx.sink.fail = false;
        assert_eq!(fs::read(fx.store.path()).unwrap(), bytes);

        let rows = fx.sink.entries.len();
        let commit = fx
            .recorder()
            .release_obligation(live.id(), 1, at(501, deadline + 1), false)
            .unwrap();
        let record = fx.record(live.id());
        assert_eq!(record.state, OperationState::Expired);
        assert!(record.commit_ids.contains(&commit));
        assert_eq!(
            release_row(&fx, &live),
            Some(ReleaseRow {
                class: ReleaseClass::Unknown,
                bound: ReleaseBound::Ledger(500),
                observed_ledger: Some(501),
                commit_id: commit,
            })
        );
        let expired: Vec<_> = fx.sink.entries[rows..]
            .iter()
            .filter(|entry| {
                matches!(&entry.event_kind,
                    EventKind::OperationTransition { step, commit_id, .. }
                        if step == "expired" && commit_id == &commit.to_hex())
            })
            .collect();
        assert_eq!(expired.len(), 1);

        fx.recorder()
            .release_obligation(released.id(), 1, at(501, deadline + 1), false)
            .unwrap();
        assert_eq!(
            fx.record(released.id()).state,
            OperationState::PayloadReleased
        );
        assert_eq!(
            release_row(&fx, &released).map(|row| row.bound),
            Some(ReleaseBound::Ledger(500))
        );
        fx.recorder()
            .release_obligation(timed.id(), 1, at(501, deadline + 1), false)
            .unwrap();
        assert_eq!(fx.record(timed.id()).state, OperationState::Expired);
        assert_eq!(
            release_row(&fx, &timed).map(|row| (row.class, row.bound)),
            Some((ReleaseClass::Unknown, ReleaseBound::CloseTime(deadline)))
        );
        fx.recorder()
            .release_obligation(untimed.id(), 1, at(501, deadline + 1), true)
            .unwrap();
        assert_eq!(
            release_row(&fx, &untimed).map(|row| row.bound),
            Some(ReleaseBound::Always)
        );

        assert!(kinds(&fx, at(501, deadline + 1)).is_empty());
        let bytes = fs::read(fx.store.path()).unwrap();
        assert!(
            fx.recorder()
                .release_obligation(live.id(), 1, at(502, deadline + 2), true)
                .is_err()
        );
        assert_eq!(fs::read(fx.store.path()).unwrap(), bytes);
    }

    /// The operation, attempt and kind of every release candidate, sorted.
    fn candidates(fx: &Fx, tx_hash: Option<&[u8; 32]>) -> Vec<(OperationId, u32, ObligationKind)> {
        let mut found: Vec<_> = OperationStatus::new(&fx.store, &fx.profile)
            .release_candidates(tx_hash)
            .unwrap()
            .into_iter()
            .map(|c| (c.operation_id, c.attempt_index, c.kind))
            .collect();
        found.sort_by_key(|(id, index, _)| (id.to_hex(), *index));
        found
    }

    /// Candidates come from the verified window without any observation:
    /// x402 and terminal classic exposures whose authorization has no
    /// release row and no checked decision. A hash selects only the classic
    /// attempt that exposed it, including a superseded attempt index. A
    /// missing or unusable run record changes nothing; due enumeration and
    /// release keep their strict proofs.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn release_candidates_are_authenticated_and_pre_due() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let live = x402_exposed(&mut fx, 1, OperationState::SentOutcomeUnknown);
        let paid = x402_exposed(&mut fx, 2, OperationState::PayloadReleased);
        let timed = terminal_classic(&mut fx, 3, T0 / 1_000 + 10);
        let untimed = terminal_classic(&mut fx, 4, 0);
        let unknown = unknown_named(&mut fx, 5);
        let released = x402_exposed(&mut fx, 6, OperationState::PayloadReleased);
        let unexposed = fx.open_new(&request("order-x8", x402([8; 32])));
        let mint = fx.mint_request(soroban(8), fx.fresh_policy(), vec![]);
        fx.begin_mint(&unexposed, &mint).unwrap();
        let overflowing = terminal_classic(&mut fx, 9, u64::MAX / 1000 + 1);
        // The timed attempt keeps a run record this build cannot interpret.
        let mut wire = fx.wire();
        wire.version = wire
            .version
            .max(super::super::store::WIRE_VERSION_RECOVERY_RUN);
        for record in &mut section_mut(&mut wire).records {
            if record.id == timed.id() {
                record.attempts[0].recovery_run =
                    Some(serde_json::from_str(r#"{"version":99}"#).unwrap());
            }
        }
        fx.store.seal_unchecked_for_test(&fx.profile, &wire);
        assert!(fx.record(timed.id()).attempts[0].recovery_run.is_some());
        let deadline = (T0 / 1_000 + 10) * 1_000;
        let at = |ledger: u32, close_ms: u64| WindowObservation {
            ledger,
            close_time_floor_ms: close_ms,
            observed_at_ms: T0,
        };
        fx.recorder()
            .release_obligation(released.id(), 1, at(501, 0), false)
            .unwrap();
        assert_eq!(fx.wire().last_observation.map(|o| o.ledger), Some(501));
        fx.rewrite(|wire| wire.last_observation = None);

        let x402 = ObligationKind::X402Expired {
            signature_expiration_ledger: 500,
        };
        let mut all = vec![
            (live.id(), 1, x402),
            (paid.id(), 1, x402),
            (
                timed.id(),
                1,
                ObligationKind::TerminalTimed {
                    release_after_ms: deadline,
                },
            ),
            (untimed.id(), 1, ObligationKind::TerminalUntimed),
        ];
        all.sort_by_key(|(id, index, _)| (id.to_hex(), *index));
        // No stored observation: the due query finds only the untimed clear.
        assert_eq!(candidates(&fx, None), all, "no stored observation");
        assert_eq!(
            obligations_at(&fx, at(500, deadline)),
            vec![(untimed.id(), ObligationKind::TerminalUntimed)],
            "equality is not due"
        );
        assert_eq!(candidates(&fx, None), all, "candidates are pre-due");
        for unselected in [&unknown, &unexposed, &released, &overflowing] {
            assert!(
                all.iter().all(|(id, _, _)| *id != unselected.id()),
                "{:?}",
                unselected.id()
            );
        }

        // Hash selection: exactly one classic exposure, never an x402 one.
        assert_eq!(
            candidates(&fx, Some(&[3 ^ 0x80; 32])),
            vec![(
                timed.id(),
                1,
                ObligationKind::TerminalTimed {
                    release_after_ms: deadline
                }
            )]
        );
        assert!(candidates(&fx, Some(&[5 ^ 0x80; 32])).is_empty());
        assert!(candidates(&fx, Some(&[0x42; 32])).is_empty());
        // A successor's terminal attempt 2: its own hash selects index 2.
        // The first attempt's checked decision owns its release, so that
        // hash selects nothing.
        let successor = projected_not_included(&mut fx, 10);
        let mint = fx.operation_mint_request(&successor, tx(21), fx.policy(), vec![]);
        let started = fx.begin_mint(&successor, &mint).unwrap();
        fx.claim(&mint, started.minted.as_ref().unwrap());
        fx.recorder()
            .expose(successor.id(), 2, &classic_exposure(21), None)
            .unwrap();
        fx.recorder()
            .transition(
                successor.id(),
                Some(2),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        rewrite_expired_without_release(&fx, successor.id(), fx.now());
        assert_eq!(
            candidates(&fx, Some(&[21 ^ 0x80; 32])),
            vec![(successor.id(), 2, ObligationKind::TerminalUntimed)]
        );
        assert!(candidates(&fx, Some(&[10 ^ 0x80; 32])).is_empty());
    }

    /// A malformed authentic file refuses the candidate query with the same
    /// typed error as the due query, never with an empty success.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn release_candidates_reject_invalid_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        terminal_classic(&mut fx, 1, T0 / 1_000 + 10);
        let mut wire = fx.wire();
        let copy = section_mut(&mut wire).records[0].clone();
        section_mut(&mut wire).records.push(copy);
        fx.store.seal_unchecked_for_test(&fx.profile, &wire);
        let status = OperationStatus::new(&fx.store, &fx.profile);
        let candidates = status.release_candidates(None).unwrap_err();
        let due = status.release_obligations(None).unwrap_err();
        assert_eq!(candidates.submission_code(), due.submission_code());
        assert_eq!(format!("{candidates:?}"), format!("{due:?}"));
    }

    /// Total-budget debits across operation steps: only an unclaimed hold
    /// that expires or is invalidated leaves the sum.
    mod total_budget {
        use super::*;
        use crate::mainnet::digest::entries_digest;
        use crate::mainnet::types::{AuditFacts, RecomputedFacts};
        use crate::policy_state::ledger::{
            ConsumeExpect, ConsumptionBinding, SubmissionBinding, WindowReservation,
        };
        use crate::policy_state::store::{RecordStatus, SubmissionHold, total_in_file};
        use stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore;

        /// The fixture's pinned digest.
        const P7: [u8; 32] = [7; 32];

        fn total_key() -> StateKey {
            StateKey::new("ops", 1, "total:native", 0)
        }

        fn total(amount: i128) -> WindowEntry {
            WindowEntry::new(
                total_key(),
                T0,
                amount,
                WindowLimit::Total {
                    asset: "native".to_owned(),
                    max_stroops: 10,
                },
            )
            .with_epoch(Some(P7))
        }

        fn sum(fx: &Fx) -> i128 {
            total_in_file(&fx.wire(), &total_key(), P7).unwrap().0
        }

        fn hydrated(fx: &Fx) -> i128 {
            let memory = PolicyStateStore::new();
            fx.store.load_into("ops", &fx.profile, &memory).unwrap();
            memory.query_epoch(&total_key(), P7).unwrap().0
        }

        /// A classic exposure of `tx(n)` with a positive `max_time`.
        fn timed_exposure(n: u8) -> ExposureIdentity {
            ExposureIdentity::Classic {
                envelope_sha256: [n ^ 0x5a; 32],
                tx_hash: [n ^ 0x80; 32],
                sequence: 100 + i64::from(n),
                max_time: T0 / 1_000 + 60,
                receipt: stellar_agent_core::hex::encode(&[n ^ 0x5a; 32]),
            }
        }

        /// Consumes `minted` with the transaction binding of `tx(n)`.
        pub(super) fn consume(fx: &Fx, request: &MintRequest, minted: &MintedRecord, n: u8) {
            consume_as(fx, request, minted, n, [n ^ 0x5a; 32]);
        }

        /// [`consume`] with the signed envelope's hash `envelope_hash`.
        fn consume_as(
            fx: &Fx,
            request: &MintRequest,
            minted: &MintedRecord,
            n: u8,
            envelope_hash: [u8; 32],
        ) {
            const AUDIT: AuditFacts = AuditFacts {
                segment: [0; 32],
                log_path_digest: [5; 32],
                anchored_count: 10,
            };
            let expect = ConsumeExpect::new(
                stellar_agent_core::profile::name::profile_name_for_approval(&fx.profile),
                request.chain,
                request.consumer,
                request.binding.clone(),
                request.policy_sequence,
                request.policy_digest,
                request.authority.clone(),
                minted.reservation.as_ref().map(WindowReservation::id),
                minted.bindings_digest,
                AUDIT,
                &RecomputedFacts {
                    content_digest: request.binding.content_digest(),
                    entries_digest: entries_digest(&request.holds),
                    audit: AUDIT,
                },
            );
            let binding = ConsumptionBinding::Transaction(SubmissionBinding {
                destinations: Default::default(),
                chain_scope: Some(ChainScope::for_chain(fx.profile.chain_id)),
                fee_bump: None,
                envelope_hash,
                tx_hash: [n ^ 0x80; 32],
                source: SOURCE.to_owned(),
                sequence: 100 + i64::from(n),
                max_time: T0 / 1_000 + 60,
                pending_since_ms: T0,
                submission_ledger: 1,
                submission_anchor: None,
            });
            fx.store
                .consume_authorization(&fx.profile, minted.id, &expect, &binding)
                .unwrap();
        }

        /// Begins `order-{n}` under a policy mint of a total of `amount`,
        /// claims it, and, with `consumed`, consumes it.
        fn started(fx: &mut Fx, n: u8, amount: i128, consumed: bool) -> OperationHandle {
            let handle = fx.open_new(&request(&format!("order-{n}"), canonical(n)));
            let mint = fx.operation_mint_request(&handle, tx(n), fx.policy(), vec![total(amount)]);
            let started = fx.begin_mint(&handle, &mint).unwrap();
            let minted = started.minted.as_ref().unwrap();
            fx.claim(&mint, minted);
            if consumed {
                consume(fx, &mint, minted, n);
            }
            handle
        }

        fn transition(
            fx: &mut Fx,
            handle: &OperationHandle,
            to: OperationState,
            evidence: &TransitionEvidence,
        ) -> Result<CommitId, WindowStoreError> {
            fx.recorder().transition(handle.id(), Some(1), to, evidence)
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_cancelled_clear_keeps_the_total_debit() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let handle = started(&mut fx, 1, 6, true);
            fx.recorder()
                .expose(handle.id(), 1, &timed_exposure(1), None)
                .unwrap();
            let none = TransitionEvidence::default();
            transition(&mut fx, &handle, OperationState::SentOutcomeUnknown, &none).unwrap();
            transition(
                &mut fx,
                &handle,
                OperationState::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Timed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap();
            assert_eq!(fx.record(handle.id()).state, OperationState::Cancelled);
            assert_eq!(sum(&fx), 6);
            assert_eq!(hydrated(&fx), 6);
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn public_non_inclusion_keeps_the_total_debit() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let handle = started(&mut fx, 1, 6, true);
            fx.recorder()
                .expose(handle.id(), 1, &timed_exposure(1), None)
                .unwrap();
            let none = TransitionEvidence::default();
            transition(&mut fx, &handle, OperationState::SentOutcomeUnknown, &none).unwrap();
            let result = transition(
                &mut fx,
                &handle,
                OperationState::NotIncluded,
                &TransitionEvidence {
                    not_included: Some(proof()),
                    ..TransitionEvidence::default()
                },
            );
            assert!(
                matches!(&result, Err(WindowStoreError::UnexpectedState { detail })
                    if detail == "a non-inclusion commits only through a checked recovery decision"),
                "{result:?}"
            );
            assert_eq!(sum(&fx), 6);
            assert_eq!(hydrated(&fx), 6);
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn release_unused_releases_a_total_hold() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let handle = fx.open_new(&request("order-1", linkable(1)));
            let authority = fx.fresh_policy();
            let mut linked =
                fx.operation_mint_request(&handle, tx(1), authority.clone(), vec![total(6)]);
            linked.operation = Some(OperationLink {
                operation_id: handle.id(),
                attempt_index: 1,
            });
            fx.store.mint_authorization(&fx.profile, &linked).unwrap();
            let handle = match fx.open(&request("order-1", linkable(1))).unwrap() {
                OpenOutcome::Resumable(handle) => handle,
                other => panic!("expected the adopted record, got {other:?}"),
            };
            let remint = fx.operation_mint_request(&handle, tx(2), authority, vec![total(10)]);
            fx.begin_mint(&handle, &remint).unwrap();
            assert_eq!(sum(&fx), 10);
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn release_linked_unused_releases_a_total_hold() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let handle = fx.open_new(&request("order-1", linkable(1)));
            let mut linked =
                fx.operation_mint_request(&handle, tx(1), fx.fresh_policy(), vec![total(6)]);
            linked.operation = Some(OperationLink {
                operation_id: handle.id(),
                attempt_index: 1,
            });
            let first = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
            let handle = match fx.open(&request("order-1", linkable(1))).unwrap() {
                OpenOutcome::Resumable(handle) => handle,
                other => panic!("expected the adopted record, got {other:?}"),
            };
            fx.recorder()
                .transition(
                    handle.id(),
                    None,
                    OperationState::Expired,
                    &TransitionEvidence::default(),
                )
                .unwrap();
            assert!(
                fx.wire()
                    .holds
                    .iter()
                    .all(|hold| hold.authorization_id != first.id)
            );
            let unlinked = fx.mint_request(tx(2), fx.fresh_policy(), vec![total(10)]);
            fx.store.mint_authorization(&fx.profile, &unlinked).unwrap();
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn public_unsent_evidence_keeps_the_total() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            for consumed in [false, true] {
                let mut fx = Fx::new();
                let handle = started(&mut fx, 1, 6, consumed);
                transition(
                    &mut fx,
                    &handle,
                    OperationState::NotSent,
                    &TransitionEvidence {
                        send_never_started: true,
                        ..TransitionEvidence::default()
                    },
                )
                .unwrap();
                assert_eq!(fx.record(handle.id()).state, OperationState::NotSent);
                assert_eq!(sum(&fx), 6, "consumed: {consumed}");
                assert_eq!(hydrated(&fx), 6, "consumed: {consumed}");
            }
        }

        /// The total rows of the decided fixture, as `(authorization, status,
        /// amount)`.
        fn total_rows(fx: &Fx) -> Vec<(Option<AuthorizationId>, RecordStatus, i128)> {
            fx.wire()
                .entries
                .iter()
                .filter(|bucket| bucket.bucket == "total:native")
                .flat_map(|bucket| bucket.records.clone())
                .map(|record| (record.authorization_id, record.status, record.amount))
                .collect()
        }

        /// Adds a pending total row of `amount` under `auth_id` with window
        /// id `id`.
        fn push_total_row(fx: &Fx, id: &str, auth_id: AuthorizationId, amount: i128) {
            let id = id.to_owned();
            fx.rewrite(|wire| {
                let scope = wire.chain_scope;
                super::super::super::store::find_or_insert_bucket(&mut wire.entries, &total_key())
                    .records
                    .push(super::super::super::store::WireRecord {
                        chain_scope: scope,
                        ts_ms: T0,
                        amount,
                        id,
                        status: RecordStatus::Pending,
                        tx_hash: stellar_agent_core::hex::encode(&[1 ^ 0x80; 32]),
                        source: SOURCE.to_owned(),
                        sequence: 101,
                        pending_since_ms: T0,
                        epoch: Some(P7),
                        authorization_id: Some(auth_id),
                        ..super::super::super::store::WireRecord::confirmed_defaults()
                    });
            });
        }

        /// An unknown classic attempt of `order-{n}` under a policy mint of a
        /// total of 6, with a committed sequence release. `shape` is `held`
        /// (a claimed, exposed, unconsumed hold), `consumed` (a pending row),
        /// or `expired` (that row with its accounting expired).
        fn decided_total_attempt(
            fx: &mut Fx,
            n: u8,
            shape: &str,
        ) -> (OperationHandle, RecoveryAttempt, AuthorizationId) {
            let handle = fx.open_new(&request(&format!("order-{n}"), canonical(n)));
            let mint = fx.operation_mint_request(&handle, tx(n), fx.policy(), vec![total(6)]);
            let started = fx.begin_mint(&handle, &mint).unwrap();
            let minted = started.minted.as_ref().unwrap();
            fx.claim(&mint, minted);
            let envelope: [u8; 32] = Sha256::digest(envelope_text(n)).into();
            if shape != "held" {
                consume_as(fx, &mint, minted, n, envelope);
            }
            let exposure = ExposureIdentity::Classic {
                envelope_sha256: envelope,
                tx_hash: [n ^ 0x80; 32],
                sequence: 100 + i64::from(n),
                max_time: T0 / 1_000 + 60,
                receipt: envelope_id(n),
            };
            fx.recorder()
                .expose(handle.id(), started.attempt_index, &exposure, Some(10))
                .unwrap();
            fx.recorder()
                .transition(
                    handle.id(),
                    Some(started.attempt_index),
                    OperationState::SentOutcomeUnknown,
                    &TransitionEvidence::default(),
                )
                .unwrap();
            let auth_id = started.authorization_id;
            if shape == "expired" {
                fx.rewrite(|wire| {
                    for record in wire.entries.iter_mut().flat_map(|b| &mut b.records) {
                        if record.authorization_id == Some(auth_id) {
                            record.status = RecordStatus::AccountingExpired;
                        }
                    }
                });
            }
            fx.recorder()
                .record_evidence(
                    handle.id(),
                    started.attempt_index,
                    &EvidenceInput {
                        sequence_released: Some(SequenceReleaseInput {
                            primary_ledger: 90,
                            witness_ledger: 90,
                            min_close_time_ms: T0,
                        }),
                        ..EvidenceInput::default()
                    },
                )
                .unwrap();
            (handle, snapshot(fx, n), auth_id)
        }

        fn snapshot(fx: &Fx, n: u8) -> RecoveryAttempt {
            OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(Some(&[n ^ 0x80; 32]))
                .unwrap()
                .pop()
                .unwrap()
        }

        fn failed() -> DecidedTransition {
            DecidedTransition::Failed {
                outcome: agreed(1, "FAILED"),
                fee_charged: 100,
            }
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn failed_close_time_overflow_keeps_accounting() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            for shape in ["consumed", "held", "empty"] {
                let mut fx = Fx::new();
                let (handle, _, _) = decided_total_attempt(&mut fx, 1, shape);
                if shape == "empty" {
                    fx.rewrite(|wire| {
                        wire.entries.clear();
                        wire.holds.clear();
                    });
                }
                let attempt = snapshot(&fx, 1);
                let mut outcome = agreed(1, "FAILED");
                outcome.created_at = u64::MAX;
                let decision = decide(
                    &attempt,
                    DecidedTransition::Failed {
                        outcome,
                        fee_charged: 100,
                    },
                );
                let before = file_bytes(&fx);
                let generation = fx.generation();
                let rows = fx.sink.entries.len();
                let result = fx.recorder().commit_decision(&decision);
                assert!(
                    matches!(result, Err(WindowStoreError::AccountingOverflow)),
                    "{shape}: {result:?}"
                );
                assert_eq!(file_bytes(&fx), before);
                assert_eq!(fx.generation(), generation);
                assert_eq!(fx.sink.entries.len(), rows);
                assert_eq!(
                    fx.record(handle.id()).state,
                    OperationState::SentOutcomeUnknown
                );
            }
        }

        /// A checked failure and a checked non-inclusion release exactly the
        /// attempt's total debit: zero use, then the full allocation admits.
        /// The failure keeps its charged fee and its settled native release.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_checked_decision_releases_the_total_debit() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            for transition in [
                failed(),
                DecidedTransition::NotIncluded(not_included_proof()),
            ] {
                let mut fx = Fx::new();
                let (handle, _) = decided_attempt(&mut fx, 1);
                let auth_id = fx.record(handle.id()).attempts[0].authorization_id;
                push_total_row(&fx, &envelope_id(1), auth_id, 6);
                let attempt = snapshot(&fx, 1);
                fx.recorder()
                    .commit_decision(&decide(&attempt, transition.clone()))
                    .unwrap();
                assert_eq!(
                    total_rows(&fx),
                    vec![(Some(auth_id), RecordStatus::ProvedUnspent, 6)],
                    "{transition:?}"
                );
                assert_eq!(sum(&fx), 0, "{transition:?}");
                assert_eq!(hydrated(&fx), 0, "{transition:?}");
                let native = fx.auth(auth_id).native_release.unwrap().class;
                if matches!(transition, DecidedTransition::Failed { .. }) {
                    assert_eq!(native, ReleaseClass::Settled);
                    let fee: Vec<_> = bucket_rows(&fx, 1)
                        .into_iter()
                        .filter(|row| row.0 == "native")
                        .collect();
                    assert_eq!(fee.len(), 1, "the charged fee stays charged");
                    assert_eq!((fee[0].1, fee[0].2), (RecordStatus::Confirmed, 100));
                } else {
                    assert_eq!(native, ReleaseClass::ProvedUnspent);
                }
                fx.store
                    .record_authorized(&fx.profile, &[total(10)])
                    .unwrap();
                assert_eq!(sum(&fx), 10, "{transition:?}");
            }
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn testnet_release_replay_preserves_other_epochs() {
            for setting in [
                stellar_agent_core::profile::ProtectionSetting::Standard,
                stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent,
            ] {
                for shape in ["held", "consumed", "expired"] {
                    let (_guard, _home) = progress::homed();
                    let mut fx = provenance::testnet_fx(setting);
                    let (_, _, auth_id) = decided_total_attempt(&mut fx, 1, shape);
                    assert_eq!(total_of(&fx, [7; 32]), 6);
                    repin(&fx, [8; 32]);
                    fx.store
                        .record_authorized(&fx.profile, &[total_in(10, [8; 32])])
                        .unwrap();
                    let decision = decide(&snapshot(&fx, 1), failed());
                    let commit = fx.recorder().commit_decision(&decision).unwrap();
                    assert_eq!(total_of(&fx, [7; 32]), 0);
                    assert_eq!(total_of(&fx, [8; 32]), 10);
                    assert_eq!(
                        fx.auth(auth_id).native_release.unwrap().class,
                        ReleaseClass::Settled
                    );
                    let before = file_bytes(&fx);
                    assert_eq!(fx.recorder().commit_decision(&decision).unwrap(), commit);
                    assert_eq!(
                        file_bytes(&fx),
                        before,
                        "a replay cannot subtract a second time"
                    );
                    assert_eq!(total_of(&fx, [8; 32]), 10);
                    let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
                    let mut replay = fx.wire();
                    let committed = serde_json::to_value(&replay).unwrap();
                    crate::policy_state::ledger::release_total_debits(
                        &mut replay,
                        auth_id,
                        fx.now(),
                    );
                    assert_eq!(
                        replay
                            .entries
                            .iter()
                            .flat_map(|bucket| &bucket.records)
                            .filter(|row| row.epoch == Some([8; 32]))
                            .map(|row| row.amount)
                            .sum::<i128>(),
                        10,
                        "repeat release cannot subtract epoch B"
                    );
                    assert!(
                        serde_json::to_value(&replay).unwrap() == committed,
                        "repeating total debit release preserves every row"
                    );
                    assert_eq!(
                        reopened.total_usage(&fx.profile, [8; 32]).unwrap()[0].used_stroops,
                        10
                    );
                }
            }
        }

        /// Attempts that hold their total in each shape: a claimed exposed
        /// hold, a consumed pending row, and a row whose accounting expired.
        /// A checked failure or non-inclusion releases each, and a total row
        /// of another authorization stays counted.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_checked_decision_releases_every_shape_of_the_attempt() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            for shape in ["held", "consumed", "expired"] {
                for transition in [
                    failed(),
                    DecidedTransition::NotIncluded(not_included_proof()),
                ] {
                    let mut fx = Fx::new();
                    let (handle, _, auth_id) = decided_total_attempt(&mut fx, 1, shape);
                    let other = AuthorizationId::from_bytes([0x77; 32]);
                    push_total_row(&fx, &"ee".repeat(32), other, 3);
                    let attempt = snapshot(&fx, 1);
                    let label = format!("{shape} {transition:?}");
                    assert_eq!(sum(&fx), 9, "{label}");
                    fx.recorder()
                        .commit_decision(&decide(&attempt, transition))
                        .unwrap();
                    assert_eq!(sum(&fx), 3, "{label}");
                    assert_eq!(hydrated(&fx), 3, "{label}");
                    assert!(fx.wire().holds.is_empty(), "{label}");
                    assert!(
                        total_rows(&fx).contains(&(Some(other), RecordStatus::Pending, 3)),
                        "{label}"
                    );
                    let state = fx.auth(auth_id).state;
                    assert!(!state.holds(), "{label}: {state:?}");
                    fx.store
                        .record_authorized(&fx.profile, &[total(7)])
                        .unwrap();
                    assert_eq!(sum(&fx), 10, "{label}");
                    let _ = handle;
                }
            }
        }

        /// A success, a repeated decision, a stale decision, and a decision
        /// for another envelope release nothing.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn only_a_fresh_checked_failure_or_non_inclusion_releases() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            decided_total_attempt(&mut fx, 1, "consumed");
            let attempt = snapshot(&fx, 1);
            fx.recorder()
                .commit_decision(&decide(
                    &attempt,
                    DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
                ))
                .unwrap();
            assert_eq!(sum(&fx), 6, "a success keeps its debit");

            let mut fx = Fx::new();
            let (_, _, _) = decided_total_attempt(&mut fx, 1, "consumed");
            let stale = snapshot(&fx, 1);
            fx.prune_now();
            let result = fx.recorder().commit_decision(&decide(&stale, failed()));
            assert!(result.is_err(), "a stale decision commits: {result:?}");
            assert_eq!(sum(&fx), 6);
            let mut foreign = snapshot(&fx, 1);
            if let ExposureIdentity::Classic {
                envelope_sha256, ..
            } = &mut foreign.exposure
            {
                *envelope_sha256 = [0x42; 32];
            }
            let result = fx.recorder().commit_decision(&decide(&foreign, failed()));
            assert!(result.is_err(), "another envelope commits: {result:?}");
            assert_eq!(sum(&fx), 6);

            let fresh = snapshot(&fx, 1);
            let decision = decide(&fresh, failed());
            let first = fx.recorder().commit_decision(&decision).unwrap();
            assert_eq!(sum(&fx), 0);
            fx.store
                .record_authorized(&fx.profile, &[total(10)])
                .unwrap();
            let again = fx.recorder().commit_decision(&decision).unwrap();
            assert_eq!(again, first, "a repeated decision returns its first commit");
            assert_eq!(sum(&fx), 10, "a repeated decision releases nothing more");
        }

        /// The release commits with the decision: a stop before the counter
        /// keeps the debit, a stop after it keeps the release.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn the_release_follows_the_commit_counter() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            for seam in [
                super::super::super::store::COMMIT_FAULT_AFTER_PREPARED,
                super::super::super::store::COMMIT_FAULT_AFTER_COUNTER,
                super::super::super::store::COMMIT_FAULT_COMPACTION,
            ] {
                let mut fx = Fx::new();
                let (_, _, _) = decided_total_attempt(&mut fx, 1, "consumed");
                let attempt = snapshot(&fx, 1);
                let fault = super::super::super::store::arm_accounting_fault(seam);
                let result = fx.recorder().commit_decision(&decide(&attempt, failed()));
                drop(fault);
                let committed = seam != super::super::super::store::COMMIT_FAULT_AFTER_PREPARED;
                assert_eq!(
                    result.is_ok(),
                    seam == super::super::super::store::COMMIT_FAULT_COMPACTION,
                    "{seam}"
                );
                let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
                let wire = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
                assert_eq!(
                    total_in_file(&wire, &total_key(), P7).unwrap().0,
                    if committed { 0 } else { 6 },
                    "{seam}"
                );
            }
        }

        /// Recovery steps of version 12 state read no pin.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn recovery_needs_no_pin() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let handle = started(&mut fx, 1, 6, false);
            let unused = fx.mint_request(tx(2), fx.fresh_policy(), vec![total(2)]);
            let minted = fx.store.mint_authorization(&fx.profile, &unused).unwrap();
            let scope = PinScope::for_profile(fx.store.path(), &fx.profile);
            let entry = scope.pin_entry_ref();
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password("unreadable")
                .unwrap();
            assert!(
                fx.store
                    .invalidate_authorization(&fx.profile, minted.id, "cancel")
                    .unwrap()
            );
            transition(
                &mut fx,
                &handle,
                OperationState::NotSent,
                &TransitionEvidence::default(),
            )
            .unwrap();
            assert_eq!(sum(&fx), 6);
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn retirement_refuses_a_total_operation_mint() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let _ = fx.open_new(&request("order-1", canonical(1)));
            let mut wire = fx.wire();
            wire.version = super::super::super::store::WIRE_VERSION_OPERATIONS;
            if let Some(section) = wire.operations.as_mut() {
                for record in &mut section.records {
                    record.provenance = None;
                }
            }
            super::super::super::store::strip_native_coverage_for_test(&mut wire);
            fx.store.seal_unchecked_for_test(&fx.profile, &wire);
            hydrated(&fx);
            assert_eq!(fx.wire().retired_total_epoch, Some(P7));
            let Some(LookupOutcome::Resumable(handle)) = fx
                .recorder()
                .lookup(&BusinessId::parse("order-1").unwrap())
                .unwrap()
            else {
                panic!("legacy operation remains resumable after retirement");
            };
            assert_eq!(handle.provenance().version(), 0);
            let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![total(1)]);
            let error = fx.begin_mint(&handle, &mint).unwrap_err();
            assert!(matches!(error, WindowStoreError::TotalEpochRetired));
            assert_eq!(
                error.operation_error().unwrap().code(),
                "policy.total_epoch_retired"
            );
        }

        // ── expiry is committed before capacity is reused ────────────────

        /// The total an ordinary writer admits against at `now`: the file
        /// after the sweep that writer commits before it counts.
        fn sum_at(fx: &Fx, now: u64) -> i128 {
            let mut wire = fx.wire();
            super::super::super::ledger::sweep_expired(&mut wire, now);
            total_in_file(&wire, &total_key(), P7).unwrap().0
        }

        /// A live operation `order-1` with an unused linked hold of 6,
        /// minted at `T0`. Returns the mint request and record.
        fn live_linked_hold(fx: &mut Fx) -> (MintRequest, MintedRecord) {
            let handle = fx.open_new(&request("order-1", linkable(1)));
            let mut linked =
                fx.operation_mint_request(&handle, tx(1), fx.fresh_policy(), vec![total(6)]);
            linked.operation = Some(OperationLink {
                operation_id: handle.id(),
                attempt_index: 1,
            });
            let minted = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
            assert!(!fx.record(handle.id()).state.is_terminal());
            (linked, minted)
        }

        fn claim_result(
            fx: &Fx,
            request: &MintRequest,
            minted: &MintedRecord,
        ) -> Result<u64, WindowStoreError> {
            fx.store.claim_authorization(
                &fx.profile,
                minted.id,
                &ClaimExpect {
                    operation: request.operation,
                    intent_digest: request.intent_digest,
                    predecessor: request.predecessor,
                    domain: request.binding.domain(),
                    consumer: request.consumer,
                    bindings_digest: minted.bindings_digest,
                    policy_sequence: request.policy_sequence,
                    policy_digest: request.policy_digest,
                    authority: request.authority.clone(),
                },
            )
        }

        /// A second process reuses the capacity of an expired live-operation
        /// hold, then the clock moves back inside that hold's lifetime and
        /// the hold is claimed after a restart.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_rolled_back_clock_cannot_revive_a_reused_hold() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let (request, minted) = live_linked_hold(&mut fx);
            fx.clock.set(minted.expires_at_ms);
            let gate = hydrated(&fx);
            let other = PersistedWindowStore::at_path(fx.store.path().to_owned());
            let reused = other.record_authorized(&fx.profile, &[total(6)]);
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
            fx.clock.set(T0 + 1);
            let claimed = claim_result(&fx, &request, &minted);
            let allocated = total_in_file(
                &reopened.read_for_inspection(&fx.profile).unwrap().unwrap(),
                &total_key(),
                P7,
            )
            .unwrap()
            .0;
            assert!(allocated <= 10, "reactivated allocation is {allocated}");
            assert!(
                matches!(&reused, Err(WindowStoreError::PolicyDenied { .. })),
                "{reused:?}"
            );
            claimed.unwrap();
            assert_eq!(allocated, 6);
            assert_eq!(gate, 6, "the gate counts the unswept hold");
        }

        /// The reuse is a reservation written through the prepared commit:
        /// every commit seam leaves the allocation at the one hold.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_reservation_never_reuses_an_unswept_live_hold() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            for seam in [
                super::super::super::store::COMMIT_FAULT_AFTER_PREPARED,
                super::super::super::store::COMMIT_FAULT_AFTER_COUNTER,
                super::super::super::store::COMMIT_FAULT_COMPACTION,
            ] {
                let mut fx = Fx::new();
                let (_, minted) = live_linked_hold(&mut fx);
                fx.clock.set(minted.expires_at_ms);
                let reservation = SubmissionHold {
                    destinations: Default::default(),
                    chain_scope: ChainScope::for_chain(Caip2::Mainnet),
                    submission_anchor: None,
                    id: "ab".repeat(32),
                    tx_hash: "cd".repeat(32),
                    source: SOURCE.to_owned(),
                    sequence: 200,
                    max_time: 0,
                    pending_since_ms: minted.expires_at_ms,
                    submission_ledger: 1,
                    operator_required: false,
                };
                let fault = super::super::super::store::arm_accounting_fault(seam);
                let result = fx
                    .store
                    .record_pending(&fx.profile, &[total(6)], &reservation);
                drop(fault);
                assert!(
                    matches!(&result, Err(WindowStoreError::PolicyDenied { .. })),
                    "{seam}: {result:?}"
                );
                let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
                let wire = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
                assert_eq!(
                    total_in_file(&wire, &total_key(), P7).unwrap().0,
                    6,
                    "{seam}"
                );
            }
        }

        /// Past every expiry, the hydrated gate and durable admission count
        /// the same holds: a claimed one, a claimed one an exposure names,
        /// and an unclaimed one linked to a live operation. An unlinked
        /// unclaimed hold counts in neither once its writer sweeps.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn hydration_and_admission_agree_beside_live_and_exposed_holds() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            started(&mut fx, 1, 2, false);
            let exposed = started(&mut fx, 2, 3, false);
            fx.recorder()
                .expose(exposed.id(), 1, &timed_exposure(2), None)
                .unwrap();
            let live = fx.open_new(&request("order-3", linkable(3)));
            let mut linked =
                fx.operation_mint_request(&live, tx(3), fx.fresh_policy(), vec![total(1)]);
            linked.operation = Some(OperationLink {
                operation_id: live.id(),
                attempt_index: 1,
            });
            let linked = fx.store.mint_authorization(&fx.profile, &linked).unwrap();
            let unlinked = fx.mint_request(tx(4), fx.fresh_policy(), vec![total(4)]);
            fx.store.mint_authorization(&fx.profile, &unlinked).unwrap();
            assert_eq!(sum(&fx), 10);
            let after = linked.expires_at_ms + 1;
            fx.clock.set(after);
            assert_eq!(hydrated(&fx), 6, "the gate drops only the unlinked hold");
            assert_eq!(sum_at(&fx, after), 6);
            fx.store
                .record_authorized(&fx.profile, &[total(4)])
                .unwrap();
            assert!(matches!(
                fx.store.record_authorized(&fx.profile, &[total(1)]),
                Err(WindowStoreError::PolicyDenied { .. })
            ));
            assert_eq!(sum(&fx), 10);
            assert_eq!(hydrated(&fx), 10);
        }

        /// Commits a checked failure of `order-1`'s consumed total of 6 and
        /// writes its projection marker.
        fn projected_failure(fx: &mut Fx) {
            let (handle, attempt, _) = decided_total_attempt(fx, 1, "consumed");
            let commit = fx
                .recorder()
                .commit_decision(&decide(&attempt, failed()))
                .unwrap();
            fx.recorder()
                .acknowledge_projection(handle.id(), 1, commit)
                .unwrap();
        }

        /// A total of `amount` under the digest `epoch`.
        fn total_in(amount: i128, epoch: [u8; 32]) -> WindowEntry {
            total(amount).with_epoch(Some(epoch))
        }

        fn total_of(fx: &Fx, epoch: [u8; 32]) -> i128 {
            total_in_file(&fx.wire(), &total_key(), epoch).unwrap().0
        }

        /// Pins the digest `digest` at sequence 8.
        fn repin(fx: &Fx, digest: [u8; 32]) {
            let lock = WindowStoreLock::acquire_for(
                fx.store.path(),
                &fx.profile.policy_window_state_key_id,
            )
            .unwrap();
            pin::write_for_test(
                &lock,
                &PinScope::for_profile(fx.store.path(), &fx.profile),
                &Pin::new(8, digest, owner_of(11)).unwrap(),
            )
            .unwrap();
        }

        /// D7 holds 6; the pin moves to D8, which admits 10. The checked
        /// failure of D7's attempt then releases D7's 6 and cannot reduce
        /// D8's 10, also when the decision is replayed.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_release_after_a_repin_cannot_credit_the_new_digest() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            const D8: [u8; 32] = [8; 32];
            let mut fx = Fx::new();
            decided_total_attempt(&mut fx, 1, "consumed");
            fx.rewrite(|wire| {
                super::super::super::store::total_intent_test_helpers::append_closed_intent(
                    wire, [9; 32], 2, T0,
                )
            });
            assert_eq!(total_of(&fx, [9; 32]), 2);
            repin(&fx, D8);
            fx.store
                .record_authorized(&fx.profile, &[total_in(10, D8)])
                .unwrap();
            let decision = decide(&snapshot(&fx, 1), failed());
            let first = fx.recorder().commit_decision(&decision).unwrap();
            assert_eq!(total_of(&fx, P7), 0);
            assert_eq!(total_of(&fx, D8), 10, "replay of D7's release reduces D8");
            let replayed = fx.recorder().commit_decision(&decision);
            assert!(
                replayed.as_ref().map_or(true, |commit| *commit == first),
                "{replayed:?}"
            );
            assert_eq!(total_of(&fx, D8), 10, "replay of D7's release reduces D8");
            assert!(matches!(
                fx.store.record_authorized(&fx.profile, &[total_in(1, D8)]),
                Err(WindowStoreError::PolicyDenied { .. })
            ));
            assert_eq!(total_of(&fx, [9; 32]), 2);
            fx.clock.set(past_retention());
            fx.prune_now();
            assert!(fx.wire().signed_intents.is_empty());
            assert_eq!(total_of(&fx, [9; 32]), 2);
        }

        /// A reset refuses while the attempt is unresolved. After its checked
        /// failure and projection, the reset succeeds, a fresh 10 admits,
        /// and a replay of the decision credits nothing more.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_replay_after_a_reset_cannot_credit_the_new_allocation() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let (handle, attempt, _) = decided_total_attempt(&mut fx, 1, "consumed");
            let reset = |fx: &Fx, id: &str| {
                fx.store.reset(
                    &fx.profile,
                    &stellar_agent_core::profile::name::profile_name_for_approval(&fx.profile),
                    fx.now(),
                    "repair",
                    id,
                    |row| Ok::<_, ()>(signed_by(11, row)),
                    |_, _| Ok(()),
                )
            };
            assert!(
                reset(&fx, "reset-1").is_err(),
                "the reset refuses while the attempt is unresolved"
            );
            let decision = decide(&attempt, failed());
            let commit = fx.recorder().commit_decision(&decision).unwrap();
            fx.recorder()
                .acknowledge_projection(handle.id(), 1, commit)
                .unwrap();
            fx.rewrite(|wire| {
                super::super::super::store::total_intent_test_helpers::append_closed_intent(
                    wire,
                    [9; 32],
                    2,
                    T0 - super::super::super::store::RETENTION_MS - 1,
                )
            });
            assert_eq!(total_of(&fx, [9; 32]), 2);
            reset(&fx, "reset-2").unwrap();
            assert!(fx.wire().signed_intents.is_empty());
            assert_eq!(total_of(&fx, [9; 32]), 2);
            fx.store
                .record_authorized(&fx.profile, &[total(10)])
                .unwrap();
            let replayed = fx.recorder().commit_decision(&decision);
            assert!(
                replayed.as_ref().map_or(true, |again| *again == commit),
                "{replayed:?}"
            );
            assert_eq!(sum(&fx), 10, "replay after reset reduces the new 10");
            assert_eq!(total_of(&fx, [9; 32]), 2);
            assert!(matches!(
                fx.store.record_authorized(&fx.profile, &[total(1)]),
                Err(WindowStoreError::PolicyDenied { .. })
            ));
        }

        /// The clock past twice the retention, as a later process reads it.
        fn past_retention() -> u64 {
            T0 + 2 * super::super::super::store::RETENTION_MS + 1_000
        }

        /// A checked release whose projection stays open survives two
        /// collections past every retention, beside a counted 4. Its
        /// acknowledgement then succeeds, and only afterwards does the
        /// released row age out.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn an_open_projection_survives_two_collections() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let (handle, attempt, _) = decided_total_attempt(&mut fx, 1, "consumed");
            let commit = fx
                .recorder()
                .commit_decision(&decide(&attempt, failed()))
                .unwrap();
            let other = AuthorizationId::from_bytes([0x77; 32]);
            push_total_row(&fx, &"cd".repeat(32), other, 4);
            fx.clock.set(past_retention() + TERMINAL_RETENTION_MS);
            fx.prune_now();
            fx.prune_now();
            fx.recorder()
                .acknowledge_projection(handle.id(), 1, commit)
                .expect("the open projection is still acknowledged");
            fx.prune_now();
            assert_eq!(
                total_rows(&fx),
                vec![(Some(other), RecordStatus::Pending, 4)]
            );
            assert_eq!(sum(&fx), 4);
        }

        /// Final released total rows fill the store past its size threshold.
        /// Past the retention they age out before capacity is checked: a new
        /// operation opens, and the full allocation admits.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn final_released_totals_age_out_before_capacity_is_checked() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            projected_failure(&mut fx);
            fx.rewrite(|wire| {
                let bucket = super::super::super::store::find_or_insert_bucket(
                    &mut wire.entries,
                    &total_key(),
                );
                let released = bucket.records[0].clone();
                assert_eq!(released.status, RecordStatus::ProvedUnspent);
                let mut n = 0_u32;
                while serialized_len(&*wire) <= FILE_THRESHOLD {
                    let bucket = super::super::super::store::find_or_insert_bucket(
                        &mut wire.entries,
                        &total_key(),
                    );
                    for _ in 0..500 {
                        n += 1;
                        let mut copy = released.clone();
                        copy.id = format!("{n:064x}");
                        bucket.records.push(copy);
                    }
                }
            });
            assert_eq!(sum(&fx), 0);
            fx.clock.set(past_retention());
            let opened = fx.recorder().open(&request("order-2", canonical(2)));
            assert!(
                matches!(opened, Ok(OpenOutcome::New(_))),
                "released capacity strands the payer: {opened:?}"
            );
            assert!(total_rows(&fx).is_empty(), "the released rows age out");
            fx.store
                .record_authorized(&fx.profile, &[total(10)])
                .unwrap();
            assert_eq!(sum(&fx), 10);
        }

        /// A counted total row as old as a pruned released one stays counted.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_counted_total_of_the_same_age_survives_the_pruning() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            projected_failure(&mut fx);
            push_total_row(
                &fx,
                &"cd".repeat(32),
                AuthorizationId::from_bytes([0x77; 32]),
                4,
            );
            fx.clock.set(past_retention());
            fx.open_new(&request("order-2", canonical(2)));
            assert_eq!(
                total_rows(&fx),
                vec![(
                    Some(AuthorizationId::from_bytes([0x77; 32])),
                    RecordStatus::Pending,
                    4
                )]
            );
            assert_eq!(sum(&fx), 4);
            assert!(matches!(
                fx.store.record_authorized(&fx.profile, &[total(7)]),
                Err(WindowStoreError::PolicyDenied { .. })
            ));
            fx.store
                .record_authorized(&fx.profile, &[total(6)])
                .unwrap();
        }

        // ── final charges ────────────────────────────────────────────────

        fn succeeded() -> DecidedTransition {
            DecidedTransition::Succeeded(agreed(1, "SUCCESS"))
        }

        /// A checked success marks its own total row of 6 final beside an
        /// unrelated pending 3: the use stays 9, and the window rows keep
        /// their exact amounts.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_checked_success_marks_only_its_own_rows_final() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            let (handle, _) = decided_attempt(&mut fx, 1);
            let auth_id = fx.record(handle.id()).attempts[0].authorization_id;
            push_total_row(&fx, &envelope_id(1), auth_id, 6);
            let other = AuthorizationId::from_bytes([0x77; 32]);
            push_total_row(&fx, &"ee".repeat(32), other, 3);
            let attempt = snapshot(&fx, 1);
            fx.recorder()
                .commit_decision(&decide(&attempt, succeeded()))
                .unwrap();
            let mut rows = total_rows(&fx);
            rows.sort_by_key(|row| row.2);
            assert_eq!(
                rows,
                vec![
                    (Some(other), RecordStatus::Pending, 3),
                    (Some(auth_id), RecordStatus::FinalTotal, 6),
                ]
            );
            assert_eq!(sum(&fx), 9);
            assert_eq!(hydrated(&fx), 9);
            let mut window: Vec<_> = bucket_rows(&fx, 1)
                .into_iter()
                .filter(|row| row.0 != "total:native")
                .map(|row| (row.0, row.1, row.2))
                .collect();
            window.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(
                window,
                vec![
                    ("native".to_owned(), RecordStatus::Confirmed, 25),
                    ("usdc".to_owned(), RecordStatus::Confirmed, 40),
                ]
            );
        }

        /// A checked success finalizes a consumed row, a row whose accounting
        /// expired, and a held claim the decision's own sweep converts.
        /// A success decided while the claim still holds keeps the hold
        /// charged; the later conversion becomes final.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_checked_success_finalizes_every_shape() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for shape in ["consumed", "expired", "converted", "held"] {
                let mut fx = Fx::new();
                let stored = if shape == "converted" { "held" } else { shape };
                let (_, _, auth_id) = decided_total_attempt(&mut fx, 1, stored);
                let attempt = snapshot(&fx, 1);
                let expires = fx.auth(auth_id).expires_ms;
                if shape == "converted" {
                    fx.clock.set(expires);
                }
                fx.recorder()
                    .commit_decision(&decide(&attempt, succeeded()))
                    .unwrap();
                if shape == "held" {
                    assert!(total_rows(&fx).is_empty(), "{shape}");
                    assert_eq!(sum(&fx), 6, "{shape}");
                    fx.clock.set(expires);
                    fx.prune_now();
                }
                assert_eq!(
                    total_rows(&fx),
                    vec![(Some(auth_id), RecordStatus::FinalTotal, 6)],
                    "{shape}"
                );
                assert!(fx.wire().holds.is_empty(), "{shape}");
                assert_eq!(sum(&fx), 6, "{shape}");
                assert_eq!(hydrated(&fx), 6, "{shape}");
            }
        }

        /// At operation capacity, projected released rows are collected and
        /// an anonymous final 2 folds. A success whose projection is owed
        /// keeps its final row of 6. A new operation opens, 2 more admit,
        /// and 1 refuses.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn capacity_reclaims_history_and_folds_final_charges() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            projected_failure(&mut fx);
            let (_, attempt, owed) = decided_total_attempt(&mut fx, 3, "consumed");
            fx.recorder()
                .commit_decision(&decide(
                    &attempt,
                    DecidedTransition::Succeeded(agreed(3, "SUCCESS")),
                ))
                .unwrap();
            fx.store
                .record_authorized(&fx.profile, &[total(2)])
                .unwrap();
            fx.rewrite(|wire| {
                let bucket = super::super::super::store::find_or_insert_bucket(
                    &mut wire.entries,
                    &total_key(),
                );
                let released = bucket
                    .records
                    .iter()
                    .find(|record| record.status == RecordStatus::ProvedUnspent)
                    .unwrap()
                    .clone();
                let mut n = 0_u32;
                while serialized_len(&*wire) <= FILE_THRESHOLD {
                    let bucket = super::super::super::store::find_or_insert_bucket(
                        &mut wire.entries,
                        &total_key(),
                    );
                    for _ in 0..500 {
                        n += 1;
                        let mut copy = released.clone();
                        copy.id = format!("{n:064x}");
                        bucket.records.push(copy);
                    }
                }
            });
            fx.clock.set(past_retention());
            let opened = fx.recorder().open(&request("order-2", canonical(2)));
            assert!(
                matches!(opened, Ok(OpenOutcome::New(_))),
                "history strands the payer: {opened:?}"
            );
            assert_eq!(
                total_rows(&fx),
                vec![(Some(owed), RecordStatus::FinalTotal, 6)]
            );
            let sums: Vec<_> = fx
                .wire()
                .total_sums
                .iter()
                .map(|sum| (sum.bucket.clone(), sum.epoch, sum.amount))
                .collect();
            assert_eq!(sums, vec![("total:native".to_owned(), P7, 2)]);
            assert_eq!(sum(&fx), 8);
            fx.store
                .record_authorized(&fx.profile, &[total(2)])
                .unwrap();
            assert!(matches!(
                fx.store.record_authorized(&fx.profile, &[total(1)]),
                Err(WindowStoreError::PolicyDenied { .. })
            ));
        }

        /// A settled sum at `i128::MAX` beside an old final 1 cannot fold.
        /// The read-only status and recovery views still report the
        /// unrelated attempt and its proof. A checked success then refuses
        /// with the typed detail, appends no audit row, and writes nothing.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_refused_fold_keeps_reads_and_appends_nothing() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            let (handle, decided, _) = decided_total_attempt(&mut fx, 1, "consumed");
            fx.rewrite(|wire| {
                wire.total_sums
                    .push(super::super::super::store::WireTotalSum {
                        scope_specificity: 1,
                        bucket: "total:native".to_owned(),
                        epoch: P7,
                        amount: i128::MAX,
                        settled_until_ms: T0,
                    });
                super::super::super::store::find_or_insert_bucket(&mut wire.entries, &total_key())
                    .records
                    .push(super::super::super::store::WireRecord {
                        ts_ms: T0,
                        amount: 1,
                        epoch: Some(P7),
                        status: RecordStatus::FinalTotal,
                        ..super::super::super::store::WireRecord::confirmed_defaults()
                    });
            });
            fx.clock.set(past_retention());
            let status = OperationStatus::new(&fx.store, &fx.profile);
            let view = status
                .view(&BusinessId::parse("order-1").unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(view.state, OperationState::SentOutcomeUnknown);
            let attempt = snapshot(&fx, 1);
            assert_eq!(
                (
                    attempt.operation_id,
                    &attempt.exposure,
                    attempt.sequence_released
                ),
                (decided.operation_id, &decided.exposure, true)
            );
            assert_eq!(attempt.generation, decided.generation + 1);
            let gen_entry = generation_entry_ref(&fx.profile);
            let counter = || {
                keyring_core::Entry::new(&gen_entry.service, &gen_entry.account)
                    .unwrap()
                    .get_password()
                    .ok()
            };
            let before = (fs::read(fx.store.path()).unwrap(), counter());
            let rows = fx.sink.entries.len();
            let result = fx
                .recorder()
                .commit_decision(&decide(&attempt, succeeded()));
            assert!(
                matches!(&result, Err(WindowStoreError::Invalid { detail })
                    if detail == "a total-budget sum overflows"),
                "{result:?}"
            );
            assert_eq!(fx.sink.entries.len(), rows, "a refused fold appends a row");
            assert_eq!((fs::read(fx.store.path()).unwrap(), counter()), before);
            assert_eq!(
                fx.record(handle.id()).state,
                OperationState::SentOutcomeUnknown
            );
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn intent_total_overflow_precedes_operation_audit() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            decided_total_attempt(&mut fx, 1, "consumed");
            fx.rewrite(|wire| {
                super::super::super::store::total_intent_test_helpers::append_closed_intent(
                    wire, [9; 32], 1, T0,
                );
                wire.total_sums
                    .push(super::super::super::store::WireTotalSum {
                        scope_specificity: 1,
                        bucket: "total:native".into(),
                        epoch: [9; 32],
                        amount: i128::MAX,
                        settled_until_ms: T0,
                    });
            });
            fx.clock.set(past_retention());
            let attempt = snapshot(&fx, 1);
            let before = fs::read(fx.store.path()).unwrap();
            let generation = fx.wire().generation;
            let audit_rows = fx.sink.entries.len();
            let result = fx
                .recorder()
                .commit_decision(&decide(&attempt, succeeded()));
            assert!(
                matches!(result, Err(WindowStoreError::Invalid { ref detail }) if detail == "a total-budget sum overflows")
            );
            assert_eq!(fx.sink.entries.len(), audit_rows);
            assert_eq!(fs::read(fx.store.path()).unwrap(), before);
            assert_eq!(fx.wire().generation, generation);
        }

        /// A checked success whose claim still holds a total of 6 stays when
        /// the terminal-record cap fills. Its hold converts into a final row;
        /// then the record leaves under the cap, and the row folds into 6.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn the_terminal_cap_keeps_a_success_until_its_hold_is_final() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            let (handle, attempt, auth_id) = decided_total_attempt(&mut fx, 1, "held");
            let commit = fx
                .recorder()
                .commit_decision(&decide(&attempt, succeeded()))
                .unwrap();
            fx.recorder()
                .acknowledge_projection(handle.id(), 1, commit)
                .unwrap();
            // A later expired record, cloned under fresh identities, fills
            // the cap; the success is the oldest terminal record.
            fx.clock.set(fx.now() + 1);
            let filler = fx.open_new(&request("filler", canonical(9)));
            fx.recorder()
                .transition(
                    filler.id(),
                    None,
                    OperationState::Expired,
                    &TransitionEvidence::default(),
                )
                .unwrap();
            // Keep the template after its record leaves under the cap.
            let template = fx.record(filler.id());
            // Later copies make the original filler the first eligible eviction.
            fx.clock.set(fx.now() + 1);
            let fill = |fx: &Fx, first: usize, count: usize| {
                fx.rewrite(|wire| {
                    let section = wire.operations.as_mut().unwrap();
                    for n in first..first + count {
                        let mut extra = template.clone();
                        extra.id = OperationId::random();
                        extra.business_id = Some(BusinessId::parse(&format!("fill-{n}")).unwrap());
                        extra.updated_at_ms = fx.now();
                        extra.closed_at_ms = Some(extra.updated_at_ms);
                        section.records.push(extra);
                    }
                });
            };
            let kept = |fx: &Fx| records(&fx.wire()).iter().any(|r| r.id == handle.id());
            fill(&fx, 0, TERMINAL_RECORDS_MAX - 1);
            let terminal = |fx: &Fx| {
                records(&fx.wire())
                    .iter()
                    .filter(|record| record.state.is_terminal())
                    .count()
            };
            assert_eq!(terminal(&fx), TERMINAL_RECORDS_MAX + 1);
            fx.prune_now();
            assert_eq!(terminal(&fx), TERMINAL_RECORDS_MAX);
            assert!(
                records(&fx.wire()).iter().all(|r| r.id != filler.id()),
                "the original filler leaves before the refill"
            );
            assert!(
                kept(&fx),
                "the cap removes the success before its hold is final"
            );
            assert!(total_rows(&fx).is_empty());
            assert_eq!(sum(&fx), 6);
            let expires = fx.auth(auth_id).expires_ms;
            fx.clock.set(expires);
            fx.prune_now();
            assert_eq!(
                total_rows(&fx),
                vec![(Some(auth_id), RecordStatus::FinalTotal, 6)]
            );
            fill(&fx, TERMINAL_RECORDS_MAX, 1);
            fx.prune_now();
            assert!(!kept(&fx), "a final success stays above the cap");
            assert_eq!(
                total_rows(&fx),
                vec![(Some(auth_id), RecordStatus::FinalTotal, 6)]
            );
            fx.clock.set(past_retention());
            fx.prune_now();
            assert!(total_rows(&fx).is_empty());
            let sums: Vec<_> = fx
                .wire()
                .total_sums
                .iter()
                .map(|sum| (sum.epoch, sum.amount))
                .collect();
            assert_eq!(sums, vec![(P7, 6)]);
            assert_eq!(sum(&fx), 6);
        }

        /// A checked success with an acknowledged projection leaves a claimed
        /// total hold of 6. A later consumption turns the hold into a pending
        /// row, which becomes final while the success is retained. Past the
        /// cap and the age limit the row folds into 6 and the record leaves.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_late_consumption_after_a_checked_success_becomes_final() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            let handle = fx.open_new(&request("order-1", canonical(1)));
            let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![total(6)]);
            let started = fx.begin_mint(&handle, &mint).unwrap();
            let minted = started.minted.as_ref().unwrap();
            fx.claim(&mint, minted);
            let envelope: [u8; 32] = Sha256::digest(envelope_text(1)).into();
            let exposure = ExposureIdentity::Classic {
                envelope_sha256: envelope,
                tx_hash: [1 ^ 0x80; 32],
                sequence: 101,
                max_time: T0 / 1_000 + 60,
                receipt: envelope_id(1),
            };
            fx.recorder()
                .expose(handle.id(), started.attempt_index, &exposure, Some(10))
                .unwrap();
            fx.recorder()
                .transition(
                    handle.id(),
                    Some(started.attempt_index),
                    OperationState::SentOutcomeUnknown,
                    &TransitionEvidence::default(),
                )
                .unwrap();
            fx.recorder()
                .record_evidence(
                    handle.id(),
                    started.attempt_index,
                    &EvidenceInput {
                        sequence_released: Some(SequenceReleaseInput {
                            primary_ledger: 90,
                            witness_ledger: 90,
                            min_close_time_ms: T0,
                        }),
                        ..EvidenceInput::default()
                    },
                )
                .unwrap();
            let auth_id = started.authorization_id;
            let decision = decide(&snapshot(&fx, 1), succeeded());
            let commit = fx.recorder().commit_decision(&decision).unwrap();
            fx.recorder()
                .acknowledge_projection(handle.id(), 1, commit)
                .unwrap();
            assert!(fx.auth(auth_id).state.holds(), "the claim still holds");
            assert!(total_rows(&fx).is_empty());
            consume_as(&fx, &mint, minted, 1, envelope);
            assert!(fx.wire().holds.is_empty());
            assert_eq!(
                total_rows(&fx),
                vec![(Some(auth_id), RecordStatus::FinalTotal, 6)]
            );
            let kept = |fx: &Fx| records(&fx.wire()).iter().any(|r| r.id == handle.id());
            assert!(kept(&fx));
            assert_eq!(sum(&fx), 6);
            fx.clock.set(fx.now() + 1);
            let filler = fx.open_new(&request("filler", canonical(9)));
            fx.recorder()
                .transition(
                    filler.id(),
                    None,
                    OperationState::Expired,
                    &TransitionEvidence::default(),
                )
                .unwrap();
            fx.rewrite(|wire| {
                let section = wire.operations.as_mut().unwrap();
                let template = section
                    .records
                    .iter()
                    .find(|record| record.id == filler.id())
                    .unwrap()
                    .clone();
                for n in 0..TERMINAL_RECORDS_MAX {
                    let mut extra = template.clone();
                    extra.id = OperationId::random();
                    extra.business_id = Some(BusinessId::parse(&format!("fill-{n}")).unwrap());
                    section.records.push(extra);
                }
            });
            fx.clock.set(past_retention() + TERMINAL_RETENTION_MS);
            fx.prune_now();
            assert!(!kept(&fx), "a final success stays past the cap and the age");
            assert!(total_rows(&fx).is_empty());
            let sums: Vec<_> = fx
                .wire()
                .total_sums
                .iter()
                .map(|sum| (sum.epoch, sum.amount))
                .collect();
            assert_eq!(sums, vec![(P7, 6)]);
            assert_eq!(sum(&fx), 6);
        }

        /// The clock moves back before any reuse: the hold still counts.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_rollback_before_the_reuse_keeps_the_hold() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let (request, minted) = live_linked_hold(&mut fx);
            fx.clock.set(minted.expires_at_ms + 5);
            fx.clock.set(T0 + 1);
            assert!(matches!(
                fx.store.record_authorized(&fx.profile, &[total(6)]),
                Err(WindowStoreError::PolicyDenied { .. })
            ));
            claim_result(&fx, &request, &minted).unwrap();
            assert_eq!(sum_at(&fx, T0 + 1), 6);
        }

        /// An unlinked hold expires and its capacity is reused: the expiry is
        /// committed with the reuse, so a rolled-back claim refuses and the
        /// next reuses stop at the total.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_rollback_between_two_reuses_keeps_the_expiry() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let fx = Fx::new();
            let request = fx.mint_request(tx(1), fx.fresh_policy(), vec![total(6)]);
            let minted = fx.store.mint_authorization(&fx.profile, &request).unwrap();
            fx.clock.set(minted.expires_at_ms);
            fx.store
                .record_authorized(&fx.profile, &[total(6)])
                .unwrap();
            fx.clock.set(T0 + 1);
            assert!(claim_result(&fx, &request, &minted).is_err());
            fx.store
                .record_authorized(&fx.profile, &[total(4)])
                .unwrap();
            assert!(matches!(
                fx.store.record_authorized(&fx.profile, &[total(1)]),
                Err(WindowStoreError::PolicyDenied { .. })
            ));
            assert_eq!(sum_at(&fx, T0 + 1), 10);
        }

        /// The clock moves back while the expired live hold is claimed: the
        /// claim keeps the hold counted through every later step.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_claim_under_a_rolled_back_clock_stays_counted() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let (request, minted) = live_linked_hold(&mut fx);
            fx.clock.set(minted.expires_at_ms);
            fx.clock.set(T0 + 1);
            claim_result(&fx, &request, &minted).unwrap();
            fx.clock.set(minted.expires_at_ms + 1);
            assert!(matches!(
                fx.store.record_authorized(&fx.profile, &[total(6)]),
                Err(WindowStoreError::PolicyDenied { .. })
            ));
            fx.prune_now();
            assert_eq!(sum_at(&fx, minted.expires_at_ms + 1), 6);
            assert_eq!(hydrated(&fx), 6);
        }

        /// The operation's own step commits the expiry of its hold. Only then
        /// is the capacity reused, and a rolled-back claim refuses.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn an_operation_step_commits_the_expiry_before_reuse() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let (request, minted) = live_linked_hold(&mut fx);
            fx.clock.set(minted.expires_at_ms);
            fx.recorder()
                .lookup(&BusinessId::parse("order-1").unwrap())
                .unwrap();
            assert_eq!(sum_at(&fx, minted.expires_at_ms), 0);
            fx.store
                .record_authorized(&fx.profile, &[total(10)])
                .unwrap();
            fx.clock.set(T0 + 1);
            assert!(claim_result(&fx, &request, &minted).is_err());
            assert_eq!(sum_at(&fx, T0 + 1), 10);
        }

        /// A reset between the expiry and a rolled-back claim: the reset
        /// refuses while the operation is open, and an unlinked expired hold
        /// is released by the reset, after which the claim refuses.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_reset_between_expiry_and_rollback_keeps_the_total() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let mut fx = Fx::new();
            let (_, minted) = live_linked_hold(&mut fx);
            fx.clock.set(minted.expires_at_ms);
            let reset = fx.store.reset(
                &fx.profile,
                &stellar_agent_core::profile::name::profile_name_for_approval(&fx.profile),
                minted.expires_at_ms,
                "repair",
                "reset-1",
                |row| Ok::<_, ()>(signed_by(11, row)),
                |_, _| Ok(()),
            );
            assert!(
                matches!(
                    reset,
                    Err(ResetError::Store {
                        error: WindowStoreError::OperationsOpen { .. },
                        ..
                    })
                ),
                "the reset refuses while the operation is open"
            );

            let fx = Fx::new();
            let request = fx.mint_request(tx(2), fx.fresh_policy(), vec![total(6)]);
            let minted = fx.store.mint_authorization(&fx.profile, &request).unwrap();
            fx.clock.set(minted.expires_at_ms);
            fx.store
                .reset(
                    &fx.profile,
                    &stellar_agent_core::profile::name::profile_name_for_approval(&fx.profile),
                    minted.expires_at_ms,
                    "repair",
                    "reset-2",
                    |row| Ok::<_, ()>(signed_by(11, row)),
                    |_, _| Ok(()),
                )
                .unwrap();
            fx.clock.set(T0 + 1);
            assert!(claim_result(&fx, &request, &minted).is_err());
            fx.store
                .record_authorized(&fx.profile, &[total(10)])
                .unwrap();
            assert_eq!(sum_at(&fx, T0 + 1), 10);
        }

        /// The operation mint refuses a malformed entry before its prechecks
        /// read the pin or the hold timestamps.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn an_operation_mint_checks_the_shape_before_its_prechecks() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            for defect in ["malformed pin", "future timestamp"] {
                let mut fx = Fx::new();
                let handle = fx.open_new(&request("order-1", canonical(1)));
                let mut ts = T0;
                if defect == "malformed pin" {
                    let entry_ref =
                        PinScope::for_profile(fx.store.path(), &fx.profile).pin_entry_ref();
                    keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
                        .unwrap()
                        .set_password("unreadable")
                        .unwrap();
                } else {
                    ts = T0 + 3_600_000;
                }
                let entry = WindowEntry::new(
                    StateKey::new("ops", 1, "native", 86_400),
                    ts,
                    6,
                    WindowLimit::Total {
                        asset: "native".to_owned(),
                        max_stroops: 10,
                    },
                )
                .with_epoch(Some(P7));
                let before = fx.generation();
                let bytes = file_bytes(&fx);
                let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![entry]);
                let result = fx.begin_mint(&handle, &mint);
                assert!(
                    matches!(&result, Err(WindowStoreError::Invalid { detail })
                        if detail == "a total-budget entry's limit and key disagree"),
                    "{defect}: {result:?}"
                );
                assert_eq!(fx.generation(), before, "{defect}");
                assert_eq!(file_bytes(&fx), bytes, "{defect}");
            }
        }

        fn shape_refusal(entry: WindowEntry) {
            let mut fx = Fx::new();
            let handle = fx.open_new(&request("order-1", canonical(1)));
            let before = fx.generation();
            let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![entry]);
            let result = fx.begin_mint(&handle, &mint);
            assert!(
                matches!(&result, Err(WindowStoreError::Invalid { detail })
                    if detail == "a total-budget entry's limit and key disagree"),
                "{result:?}"
            );
            assert_eq!(fx.generation(), before);
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn an_operation_mint_refuses_a_total_limit_on_a_windowed_key() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            shape_refusal(
                WindowEntry::new(
                    StateKey::new("ops", 1, "native", 86_400),
                    T0,
                    6,
                    WindowLimit::Total {
                        asset: "native".to_owned(),
                        max_stroops: 10,
                    },
                )
                .with_epoch(Some(P7)),
            );
        }

        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn an_operation_mint_refuses_an_amount_limit_on_a_total_key() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            shape_refusal(
                WindowEntry::new(
                    total_key(),
                    T0,
                    6,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 10,
                    },
                )
                .with_epoch(Some(P7)),
            );
        }
    }

    /// The destinations a replay of a retained pay record carries, read back
    /// from the committed window.
    mod replay_destinations {
        use super::*;
        use crate::operation_entry::replay_json;
        use stellar_agent_core::approval::{
            ClassicIntent, IntentAsset, IntentBase, IntentPayload, MemoFact,
        };
        use stellar_xdr::WriteXdr as _;

        const G: &str = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI";
        const M_MAX: &str = "MADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP77777777777754MA";

        fn manage_data() -> stellar_xdr::Operation {
            stellar_xdr::Operation {
                source_account: None,
                body: stellar_xdr::OperationBody::ManageData(stellar_xdr::ManageDataOp {
                    data_name: "k".as_bytes().to_vec().try_into().unwrap(),
                    data_value: None,
                }),
            }
        }

        fn envelope_text(operations: Vec<stellar_xdr::Operation>) -> String {
            crate::submit::destination_tests::envelope_for_destinations(operations)
                .to_xdr_base64(stellar_xdr::Limits::none())
                .unwrap()
        }

        fn pay(to: &str) -> stellar_xdr::Operation {
            crate::submit::destination_tests::payment(to)
        }

        fn canonical_pay(destination: &str) -> IntentSlot {
            let intent = ClassicIntent::new(
                IntentBase::new(
                    Caip2::Mainnet.to_string(),
                    G.to_owned(),
                    [7; 32],
                    100,
                    MemoFact::None,
                )
                .unwrap(),
                IntentPayload::Pay {
                    destination: destination.to_owned(),
                    asset: IntentAsset::Native,
                    amount_stroops: 10,
                },
            )
            .unwrap();
            IntentSlot::Canonical {
                intent_digest: *intent.digest().as_bytes(),
                intent: serde_json::to_value(&intent).unwrap(),
            }
        }

        fn envelope_slot(n: u8) -> IntentSlot {
            IntentSlot::Envelope {
                unsigned_envelope_sha256: [n; 32],
                intent_digest: [n ^ 0x0f; 32],
                max_time: 0,
            }
        }

        fn open_pay(
            fx: &mut Fx,
            business_id: &str,
            intent: IntentSlot,
            envelope_xdr: Option<String>,
        ) -> OperationHandle {
            let kind = if matches!(intent, IntentSlot::X402 { .. }) {
                OperationKind::X402Payment
            } else {
                OperationKind::Pay
            };
            let opened = fx
                .recorder()
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse(business_id).unwrap()),
                    tool: if kind == OperationKind::Pay {
                        OperationTool::CliPay
                    } else {
                        OperationTool::X402CreatePayment
                    },
                    kind,
                    intent,
                    envelope_xdr,
                    prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
                    rule_ttl_ms: None,
                })
                .unwrap();
            match opened {
                OpenOutcome::New(handle) => handle,
                other => panic!("expected a new record, got {other:?}"),
            }
        }

        fn view_of(fx: &Fx, store: &PersistedWindowStore, business_id: &str) -> OperationView {
            OperationStatus::new(store, &fx.profile)
                .view(&BusinessId::parse(business_id).unwrap())
                .unwrap()
                .unwrap()
        }

        /// A canonical record before its first envelope replays the
        /// destination of its validated intent. An envelope record replays its
        /// stored envelope's destinations: one shared destination, or the list
        /// of each payment operation when they differ. A non-payment record
        /// and a canonical intent that does not validate carry neither member.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_pay_replay_carries_its_destination() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            let canonical = open_pay(&mut fx, "canonical", canonical_pay(M_MAX), None);
            assert!(fx.record(canonical.id()).envelope_xdr.is_none());
            let replay = replay_json(&view_of(&fx, &fx.store, "canonical"));
            assert_eq!(replay["destination"], M_MAX, "{replay}");
            assert!(replay.get("destinations").is_none(), "{replay}");

            open_pay(
                &mut fx,
                "shared",
                envelope_slot(1),
                Some(envelope_text(vec![pay(M_MAX), pay(M_MAX)])),
            );
            assert_eq!(
                view_of(&fx, &fx.store, "shared").destinations,
                PaymentDestinations::Single(M_MAX.to_owned())
            );
            let replay = replay_json(&view_of(&fx, &fx.store, "shared"));
            assert_eq!(replay["destination"], M_MAX, "{replay}");
            assert!(replay.get("destinations").is_none(), "{replay}");

            open_pay(
                &mut fx,
                "differing",
                envelope_slot(2),
                Some(envelope_text(vec![pay(G), manage_data(), pay(M_MAX)])),
            );
            let replay = replay_json(&view_of(&fx, &fx.store, "differing"));
            assert_eq!(
                replay["destinations"],
                serde_json::json!([
                    { "operation": 0, "destination": G },
                    { "operation": 2, "destination": M_MAX },
                ]),
                "{replay}"
            );
            assert!(replay.get("destination").is_none(), "{replay}");

            open_pay(
                &mut fx,
                "unvalidated",
                IntentSlot::Canonical {
                    intent_digest: [3; 32],
                    intent: serde_json::json!({ "op": "pay", "destination": M_MAX }),
                },
                Some(envelope_text(vec![pay(M_MAX)])),
            );
            open_pay(
                &mut fx,
                "x402",
                IntentSlot::X402 {
                    intent_digest: [4; 32],
                    intent: x402_intent("100"),
                },
                None,
            );
            for business_id in ["unvalidated", "x402"] {
                let view = view_of(&fx, &fx.store, business_id);
                assert_eq!(view.destinations, PaymentDestinations::None);
                let replay = replay_json(&view);
                let keys: Vec<&String> = replay.as_object().unwrap().keys().collect();
                assert_eq!(
                    keys,
                    ["business_id", "next", "operation", "status"],
                    "{business_id}: {replay}"
                );
            }
        }

        /// A record left sending when the process ended before its response
        /// replays from a fresh store on the same file with `next` `wait` and
        /// its destination.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_pay_replay_carries_its_destination_after_a_restart() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            let handle = open_pay(
                &mut fx,
                "sent",
                envelope_slot(5),
                Some(envelope_text(vec![pay(M_MAX)])),
            );
            let mint = fx.mint_request(tx(5), fx.fresh_policy(), vec![]);
            fx.begin_mint(&handle, &mint).unwrap();
            let restarted = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
            let view = view_of(&fx, &restarted, "sent");
            assert_eq!(view.state, OperationState::Sending);
            let replay = replay_json(&view);
            assert_eq!(replay["next"], "wait", "{replay}");
            assert_eq!(replay["destination"], M_MAX, "{replay}");
        }

        /// A tombstone keeps only its intent digest, so its replay carries
        /// neither destination member.
        #[test]
        #[serial(mainnet_clock)]
        #[serial]
        fn a_pay_replay_carries_its_destination_except_a_tombstone() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            let handle = open_pay(
                &mut fx,
                "compacted",
                envelope_slot(6),
                Some(envelope_text(vec![pay(M_MAX)])),
            );
            assert_eq!(
                replay_json(&view_of(&fx, &fx.store, "compacted"))["destination"],
                M_MAX
            );
            fx.rewrite(|wire| {
                let section = wire.operations.as_mut().unwrap();
                let index = section
                    .records
                    .iter()
                    .position(|record| record.id == handle.id())
                    .unwrap();
                let mut record = section.records.remove(index);
                record.state = OperationState::Expired;
                record.closed_at_ms = Some(T0);
                section.tombstones.push(record.tombstone());
            });
            let view = view_of(&fx, &fx.store, "compacted");
            assert!(view.compacted);
            assert_eq!(view.destinations, PaymentDestinations::None);
            let replay = replay_json(&view);
            assert!(replay.get("destination").is_none(), "{replay}");
            assert!(replay.get("destinations").is_none(), "{replay}");
        }
    }

    /// Checked outcomes and sequence-only releases persist durable tagged
    /// pair-release evidence that survives age compaction, cap compaction,
    /// tombstone pruning, reopen, and store reset, while enforcing exact key
    /// coordinates, tagged Unsigned vs LegacySigned isolation, wire-version
    /// upgrades/floors, downgrade rejection, and malformed-index refusal.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    #[allow(
        clippy::too_many_lines,
        reason = "lifecycle test covers compaction, reset, identity and versioning"
    )]
    fn mainnet_pair_release_survives_compaction() {
        use stellar_agent_core::profile::receipt::{
            BeginSubmissionOutcome, EnvelopeIdentity, PairExclusionPolicy, ReceiptStore,
            SequenceReleases as _,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let mut fx = Fx::new();
        let receipts_dir = fx.store.path().parent().unwrap().to_path_buf();
        let receipts = ReceiptStore::open_at(&receipts_dir, "ops").unwrap();

        struct UnsignedTag([u8; 32]);
        impl stellar_agent_core::profile::receipt::SequenceReleases for UnsignedTag {
            fn sequence_released(
                &self,
                _: &stellar_agent_core::profile::receipt::AttemptRef,
            ) -> bool {
                false
            }
            fn unsigned_identity(&self, _: &str, _: i64, _: &str) -> Option<[u8; 32]> {
                Some(self.0)
            }
        }

        let seed_receipt = |store: &ReceiptStore, n: u8, seq: i64| {
            let signed: [u8; 32] = Sha256::digest(envelope_text(n)).into();
            let unsigned = [n; 32];
            let tx_h = [n ^ 0x80; 32];
            let signed_hex = stellar_agent_core::hex::encode(&signed);
            let tx_hex = stellar_agent_core::hex::encode(&tx_h);
            assert!(matches!(
                store
                    .begin_submission_releasing(
                        PairExclusionPolicy::Ordinary,
                        &signed_hex,
                        &tx_hex,
                        SOURCE,
                        seq,
                        0,
                        10,
                        None,
                        &UnsignedTag(unsigned),
                    )
                    .unwrap(),
                BeginSubmissionOutcome::Recorded
            ));
            store.mark_submitted(&signed_hex).unwrap();
            (signed, unsigned, tx_h)
        };

        // 1. Sequence-only release -> NotIncluded -> Expired (seq 101).
        let op_a = fx.open_new(&request("compact-not-inc", canonical(1)));
        fx.not_included_attempt(&op_a, 1);
        let (signed_a, unsigned_a, tx_a) = seed_receipt(&receipts, 1, 101);
        fx.recorder()
            .transition(
                op_a.id(),
                Some(1),
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();

        let matched_exposure = |n: u8, max_time: u64| {
            let signed: [u8; 32] = Sha256::digest(envelope_text(n)).into();
            ExposureIdentity::Classic {
                envelope_sha256: signed,
                tx_hash: [n ^ 0x80; 32],
                sequence: 100 + i64::from(n),
                max_time,
                receipt: stellar_agent_core::hex::encode(&signed),
            }
        };

        // 2. Checked Succeeded WITHOUT prior sequence_released marker (seq 102).
        let op_b = fx.open_new(&request("compact-succ", canonical(2)));
        let req_b = fx.operation_mint_request(&op_b, tx(2), fx.policy(), vec![]);
        let started_b = fx.begin_mint(&op_b, &req_b).unwrap();
        fx.claim(&req_b, started_b.minted.as_ref().unwrap());
        let (signed_b, unsigned_b, tx_b) = seed_receipt(&receipts, 2, 102);
        fx.recorder()
            .expose(op_b.id(), 1, &matched_exposure(2, 0), Some(10))
            .unwrap();
        fx.recorder()
            .transition(
                op_b.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        assert!(fx.record(op_b.id()).attempts[0].sequence_released.is_none());
        let att_b = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&tx_b))
            .unwrap()
            .pop()
            .unwrap();
        let commit_b = fx
            .recorder()
            .commit_decision(&decide(
                &att_b,
                DecidedTransition::Succeeded(agreed(2, "SUCCESS")),
            ))
            .unwrap();
        assert!(
            OperationStatus::new(&fx.store, &fx.profile).pair_released(
                SOURCE,
                102,
                EnvelopeIdentity::Unsigned(unsigned_b),
            ),
            "checked Succeeded decision must publish durable pair release immediately on commit"
        );
        // Idempotent projection acknowledgement survives crash/re-acknowledgement.
        fx.recorder()
            .acknowledge_projection(op_b.id(), 1, commit_b)
            .unwrap();
        fx.recorder()
            .acknowledge_projection(op_b.id(), 1, commit_b)
            .unwrap();

        // 3. Checked Failed WITHOUT prior sequence_released marker (seq 103).
        let op_c = fx.open_new(&request("compact-fail", canonical(3)));
        let req_c = fx.operation_mint_request(&op_c, tx(3), fx.policy(), vec![]);
        let started_c = fx.begin_mint(&op_c, &req_c).unwrap();
        fx.claim(&req_c, started_c.minted.as_ref().unwrap());
        let (_signed_c, unsigned_c, tx_c) = seed_receipt(&receipts, 3, 103);
        fx.recorder()
            .expose(op_c.id(), 1, &matched_exposure(3, 0), Some(10))
            .unwrap();
        fx.recorder()
            .transition(
                op_c.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let att_c = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&tx_c))
            .unwrap()
            .pop()
            .unwrap();
        let commit_c = fx
            .recorder()
            .commit_decision(&decide(
                &att_c,
                DecidedTransition::Failed {
                    outcome: agreed(3, "FAILED"),
                    fee_charged: 100,
                },
            ))
            .unwrap();
        fx.recorder()
            .acknowledge_projection(op_c.id(), 1, commit_c)
            .unwrap();

        // 4. Unreleased sibling (seq 104) stays exposed & unknown.
        let op_d = fx.open_new(&request("compact-unreleased", canonical(4)));
        let req_d = fx.operation_mint_request(&op_d, tx(4), fx.policy(), vec![]);
        let started_d = fx.begin_mint(&op_d, &req_d).unwrap();
        fx.claim(&req_d, started_d.minted.as_ref().unwrap());
        let (_signed_d, _unsigned_d, _tx_d) = seed_receipt(&receipts, 4, 104);
        fx.recorder()
            .expose(op_d.id(), 1, &matched_exposure(4, 0), Some(10))
            .unwrap();
        fx.recorder()
            .transition(
                op_d.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();

        // Cap compaction (>256 terminal records) AND 7-day age compaction + tombstone prune.
        fx.rewrite(|wire| {
            {
                let section = section_mut(wire);
                for i in 0..=u16::try_from(TERMINAL_RECORDS_MAX).unwrap() {
                    section.records.push(terminal_record(i, T0));
                }
            }
            Operations::prune(wire, T0 + 1);
            assert!(
                records(wire).len() <= TERMINAL_RECORDS_MAX + 1,
                "cap compaction must evict excess terminal records"
            );
            // Age compaction past 7 days, then tombstone prune past tombstone retention.
            let after_age = T0 + TERMINAL_RETENTION_MS + 1;
            Operations::prune(wire, after_age);
            let after_tomb = after_age + TOMBSTONE_RETENTION_MS + 1;
            Operations::prune(wire, after_tomb);
            let remaining = section_mut(wire);
            assert!(
                !remaining
                    .records
                    .iter()
                    .any(|r| r.id == op_a.id() || r.id == op_b.id() || r.id == op_c.id()),
                "A/B/C records must be compacted away"
            );
            assert!(
                remaining.tombstones.is_empty(),
                "tombstones must be pruned away"
            );
        });

        // Reopen store after compaction & tombstone pruning.
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
        let status = OperationStatus::new(&reopened, &fx.profile);
        let reopened_receipts = ReceiptStore::open_at(&receipts_dir, "ops").unwrap();
        for (seq, unsigned, signed, fresh_n) in [
            (101, unsigned_a, signed_a, 0x91_u8),
            (102, unsigned_b, signed_b, 0x92_u8),
            (103, unsigned_c, [0x43; 32], 0x93_u8),
        ] {
            assert!(
                status.pair_released(SOURCE, seq, EnvelopeIdentity::Unsigned(unsigned)),
                "released seq {seq} must survive compaction & tombstone prune"
            );
            // Wrong identity kind (LegacySigned vs Unsigned), wrong sequence, wrong source, wrong digest all fail.
            assert!(
                !status.pair_released(SOURCE, seq, EnvelopeIdentity::LegacySigned(signed)),
                "LegacySigned must never release an Unsigned-bearing record"
            );
            assert!(!status.pair_released(SOURCE, seq + 10, EnvelopeIdentity::Unsigned(unsigned)));
            assert!(!status.pair_released(
                "GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H",
                seq,
                EnvelopeIdentity::Unsigned(unsigned),
            ));
            assert!(!status.pair_released(SOURCE, seq, EnvelopeIdentity::Unsigned([0xff; 32])));
            // Fresh independent receipt claim succeeds through real SequenceReleases.
            let fresh_env = stellar_agent_core::hex::encode(&[fresh_n; 32]);
            let fresh_tx = stellar_agent_core::hex::encode(&[fresh_n ^ 0x55; 32]);
            assert!(matches!(
                reopened_receipts
                    .begin_submission_releasing(
                        PairExclusionPolicy::Checked,
                        &fresh_env,
                        &fresh_tx,
                        SOURCE,
                        seq,
                        0,
                        20,
                        None,
                        &status,
                    )
                    .unwrap(),
                BeginSubmissionOutcome::Recorded
            ));
        }
        // Unreleased sibling (seq 104) STILL blocks.
        assert!(matches!(
            reopened_receipts
                .begin_submission_releasing(
                    PairExclusionPolicy::Checked,
                    &"94".repeat(32),
                    &"c4".repeat(32),
                    SOURCE,
                    104,
                    0,
                    20,
                    None,
                    &status,
                )
                .unwrap(),
            BeginSubmissionOutcome::DuplicateSequence(_)
        ));
        // Wrong chain scope (Testnet) releases nothing.
        let testnet = Profile::builder_testnet_named("ops-tn", "s", "a", "n", "a").build();
        assert!(!OperationStatus::new(&reopened, &testnet).pair_released(
            SOURCE,
            101,
            EnvelopeIdentity::Unsigned(unsigned_a),
        ));

        // Open-operation reset still refuses while op_d is SentOutcomeUnknown.
        let reset_refused = reopened.reset(
            &fx.profile,
            "ops",
            T0 + 10_000,
            "repair",
            "req-reset-refused",
            |row| Ok::<_, ()>(signed_by(11, row)),
            |_, _| Ok(()),
        );
        assert!(
            reset_refused.is_err(),
            "open operation must still refuse reset"
        );

        // Now test permitted reset retention: fresh store with a released pair,
        // an expired claimed no-operation owner, and a Cancelled unknown owner.
        let mut rfx = Fx::new();
        // 1. Committed release.
        let op_rel = rfx.open_new(&request("reset-rel", canonical(10)));
        rfx.not_included_attempt(&op_rel, 10);
        rfx.recorder()
            .transition(
                op_rel.id(),
                Some(1),
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
        // 2. Claimed no-operation owner that expires before reset.
        let claimed_req = rfx.mint_request(tx(11), rfx.policy(), vec![]);
        let claimed_minted = rfx
            .store
            .mint_authorization(&rfx.profile, &claimed_req)
            .unwrap();
        rfx.claim(&claimed_req, &claimed_minted);
        // 3. Cancelled unknown owner.
        let op_can = rfx.open_new(&request("reset-can", canonical(12)));
        let mut binding_can = tx(12);
        if let DomainBinding::Transaction { max_time, .. } = &mut binding_can {
            *max_time = Some(T0 / 1_000 + 60);
        }
        let req_can = rfx.operation_mint_request(&op_can, binding_can, rfx.policy(), vec![]);
        let started_can = rfx.begin_mint(&op_can, &req_can).unwrap();
        rfx.claim(&req_can, started_can.minted.as_ref().unwrap());
        let mut exp_can = classic_exposure(12);
        if let ExposureIdentity::Classic { max_time, .. } = &mut exp_can {
            *max_time = T0 / 1_000 + 60;
        }
        rfx.recorder()
            .expose(op_can.id(), 1, &exp_can, Some(10))
            .unwrap();
        rfx.recorder()
            .transition(
                op_can.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        rfx.recorder()
            .transition(
                op_can.id(),
                Some(1),
                OperationState::Cancelled,
                &TransitionEvidence {
                    clear: Some(ClearForm::Timed),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap();

        // Advance past claimed authority expiry and execute permitted reset.
        let reset_now = T0 + APPROVAL_MS + 1;
        rfx.clock.set(reset_now);
        rfx.store
            .reset(
                &rfx.profile,
                "ops",
                reset_now,
                "repair",
                "req-reset-ok",
                |row| Ok::<_, ()>(signed_by(11, row)),
                |_, _| Ok(()),
            )
            .unwrap();
        let after_reset = PersistedWindowStore::at_path(rfx.store.path().to_path_buf());
        let wire_after = after_reset
            .read_for_inspection(&rfx.profile)
            .unwrap()
            .unwrap();
        assert_eq!(
            wire_after.version,
            super::super::store::WIRE_VERSION_PAIR_OWNERSHIP,
            "committed v22 floor must survive reset"
        );
        assert!(
            OperationStatus::new(&after_reset, &rfx.profile).pair_released(
                SOURCE,
                110,
                EnvelopeIdentity::Unsigned([10; 32]),
            ),
            "pair_releases must survive reset"
        );
        assert!(
            wire_after
                .authorizations
                .iter()
                .any(|a| a.id == claimed_minted.id),
            "unresolved claimed no-operation owner must survive reset"
        );
        assert!(
            wire_after
                .authorizations
                .iter()
                .any(|a| a.id == started_can.minted.as_ref().unwrap().id),
            "unresolved Cancelled owner must survive reset"
        );
        // Second reset on empty pair-owned entries still preserves v22 floor.
        let mut empty_v22 = wire_after.clone();
        empty_v22.pair_releases.clear();
        empty_v22.detached_recovery.clear();
        empty_v22.authorizations.clear();
        empty_v22.entries.clear();
        empty_v22.operations = None;
        assert_eq!(
            super::super::store::select_wire_version(&empty_v22, Some(wire_after.version)),
            super::super::store::WIRE_VERSION_PAIR_OWNERSHIP,
            "committed v22 floor must hold even when new fields are empty"
        );

        // Downgrade rejection & malformed pair_releases index validation.
        let mut downgraded = wire_after.clone();
        downgraded.version = super::super::store::WIRE_VERSION_APPROVAL_PROVENANCE;
        assert!(
            super::super::store::check_snapshot(&downgraded).is_err(),
            "v22 pair_releases under v21 must be refused"
        );
        let mut future_ver = wire_after.clone();
        future_ver.version = super::super::store::WIRE_VERSION_MAX + 1;
        assert!(matches!(
            super::super::store::check_snapshot(&future_ver),
            Err(WindowStoreError::UnsupportedVersion)
        ));
        for mut bad in [
            wire_after.clone(),
            wire_after.clone(),
            wire_after.clone(),
            wire_after,
        ] {
            let idx = 0;
            if bad.pair_releases[idx].primary_ledger != 0 {
                // Case 1: zero ledger
                bad.pair_releases[idx].primary_ledger = 0;
                assert!(super::super::store::check_snapshot(&bad).is_err());
            }
            // Case 2: unmatched ledgers when !outcome_checked
            bad.pair_releases[idx].primary_ledger = 10;
            bad.pair_releases[idx].witness_ledger = 11;
            bad.pair_releases[idx].outcome_checked = false;
            assert!(super::super::store::check_snapshot(&bad).is_err());
            // Case 3: empty source
            bad.pair_releases[idx].witness_ledger = 10;
            bad.pair_releases[idx].source.clear();
            assert!(super::super::store::check_snapshot(&bad).is_err());
            // Case 4: non-mainnet chain
            bad.pair_releases[idx].source = SOURCE.to_owned();
            bad.pair_releases[idx].chain = ChainScope::for_chain(Caip2::Testnet);
            assert!(super::super::store::check_snapshot(&bad).is_err());
        }
        let _ = tx_a;
    }

    /// Operator clear leaves the business operation Cancelled and non-resumable,
    /// does not unlock its pair, retains its unknown exposure and authorization across
    /// prune_history, allows checked recovery (including legacy attempt.outcome=Cancelled),
    /// commits truthful decision audit and commit_ids without fabricating a transition,
    /// and projects the checked outcome while keeping the operation Cancelled.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    #[allow(
        clippy::too_many_lines,
        reason = "covers timed/untimed clear, legacy Cancelled, recovery transitions and prune_history"
    )]
    fn cleared_unknown_receipt_remains_recoverable() {
        use stellar_agent_core::profile::receipt::EnvelopeIdentity;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let transitions = [
            (
                "succeeded",
                ClearForm::Timed,
                false,
                DecidedTransition::Succeeded(agreed(21, "SUCCESS")),
            ),
            (
                "failed-untimed",
                ClearForm::Untimed,
                false,
                DecidedTransition::Failed {
                    outcome: agreed(21, "FAILED"),
                    fee_charged: 100,
                },
            ),
            (
                "not-included-legacy-cancelled",
                ClearForm::Timed,
                true,
                DecidedTransition::NotIncluded(proof()),
            ),
        ];

        for (label, form, legacy_attempt_cancelled, transition) in transitions {
            let mut fx = Fx::new();
            let bid = format!("cleared-rec-{label}");
            let handle = fx.open_new(&request(&bid, canonical(21)));
            let timed_bound = matches!(form, ClearForm::Timed).then_some(T0 / 1_000 + 60);
            let mut binding_21 = tx(21);
            if let DomainBinding::Transaction { max_time, .. } = &mut binding_21 {
                *max_time = timed_bound;
            }
            let mut req =
                fx.operation_mint_request(&handle, binding_21, fx.policy(), vec![hold(50)]);
            req.native_reservation = Some(super::super::ledger::NativeReservation {
                debit_stroops: 10_000_000,
                fee_stroops: 100,
            });
            let started = fx.begin_mint(&handle, &req).unwrap();
            let minted = started.minted.unwrap();
            fx.claim(&req, &minted);
            let signed_21: [u8; 32] = Sha256::digest(envelope_text(21)).into();
            let exp_21 = ExposureIdentity::Classic {
                envelope_sha256: signed_21,
                tx_hash: [21 ^ 0x80; 32],
                sequence: 121,
                max_time: timed_bound.unwrap_or(0),
                receipt: stellar_agent_core::hex::encode(&signed_21),
            };
            fx.recorder()
                .expose(handle.id(), 1, &exp_21, Some(10))
                .unwrap();
            fx.recorder()
                .transition(
                    handle.id(),
                    Some(1),
                    OperationState::SentOutcomeUnknown,
                    &TransitionEvidence::default(),
                )
                .unwrap();
            fx.recorder()
                .transition(
                    handle.id(),
                    Some(1),
                    OperationState::Cancelled,
                    &TransitionEvidence {
                        clear: Some(form),
                        ..TransitionEvidence::default()
                    },
                )
                .unwrap();
            if legacy_attempt_cancelled {
                fx.rewrite(|wire| {
                    wire.operations.as_mut().unwrap().records[0].attempts[0].outcome =
                        Some(OperationState::Cancelled);
                });
            }

            // Clear alone does NOT release pair and leaves business op Cancelled & non-resumable.
            let view_before = OperationStatus::new(&fx.store, &fx.profile)
                .view(&BusinessId::parse(&bid).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(view_before.state, OperationState::Cancelled, "{label}");
            assert!(!view_before.state.resumes(), "{label}");
            assert_eq!(
                crate::operation_entry::replay_next(&view_before),
                "none",
                "{label}"
            );
            assert!(
                !OperationStatus::new(&fx.store, &fx.profile).pair_released(
                    SOURCE,
                    121,
                    EnvelopeIdentity::Unsigned([21; 32]),
                ),
                "{label}: clear alone must not release pair"
            );
            // Second distinct operation at same pair is refused at mint.
            let mut b_binding = tx(22);
            if let DomainBinding::Transaction { sequence, .. } = &mut b_binding {
                *sequence = 121;
            }
            let b_req = fx.mint_request(b_binding.clone(), fx.policy(), vec![]);
            assert!(
                matches!(
                    fx.store.mint_authorization(&fx.profile, &b_req),
                    Err(WindowStoreError::DuplicateSequence { tx_hash }) if tx_hash == [21 ^ 0x80; 32]
                ),
                "{label}: cleared unknown exposure must still block same-pair mint"
            );

            // prune_history at age boundary must retain cleared unresolved authorization
            // despite clear having installed a native release row.
            fx.rewrite(|wire| {
                let auth = wire
                    .authorizations
                    .iter()
                    .find(|a| a.id == minted.id)
                    .unwrap();
                assert!(
                    auth.native_release.is_some(),
                    "{label}: clear writes native release"
                );
                super::super::ledger::prune_history(
                    wire,
                    T0 + RETENTION_MS + 10_000,
                    T0 + RETENTION_MS + 10_000,
                );
                assert!(
                    wire.authorizations.iter().any(|a| a.id == minted.id),
                    "{label}: prune_history must retain unresolved cleared authorization"
                );
            });

            // Unknown exposure remains selectable for checked recovery.
            let snap = OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(Some(&[21 ^ 0x80; 32]))
                .unwrap();
            assert_eq!(
                snap.len(),
                1,
                "{label}: cleared unknown exposure must be selectable"
            );

            // Sequence-only evidence on Cancelled op releases pair while keeping outcome obligation & Cancelled state.
            if matches!(transition, DecidedTransition::NotIncluded(_)) {
                fx.recorder()
                    .record_evidence(
                        handle.id(),
                        1,
                        &EvidenceInput {
                            sequence_released: Some(SequenceReleaseInput {
                                primary_ledger: 300,
                                witness_ledger: 300,
                                min_close_time_ms: T0,
                            }),
                            ..EvidenceInput::default()
                        },
                    )
                    .unwrap();
                assert_eq!(fx.record(handle.id()).state, OperationState::Cancelled);
                // Authorization must still survive prune_history while outcome obligation remains.
                fx.rewrite(|wire| {
                    super::super::ledger::prune_history(
                        wire,
                        T0 + RETENTION_MS + 10_000,
                        T0 + RETENTION_MS + 10_000,
                    );
                    assert!(
                        wire.authorizations.iter().any(|a| a.id == minted.id),
                        "{label}: sequence-only release must keep authorization until outcome resolves"
                    );
                });
            }

            let history_before = fx.record(handle.id()).history.clone();
            let audit_before = fx.sink.entries.len();
            let attempt = OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(Some(&[21 ^ 0x80; 32]))
                .unwrap()
                .pop()
                .unwrap();
            let commit = fx
                .recorder()
                .commit_decision(&decide(&attempt, transition.clone()))
                .unwrap();

            // Reopen and verify Cancelled state/history preserved, commit_ids updated,
            // truthful decision audit emitted without fabricated SentOutcomeUnknown->to transition.
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
            let wire_after = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
            let rec_after = wire_after
                .operations
                .as_ref()
                .unwrap()
                .records
                .iter()
                .find(|r| r.id == handle.id())
                .unwrap();
            assert_eq!(
                rec_after.state,
                OperationState::Cancelled,
                "{label}: Cancelled must stay sticky"
            );
            assert_eq!(
                rec_after.history, history_before,
                "{label}: history must stay unchanged"
            );
            assert!(
                rec_after.commit_ids.contains(&commit),
                "{label}: decision commit must be recorded in commit_ids"
            );
            let new_audits: Vec<_> = fx.sink.entries[audit_before..]
                .iter()
                .map(|entry| serde_json::to_value(entry).unwrap())
                .collect();
            assert!(
                new_audits
                    .iter()
                    .all(|row| row["from_state"] != "sent_outcome_unknown"
                        && row["to_state"] != "cancelled"),
                "{label}: must not fabricate SentOutcomeUnknown->final transition or duplicate clear row: {new_audits:?}"
            );
            assert!(
                new_audits.iter().any(|row| {
                    row["decision_reason"]
                        .as_str()
                        .is_some_and(|reason| reason.contains(&commit.to_hex()))
                }),
                "{label}: must emit truthful decision audit row with commit_id: {new_audits:?}"
            );
            let view_after = OperationStatus::new(&reopened, &fx.profile)
                .view(&BusinessId::parse(&bid).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(view_after.state, OperationState::Cancelled, "{label}");
            assert!(!view_after.state.resumes(), "{label}");
            assert_eq!(
                crate::operation_entry::replay_next(&view_after),
                "none",
                "{label}"
            );

            // Projection uses checked attempt decision despite Cancelled state.
            let owed = OperationStatus::new(&reopened, &fx.profile)
                .committed_decisions(Some(&[21 ^ 0x80; 32]))
                .unwrap();
            assert_eq!(
                owed.len(),
                1,
                "{label}: projection must be owed for recovered Cancelled op"
            );
            assert_eq!(owed[0].commit_id, commit, "{label}");
            assert!(!owed[0].projected, "{label}");
            fx.recorder()
                .acknowledge_projection(handle.id(), 1, commit)
                .unwrap();
            let after_ack = OperationStatus::new(&reopened, &fx.profile)
                .committed_decisions(Some(&[21 ^ 0x80; 32]))
                .unwrap();
            assert_eq!(after_ack.len(), 1, "{label}");
            assert!(
                after_ack[0].projected,
                "{label}: projection must be acknowledged"
            );

            // Durable pair release now admits a fresh independent operation B at seq 121.
            assert!(
                OperationStatus::new(&reopened, &fx.profile).pair_released(
                    SOURCE,
                    121,
                    EnvelopeIdentity::Unsigned([21; 32]),
                ),
                "{label}: checked decision must publish durable pair release"
            );
            assert!(
                reopened.mint_authorization(&fx.profile, &b_req).is_ok(),
                "{label}: fresh independent B must now be admitted"
            );
        }
    }

    /// Aged pre-v22 settled rows backfill verified pair releases before
    /// ordinary pruning and reset so durable proof survives, while a row whose
    /// backfill fails stays retained across both pruning and reset.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn aged_pre_v22_settled_backfills_before_pruning_and_retains_on_failure() {
        use stellar_agent_core::profile::receipt::EnvelopeIdentity;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let matched_exposure = |n: u8| {
            let signed: [u8; 32] = Sha256::digest(envelope_text(n)).into();
            ExposureIdentity::Classic {
                envelope_sha256: signed,
                tx_hash: [n ^ 0x80; 32],
                sequence: 100 + i64::from(n),
                max_time: 0,
                receipt: stellar_agent_core::hex::encode(&signed),
            }
        };

        let seed_settled_pre_v22 = |fx: &mut Fx, n_ok: u8, n_bad: u8| {
            let mut ids = Vec::new();
            for (label, n) in [("pre-v22-ok", n_ok), ("pre-v22-bad", n_bad)] {
                let op = fx.open_new(&request(label, canonical(n)));
                let req = fx.operation_mint_request(&op, tx(n), fx.policy(), vec![]);
                let started = fx.begin_mint(&op, &req).unwrap();
                let minted = started.minted.as_ref().unwrap();
                let auth_id = minted.id;
                fx.claim(&req, minted);
                let signed: [u8; 32] = Sha256::digest(envelope_text(n)).into();
                fx.store
                    .consume_authorization(
                        &fx.profile,
                        auth_id,
                        &fx.consume_expect(&req, minted),
                        &super::super::ledger::ConsumptionBinding::Transaction(
                            super::super::ledger::SubmissionBinding {
                                destinations: Default::default(),
                                chain_scope: Some(ChainScope::for_chain(fx.profile.chain_id)),
                                fee_bump: None,
                                envelope_hash: signed,
                                tx_hash: [n ^ 0x80; 32],
                                source: SOURCE.to_owned(),
                                sequence: 100 + i64::from(n),
                                max_time: 0,
                                pending_since_ms: T0,
                                submission_ledger: 10,
                                submission_anchor: None,
                            },
                        ),
                    )
                    .unwrap();
                fx.recorder()
                    .expose(op.id(), 1, &matched_exposure(n), Some(10))
                    .unwrap();
                fx.recorder()
                    .transition(
                        op.id(),
                        Some(1),
                        OperationState::SentOutcomeUnknown,
                        &TransitionEvidence::default(),
                    )
                    .unwrap();
                let tx_h = [n ^ 0x80; 32];
                let att = OperationStatus::new(&fx.store, &fx.profile)
                    .outcome_snapshot(Some(&tx_h))
                    .unwrap()
                    .pop()
                    .unwrap();
                let commit = fx
                    .recorder()
                    .commit_decision(&decide(
                        &att,
                        DecidedTransition::Succeeded(agreed(n, "SUCCESS")),
                    ))
                    .unwrap();
                fx.recorder()
                    .acknowledge_projection(op.id(), 1, commit)
                    .unwrap();
                ids.push((op.id(), auth_id, n));
            }
            let (ok_op, ok_auth, _) = ids[0];
            let (bad_op, bad_auth, _) = ids[1];
            // Rewrite into a pre-v22 snapshot carrying ReleaseClass::Settled without
            // pair_releases; corrupt the second operation's exposure source so its
            // backfill refuses.
            fx.rewrite(|wire| {
                wire.version = super::super::store::WIRE_VERSION_APPROVAL_PROVENANCE;
                wire.pair_releases.clear();
                wire.detached_recovery.clear();
                for auth in &mut wire.authorizations {
                    auth.pair_owned = false;
                    if let DomainBinding::Transaction { max_time, .. } = &mut auth.binding {
                        *max_time = None;
                    }
                }
                for row in wire.entries.iter_mut().flat_map(|b| &mut b.records) {
                    row.unsigned_envelope_sha256 = None;
                    row.signed_envelope_sha256 = None;
                }
                if let Some(section) = wire.operations.as_mut()
                    && let Some(bad) = section.records.iter_mut().find(|r| r.id == bad_op)
                    && let Some(exposure) = bad.attempts[0].exposure.as_mut()
                {
                    exposure.source = Some(
                        stellar_strkey::ed25519::PublicKey([0x77; 32])
                            .to_string()
                            .to_string(),
                    );
                }
            });
            ((ok_op, ok_auth), (bad_op, bad_auth))
        };

        // 1. Ordinary pruning past retention backfills verified proof and keeps
        //    the row whose backfill fails.
        let mut fx_prune = Fx::new();
        let ((ok_op, ok_auth), (bad_op, bad_auth)) = seed_settled_pre_v22(&mut fx_prune, 31, 32);
        let aged = T0 + TERMINAL_RETENTION_MS + super::super::store::RETENTION_MS + 10_000;
        fx_prune.clock.set(aged);
        fx_prune
            .store
            .record_and_persist(&fx_prune.profile, &[])
            .unwrap();
        let wire_pruned = fx_prune
            .store
            .read_for_inspection(&fx_prune.profile)
            .unwrap()
            .unwrap();
        assert!(
            wire_pruned.pair_releases.iter().any(|release| {
                release.source == SOURCE
                    && release.sequence == 131
                    && release.identity == EnvelopeIdentity::Unsigned([31; 32])
                    && release.outcome_checked
            }),
            "ordinary pruning must backfill verified pre-v22 checked decisions before dropping material"
        );
        assert!(
            !wire_pruned.authorizations.iter().any(|a| a.id == ok_auth),
            "verified backfilled settled authorization leaves on pruning"
        );
        assert!(
            !records(&wire_pruned).iter().any(|r| r.id == ok_op),
            "verified backfilled settled operation compacts on pruning"
        );
        assert!(
            !wire_pruned
                .pair_releases
                .iter()
                .any(|release| release.sequence == 132),
            "failed backfill must write no pair release"
        );
        assert!(
            wire_pruned.authorizations.iter().any(|a| a.id == bad_auth),
            "failed backfill must keep the settled authorization across pruning"
        );
        assert!(
            records(&wire_pruned).iter().any(|r| r.id == bad_op),
            "failed backfill must keep the settled operation across pruning"
        );

        // 2. Permitted reset backfills verified proof into the successor and
        //    retains the row whose backfill fails.
        let mut fx_reset = Fx::new();
        let ((_ok_op2, ok_auth2), (_bad_op2, bad_auth2)) =
            seed_settled_pre_v22(&mut fx_reset, 33, 34);
        let reset_at = T0 + APPROVAL_MS + 1;
        fx_reset.clock.set(reset_at);
        fx_reset
            .store
            .reset(
                &fx_reset.profile,
                "ops",
                reset_at,
                "repair",
                "req-pre-v22-reset",
                |row| Ok::<_, ()>(signed_by(11, row)),
                |_, _| Ok(()),
            )
            .unwrap();
        let wire_reset = fx_reset
            .store
            .read_for_inspection(&fx_reset.profile)
            .unwrap()
            .unwrap();
        assert!(
            wire_reset.pair_releases.iter().any(|release| {
                release.source == SOURCE
                    && release.sequence == 133
                    && release.identity == EnvelopeIdentity::Unsigned([33; 32])
                    && release.outcome_checked
            }),
            "reset must preserve backfilled pre-v22 checked pair release in successor"
        );
        assert!(
            !wire_reset.authorizations.iter().any(|a| a.id == ok_auth2),
            "verified backfilled settled authorization leaves on reset"
        );
        assert!(
            !wire_reset
                .pair_releases
                .iter()
                .any(|release| release.sequence == 134),
            "failed backfill must write no pair release on reset"
        );
        assert!(
            wire_reset.authorizations.iter().any(|a| a.id == bad_auth2),
            "failed backfill must keep the settled authorization across reset"
        );
    }

    /// `write_detached_recovery` rejects a checked outcome whose signed
    /// envelope digest disagrees with the subject's authenticated signed
    /// digest before writing any pair release or detached record.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn write_detached_recovery_rejects_mismatched_signed_envelope() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let mut fx = Fx::new();
        let signed_a: [u8; 32] = Sha256::digest(envelope_text(40)).into();
        let tx_a = [40 ^ 0x80; 32];
        let signed_hex = stellar_agent_core::hex::encode(&signed_a);
        let tx_hex = stellar_agent_core::hex::encode(&tx_a);
        fx.store.record_and_persist(&fx.profile, &[]).unwrap();
        fx.rewrite(|wire| {
            wire.entries.push(super::super::store::WireBucket {
                scope_specificity: 1,
                bucket: "native".to_owned(),
                window_secs: 86_400,
                records: vec![super::super::store::WireRecord {
                    id: signed_hex.clone(),
                    tx_hash: tx_hex.clone(),
                    source: SOURCE.to_owned(),
                    sequence: 140,
                    max_time: 0,
                    pending_since_ms: T0,
                    ts_ms: T0,
                    amount: 50,
                    status: super::super::store::RecordStatus::Exposure,
                    chain_scope: Some(ChainScope::for_chain(fx.profile.chain_id)),
                    ..super::super::store::WireRecord::confirmed_defaults()
                }],
            });
        });

        let (generation, subjects) = OperationStatus::new(&fx.store, &fx.profile)
            .detached_snapshot(Some(&tx_a))
            .unwrap();
        assert_eq!(subjects.len(), 1);
        let subject = &subjects[0];
        assert_eq!(subject.signed, Some(signed_a));

        let mut wrong_outcome = agreed(40, "SUCCESS");
        wrong_outcome.envelope_xdr_sha256 = [0xEE; 32];
        assert_ne!(wrong_outcome.envelope_xdr_sha256, signed_a);

        let run = super::super::WireRecoveryRun {
            version: 1,
            exposure: subject.recovery_binding().unwrap(),
            phase: super::super::RecoveryRunPhase::Resolved,
            run_started_ms: T0,
            run_deadline_ms: T0 + 20_000,
            automatic_runs: 1,
            consecutive_stops: 0,
            stop: None,
            scan: None,
        };
        let proof = super::super::recovery::CheckedSubjectDecision {
            subject: subject.key,
            generation,
            digest: [0x94; 32],
            ledgers: (50, 50),
            transition: Some(DecidedTransition::Succeeded(wrong_outcome)),
            sequence: None,
        };
        let err = fx
            .recorder()
            .write_detached_recovery(generation, subject, &run, Some(&proof))
            .unwrap_err();
        assert!(
            matches!(&err, WindowStoreError::Invalid { detail } if detail.contains("another signed envelope")),
            "expected signed-envelope mismatch refusal, got {err:?}"
        );
        let wire_after = fx.store.read_for_inspection(&fx.profile).unwrap().unwrap();
        assert!(
            wire_after.pair_releases.is_empty(),
            "rejected signed mismatch must write no pair release"
        );
        assert!(
            wire_after.detached_recovery.is_empty(),
            "rejected signed mismatch must write no detached recovery record"
        );
    }

    /// Non-mainnet snapshots do not backfill mainnet checked pair releases during pruning.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn testnet_prune_skips_pair_release_backfill() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let mut fx = Fx::new();
        let n: u8 = 45;
        let op = fx.open_new(&request("testnet-skip-backfill", canonical(n)));
        let req = fx.operation_mint_request(&op, tx(n), fx.policy(), vec![]);
        let started = fx.begin_mint(&op, &req).unwrap();
        let minted = started.minted.as_ref().unwrap();
        let auth_id = minted.id;
        fx.claim(&req, minted);
        let signed: [u8; 32] = Sha256::digest(envelope_text(n)).into();
        fx.store
            .consume_authorization(
                &fx.profile,
                auth_id,
                &fx.consume_expect(&req, minted),
                &super::super::ledger::ConsumptionBinding::Transaction(
                    super::super::ledger::SubmissionBinding {
                        destinations: Default::default(),
                        chain_scope: Some(ChainScope::for_chain(fx.profile.chain_id)),
                        fee_bump: None,
                        envelope_hash: signed,
                        tx_hash: [n ^ 0x80; 32],
                        source: SOURCE.to_owned(),
                        sequence: 100 + i64::from(n),
                        max_time: 0,
                        pending_since_ms: T0,
                        submission_ledger: 10,
                        submission_anchor: None,
                    },
                ),
            )
            .unwrap();
        fx.recorder()
            .expose(
                op.id(),
                1,
                &ExposureIdentity::Classic {
                    envelope_sha256: signed,
                    tx_hash: [n ^ 0x80; 32],
                    sequence: 100 + i64::from(n),
                    max_time: 0,
                    receipt: stellar_agent_core::hex::encode(&signed),
                },
                Some(10),
            )
            .unwrap();
        fx.recorder()
            .transition(
                op.id(),
                Some(1),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let tx_h = [n ^ 0x80; 32];
        let att = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&tx_h))
            .unwrap()
            .pop()
            .unwrap();
        let commit = fx
            .recorder()
            .commit_decision(&decide(
                &att,
                DecidedTransition::Succeeded(agreed(n, "SUCCESS")),
            ))
            .unwrap();
        fx.recorder()
            .acknowledge_projection(op.id(), 1, commit)
            .unwrap();

        let mut wire = fx.store.read_for_inspection(&fx.profile).unwrap().unwrap();
        let testnet = ChainScope::for_chain(Caip2::Testnet);
        wire.chain_scope = Some(testnet);
        wire.pair_releases.clear();
        for auth in &mut wire.authorizations {
            auth.chain = Caip2::Testnet;
            if let Some(super::super::ledger::ConsumptionBinding::Transaction(sub)) =
                &mut auth.consumption
            {
                sub.chain_scope = Some(testnet);
            }
        }
        for row in wire.entries.iter_mut().flat_map(|b| &mut b.records) {
            row.chain_scope = Some(testnet);
        }
        super::super::store::prune_lifecycle(
            &mut wire,
            T0 + TERMINAL_RETENTION_MS + super::super::store::RETENTION_MS + 10_000,
        );
        assert!(
            wire.pair_releases.is_empty(),
            "non-mainnet pruning must not backfill pair_releases: {:?}",
            wire.pair_releases
        );
    }

    /// Linked provenance requires both the transaction hash and the envelope
    /// identity to match: a matching transaction hash with an unrelated
    /// envelope cannot borrow the linked standard operation's provenance and
    /// falls back to unlinked protection evidence (`Ambiguous`).
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn linked_provenance_requires_matching_envelope() {
        use super::super::exposure_origin::ExposureOrigin;
        use stellar_agent_core::profile::ProtectionSetting;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        keyring_mock::install().unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let build = |setting: ProtectionSetting| {
            let mut profile = Profile::builder_testnet_named(
                "linked-env",
                "s-linked-env",
                "acct",
                "n-svc",
                "n-acct",
            )
            .protections(setting)
            .build();
            profile.audit_log_path = audit_path.clone();
            profile
        };

        let mut fx = Fx::with_profile(dir, build(ProtectionSetting::Standard), None);
        let window_key = fx.profile.policy_window_state_key_id.clone();

        // Seed one standard-origin exposed operation with (tx_hash, envelope_a).
        let tx_hash = [0x41; 32];
        let envelope_a = [0xa1; 32];
        let envelope_b = [0xb2; 32];
        let tx_hex = stellar_agent_core::hex::encode(&tx_hash);
        let env_a_hex = stellar_agent_core::hex::encode(&envelope_a);
        let env_b_hex = stellar_agent_core::hex::encode(&envelope_b);

        let std_handle = fx.open_new(&request("std-linked", canonical(1)));
        let std_mint = fx.operation_mint_request(
            &std_handle,
            DomainBinding::Transaction {
                unsigned_envelope_sha256: envelope_a,
                tx_hash,
                source: SOURCE.to_owned(),
                sequence: 101,
                max_time: None,
            },
            fx.policy(),
            vec![],
        );
        let std_started = fx.begin_mint(&std_handle, &std_mint).unwrap();
        fx.claim(&std_mint, std_started.minted.as_ref().unwrap());
        fx.recorder()
            .expose(
                std_handle.id(),
                std_started.attempt_index,
                &ExposureIdentity::Classic {
                    envelope_sha256: envelope_a,
                    tx_hash,
                    sequence: 101,
                    max_time: 0,
                    receipt: env_a_hex.clone(),
                },
                Some(10),
            )
            .unwrap();
        fx.recorder()
            .transition(
                std_handle.id(),
                Some(std_started.attempt_index),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .unwrap();

        // Switch to protected and seed a protected operation so the window
        // retains protection evidence, then switch back to standard.
        fx.profile = build(ProtectionSetting::MainnetEquivalent);
        fx.profile.policy_window_state_key_id = window_key.clone();
        let _prot_handle = fx.open_new(&request("prot-evidence", canonical(2)));
        fx.profile = build(ProtectionSetting::Standard);
        fx.profile.policy_window_state_key_id = window_key;

        let wire = fx.wire();
        let matched = linked_provenance(&wire, &tx_hash, &env_a_hex);
        assert!(
            matched.is_some_and(|p| p.requirements().is_ok_and(|r| !r.is_protected())),
            "matching hash and envelope resolves linked standard provenance: {matched:?}"
        );
        assert_eq!(
            linked_provenance(&wire, &tx_hash, &env_b_hex),
            None,
            "matching hash with unrelated envelope links nothing"
        );
        assert_eq!(
            fx.store
                .exposure_origin(&fx.profile, &tx_hex, &env_a_hex)
                .unwrap(),
            ExposureOrigin::Established(fx.profile.protection_requirements()),
            "matching hash and envelope keeps standard provenance"
        );
        assert_eq!(
            fx.store
                .exposure_origin(&fx.profile, &tx_hex, &env_b_hex)
                .unwrap(),
            ExposureOrigin::Ambiguous,
            "a matching hash cannot borrow an unrelated envelope's provenance"
        );
    }

    include!("budget_tests.rs");
}
