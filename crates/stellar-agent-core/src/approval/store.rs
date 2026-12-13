//! Pending approval store — TOML-file-backed, single-writer, atomic-write.
//!
//! Provides [`PendingApproval`] (the pending-approval data structure),
//! [`ApprovalKind`] (the discriminator enum), and [`PendingApprovalStore`]
//! (the file-backed store with exclusive file lock).
//!
//! # Storage layout
//!
//! Entries are persisted at `<dir>/<profile>.toml` as a flat TOML array:
//!
//! ```toml
//! [[pending]]
//! approval_nonce = "..."
//! process_uid    = "1000"
//! created_at_unix_ms = 0
//! expires_at_unix_ms = 99999
//!
//! # PaymentSimulated arm — flat fields:
//! envelope_xdr_b64 = "..."
//! envelope_sha256_hex = "..."
//! summary_to = "G..."
//! summary_amount_stroops = 1000000
//! summary_asset = "XLM"
//! summary_simulated_fee_stroops = 100
//! summary_simulated_seq_num = 1
//!
//! # SignWithPasskey arm — nested table (never present in PaymentSimulated entries):
//! [pending.sign_with_passkey]
//! auth_digest = [0, 1, ...]
//! credential_id = [0, 1, ...]
//! smart_account_redacted = "CAAAA...BBBBB"
//! rule_ids = [1, 2]
//! csrf_token = [0, 1, ...]
//!
//! # RegisterPasskey arm — nested table:
//! [pending.register_passkey]
//! smart_account_redacted = "CAAAA...BBBBB"
//! rule_ids = [1, 2]
//! csrf_token = [0, 1, ...]
//! rp_id = "localhost"
//! user_handle = [0, 1, ...]
//! ```
//!
//! # `TrustlineClawbackOptIn` sub-table
//!
//! ```toml
//! [pending.trustline_clawback_opt_in]
//! network = "stellar:testnet"
//! code = "USDC"
//! issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
//! ```
//!
//! # Legacy format compatibility
//!
//! TOML files that contain only flat payment-summary fields on the `[[pending]]`
//! entry (no `sign_with_passkey` sub-table) load cleanly as
//! `ApprovalKind::PaymentSimulated { ... }` via a custom `Deserialize`
//! implementation on [`PendingApproval`] that routes flat fields into the
//! `PaymentSimulated` arm when no sub-table is present.
//!
//! # Whole-file parse: no partial-file recovery
//!
//! `[[pending]]` is deserialised as one `Vec<PendingApproval>` in a single
//! pass.  A structurally-invalid entry anywhere in the array — an
//! unrecognised nonce shape, a cross-kind field-contamination violation, a
//! failed construction-time invariant — fails the ENTIRE file's load;
//! `PendingApprovalStore::open` never returns a store holding only the
//! well-formed entries with the bad one silently dropped.  This is a known
//! property of the current format, not a guarantee this module has ever
//! offered otherwise; see `one_contaminated_entry_fails_whole_multi_entry_store_load`
//! in this module's tests for the characterisation test.  It also means every
//! cross-kind contamination check must be conservative.  Listing a field a
//! kind legitimately carries takes down every OTHER pending entry in the same
//! file the moment one entry of that kind is genuinely attested.  An example
//! is `attestation_blob_b64` on an attested `ClaimSimulated`,
//! `RuleProposalSimulated`, or `TrustlineClawbackOptIn` entry.
//!
//! # Single-writer invariant
//!
//! An exclusive advisory lock is held on a sidecar `.lock` file
//! (`<profile>.toml.lock`) for the lifetime of [`PendingApprovalStore`].  A
//! second opener receives [`ApprovalError::WriterLocked`] immediately.
//!
//! # Atomic writes
//!
//! All mutations persist via `tempfile::NamedTempFile` + `persist()` (rename)
//! in the same parent directory.  On Unix, the parent directory is opened and
//! fsynced after rename to commit the directory entry; this step is skipped
//! on Windows, where opening a directory as a file requires
//! `FILE_FLAG_BACKUP_SEMANTICS` (not set by the stable `std::fs::File::open`
//! API) and fails with `ERROR_ACCESS_DENIED`.  File permissions are `0o600` on
//! Unix.
//!
//! # Security
//!
//! The storage file is NOT a security boundary — integrity is provided by the
//! HMAC-keyed `attestation_blob` (PaymentSimulated) or the pre-verified
//! `passkey_assertion` (SignWithPasskey), not by the file.  An attacker who
//! removes an entry forces the user to re-run the approval flow; they cannot
//! forge an attestation or assertion.  A tampered `approval_nonce` with
//! non-base64url or incorrect length is rejected on `open` via a custom
//! `#[serde(deserialize_with)]` validator.

use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::file_lock::HeldFileLock;

use super::assertion_input::{AssertionInput, validate_signature_compact};
use super::attestation::AttestedApprover;
use super::error::ApprovalError;
use super::presence::MainnetPresenceReceipt;
use super::registration_input::{
    CREDENTIAL_ID_MAX_BYTES, CREDENTIAL_ID_MIN_BYTES, RegistrationInput,
    validate_registration_input_invariants,
};
use super::rule_proposal::{ContextRuleProposalSnapshot, validate_context_rule_proposal_snapshot};
use super::subject::SubjectKind;

// ─────────────────────────────────────────────────────────────────────────────
// TTL constant
// ─────────────────────────────────────────────────────────────────────────────

/// Default approval TTL: 24 hours in milliseconds.
pub const DEFAULT_TTL_MS: u64 = 86_400_000;

/// The payee, the amount and the token contract of an x402 transfer.
pub(crate) struct X402TransferTerms {
    /// The `to` address.
    pub(crate) payee: String,
    /// The transferred amount in the token's base units.
    pub(crate) amount: i128,
    /// The token contract address.
    pub(crate) asset: String,
}

/// The terms of `root` when its root call is `transfer(from, to, amount)`
/// with address `from` and `to` arguments and an `i128` amount, and `None`
/// otherwise.
///
/// Only the root call's function name and arguments are checked. The
/// sub-invocations of `root` are not inspected.
pub(crate) fn x402_transfer_terms(
    root: &stellar_xdr::SorobanAuthorizedInvocation,
) -> Option<X402TransferTerms> {
    use stellar_xdr::{ScVal, SorobanAuthorizedFunction};
    let SorobanAuthorizedFunction::ContractFn(function) = &root.function else {
        return None;
    };
    if function.function_name.0.as_slice() != b"transfer" {
        return None;
    }
    let [
        ScVal::Address(_),
        ScVal::Address(payee),
        ScVal::I128(amount),
    ] = function.args.as_slice()
    else {
        return None;
    };
    Some(X402TransferTerms {
        payee: payee.to_string(),
        amount: (i128::from(amount.hi) << 64) | i128::from(amount.lo),
        asset: function.contract_address.to_string(),
    })
}

/// Lifetime of the authority an `Allow` decision grants on mainnet, in
/// seconds: the window of an interactive confirmation and the governing
/// lifetime of a policy authority.
pub const MAINNET_POLICY_AUTHORITY_TTL_SECONDS: u64 = 600;

/// Returns the approval lifetime permitted by the evaluated decision.
#[must_use]
pub fn governing_ttl_ms(evaluation: &crate::policy::Evaluation) -> u64 {
    match &evaluation.decision {
        crate::policy::Decision::Allow => MAINNET_POLICY_AUTHORITY_TTL_SECONDS * 1000,
        crate::policy::Decision::RequireApproval(requirement) => {
            u64::from(requirement.ttl_seconds) * 1000
        }
        crate::policy::Decision::Deny(_) => 0,
    }
}

/// Maximum lifetime for a sponsored MPP charge approval.
pub const MPP_APPROVAL_MAX_TTL_MS: u64 = 5 * 60 * 1_000;

/// Expected nonce length in characters (16 bytes as URL-safe base64 no-pad).
pub const EXPECTED_NONCE_LEN: usize = 22;

/// Maximum distinct nonces across every retained payload and recovery binding.
/// Pending, attested, rejected, consumed and expired payloads all count.
/// A payload and its binding count once; a binding without a payload counts.
/// Bindings count until their retention ends. Expired pending, attested and
/// rejected payloads are pruned without evidence. Consumed tombstones require
/// independent durable consumption evidence at every age; combined GC can
/// collect them before expiry. Unexpired payloads of every other kind remain.
const MAX_PENDING_APPROVALS: usize = 4_096;

// ─────────────────────────────────────────────────────────────────────────────
// SignWithPasskey + RegisterPasskey field limits (CTAP2 + OZ context-rule)
// ─────────────────────────────────────────────────────────────────────────────
//
// `CREDENTIAL_ID_MIN_BYTES` / `CREDENTIAL_ID_MAX_BYTES` are defined in
// `registration_input.rs` (the canonical home for WebAuthn structural-layout
// constants) and imported above. Both `SignWithPasskey` (assertion path)
// and `RegisterPasskey` (registration path) consume the same window so that
// CTAP2 / WebAuthn-2 bumps land in exactly one place.

/// Maximum number of OZ context rule IDs per approval entry.
///
/// Matches the OZ MultiSig context-rule batch limit.
const RULE_IDS_MAX_COUNT: usize = 8;

// ─────────────────────────────────────────────────────────────────────────────
// Nonce and process_uid validators (tamper defence)
// ─────────────────────────────────────────────────────────────────────────────

/// Deserialises `approval_nonce` and validates it is exactly
/// `EXPECTED_NONCE_LEN` base64url-no-pad characters.
///
/// Rejects:
/// - Wrong length (not 22 characters).
/// - Any character outside `[A-Za-z0-9_-]` (base64url alphabet).
///
/// A tampered entry with a Unicode direction-mark prefix or injected
/// whitespace would fail this check, preventing tty-rendering attacks.
fn deserialize_approval_nonce<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    if s.len() != EXPECTED_NONCE_LEN {
        return Err(serde::de::Error::custom(format!(
            "approval_nonce must be {EXPECTED_NONCE_LEN} characters (base64url no-pad 16 bytes), \
             got {} characters",
            s.len()
        )));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(serde::de::Error::custom(
            "approval_nonce contains non-base64url characters",
        ));
    }
    Ok(s)
}

/// Deserialises `process_uid` and validates it is a numeric ASCII string,
/// Windows SID string, or the non-Unix stub `"non-unix-stub"`.
///
/// Rejects entries containing Unicode direction marks, whitespace, or other
/// unexpected content that could reorder tty rendering.
fn deserialize_process_uid<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    if process_uid_is_valid(&s) {
        return Ok(s);
    }
    Err(serde::de::Error::custom(
        "process_uid must be numeric ASCII, a Windows SID, or non-unix-stub; repair the pending approval record.",
    ))
}

fn process_uid_is_valid(s: &str) -> bool {
    s == "non-unix-stub"
        || (!s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
        || windows_sid_is_valid(s)
}

fn windows_sid_is_valid(s: &str) -> bool {
    let mut parts = s.split('-');
    if parts.next() != Some("S") {
        return false;
    }
    let mut numeric_parts = 0_usize;
    for part in parts {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        numeric_parts += 1;
    }
    numeric_parts >= 3
}

// ─────────────────────────────────────────────────────────────────────────────
// ApprovalKind
// ─────────────────────────────────────────────────────────────────────────────

/// The kind-discriminator for a [`PendingApproval`] entry.
///
/// Each arm carries the fields specific to that approval flow.  The
/// `PaymentSimulated` arm covers the simulate-then-commit payment flow.
/// The `SignWithPasskey` arm carries WebAuthn challenge binding data.
/// The `TrustlineClawbackOptIn` arm carries the asset fields for the
/// clawback opt-in gate.
///
/// # Serialisation compatibility
///
/// `ApprovalKind` derives no serde traits; `PendingApproval`'s custom
/// `Serialize` / `Deserialize` impls route the kind via structural
/// disambiguation: sub-table presence determines the arm.  Existing
/// `PaymentSimulated` entries on disk continue to look like flat fields — no
/// `kind = "payment_simulated"` key is written or required.
///
/// Each non-PaymentSimulated arm is serialised as a distinct TOML sub-table
/// (`sign_with_passkey`, `register_passkey`, `toolset_first_invoke_gate`,
/// `trustline_clawback_opt_in`).  The custom `Deserialize` impl rejects
/// cross-kind field contamination (e.g. an entry carrying both `summary_to`
/// and `sign_with_passkey`).
///
/// # Future arms
///
/// `#[non_exhaustive]` permits adding new kinds without breaking downstream
/// wildcard-less `match` arms.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum ApprovalKind {
    /// A Soroban payment intent awaiting operator consent.
    X402Payment {
        /// Digest of the invocation under its network identity.
        intent_digest: [u8; 32],
        /// Base64 XDR of the authorized invocation.
        root_invocation_xdr: String,
        /// Informational payee address.
        payee: String,
        /// Positive decimal token amount.
        amount: String,
        /// Token contract address.
        asset: String,
        /// Authenticated home domain, when required.
        home_domain: Option<String>,
    },

    /// A simulated payment transaction awaiting wallet-owner HMAC attestation.
    ///
    /// Serialised as flat fields on the `[[pending]]` entry (no sub-table).
    /// The HMAC attestation is stored in
    /// `PendingApproval::attestation_blob_b64`.
    ///
    /// The `summary_*` fields record what the producer built; the attestation
    /// binds only `envelope_sha256_hex`. Approval surfaces render the envelope
    /// through [`super::attest::classic_entry_summary`] and do not display
    /// these fields. The same holds for `TrustlineSimulated` and
    /// `ClaimSimulated`.
    PaymentSimulated {
        /// Base64-encoded simulated transaction envelope XDR.
        ///
        /// Required at `_commit` time for hash-binding verification.
        envelope_xdr_b64: String,

        /// Hex-encoded SHA-256 of the envelope XDR bytes.
        ///
        /// Pre-computed at construction time; used as the HMAC input at
        /// attestation time.
        envelope_sha256_hex: String,

        /// Destination address of the simulated payment.
        ///
        /// Validated at construction, deserialization, and store insertion: a
        /// canonical, checksum-valid G account or M address, or a canonical C
        /// contract when `sac_payment_context` is present. The check also
        /// keeps control text out of terminal renderings.
        summary_to: String,

        /// Amount of the simulated payment in stroops.
        summary_amount_stroops: i64,

        /// Asset code and issuer (e.g. `"XLM"` or `"USDC:GA5ZSEJY..."`).
        ///
        /// Validated on deserialisation: must be `"XLM"` or
        /// `<alphanumeric-code>:<G-strkey>` to prevent tty-rendering attacks.
        summary_asset: String,

        /// Optional memo text.
        ///
        /// Validated on deserialisation: printable ASCII only, ≤ 28 bytes.
        summary_memo: Option<String>,

        /// Simulated transaction fee in stroops.
        summary_simulated_fee_stroops: u32,

        /// Simulated sequence number.
        summary_simulated_seq_num: i64,

        /// Asset and network of a contract payment, which every use proves
        /// against the envelope. Absent on a classic payment and omitted from
        /// its stored record.
        sac_payment_context: Option<crate::sac_payment::SacPaymentContext>,
    },

    /// A passkey signing request awaiting a browser WebAuthn assertion.
    ///
    /// The assertion is stored in `PendingApproval::passkey_assertion` after
    /// `record_passkey_assertion` is called by the bridge POST handler.
    SignWithPasskey {
        /// 32-byte auth digest that the WebAuthn challenge binds to.
        ///
        /// The challenge embedded in the browser ceremony's `clientDataJSON`
        /// MUST equal `base64url(auth_digest)` (validated by `pre_verify_assertion`
        /// step 2).
        auth_digest: [u8; 32],

        /// Which credential the rule expects (CTAP2 §4.2: 16–64 bytes).
        ///
        /// Validated at construction time: must be 16–64 bytes, non-empty.
        credential_id: Vec<u8>,

        /// First-5-last-5 redaction of the C-strkey smart-account address.
        ///
        /// Shown in the browser-handoff approval UI for operator UX context.
        /// Validated at construction time to match `^C[A-Z2-7]{4}…[A-Z2-7]{5}$`.
        smart_account_redacted: String,

        /// OZ context rule IDs being satisfied (non-empty, max 8 entries).
        ///
        /// Validated at construction time: non-empty, max `RULE_IDS_MAX_COUNT`.
        rule_ids: Vec<u32>,

        /// 32-byte CSRF token generated by `generate_csrf_token()`.
        ///
        /// Hex-encoded in the approval URL query parameter; stored raw here.
        /// Compared against the POST body token via `subtle::ConstantTimeEq`
        /// in the bridge POST handler.
        ///
        /// Security: MUST NOT be logged.
        csrf_token: [u8; 32],

        /// WebAuthn Relying Party identifier the bridge will bind to.
        ///
        /// Must be a valid DNS domain string per WebAuthn Level 2 §5.1.2 (i.e.
        /// NOT an IP literal; `"localhost"` is the canonical loopback value).
        /// Validated at construction time: 1–253 bytes, DNS LDH charset
        /// `[A-Za-z0-9.-]` per RFC 1035 §2.3.4.
        ///
        /// A missing `rp_id` on deserialisation (for entries written before
        /// this field was added) defaults to `"localhost"` via
        /// `#[serde(default = "...")]`.
        rp_id: String,
    },

    /// Toolset first-invoke gate — awaiting out-of-band operator approval for a
    /// toolset's first use of a signing-adjacent capability.
    ///
    /// Queued by the gated resolver when a toolset invokes a `sign-payment`
    /// action and no current, matching grant exists.  After the operator
    /// approves via `stellar-agent approve --id <nonce> --profile <name>`, a `ToolsetGrant` is
    /// persisted and the toolset may proceed to the `stellar_pay` build step,
    /// after which the per-action `PaymentSimulated` approval fires
    /// unconditionally.
    ///
    /// # Attestation digest
    ///
    /// The `compute_toolset_gate_digest` / `verify_toolset_gate_attestation`
    /// functions in `approval/attestation.rs` bind the 32-byte slot to:
    ///
    /// ```text
    /// SHA-256(
    ///   DOMAIN_TAG (b"stellar-agent-toolset-grant:v2")
    ///   || u32_be(len(toolset_name))  || toolset_name
    ///   || u32_be(len(install_id)) || install_id
    ///   || u32_be(len(package_version)) || package_version
    ///   || u32_be(len(package_shasum)) || package_shasum
    ///   || u32_be(len(capability))  || capability
    ///   || u32_be(len(destination)) || destination   (stored text, G, M or C)
    ///   || u32_be(len(asset))       || asset          (code:issuer or "XLM")
    ///   || i64_be(amount_min_stroops) || i64_be(amount_max_stroops)
    /// )
    /// ```
    ///
    /// Length-prefix separators prevent boundary-collision attacks (same
    /// discipline as the `attestation.rs` HMAC preimage).
    ///
    /// The HMAC attestation key is the same wallet attestation key used for
    /// `PaymentSimulated` entries.  The 32-byte digest above is the
    /// `envelope_sha256` slot fed into `compute_attestation`.
    ToolsetFirstInvokeGate {
        /// Name of the toolset requesting signing-adjacent capability access.
        ///
        /// Validated at construction: `[a-z0-9-]` charset, 1–64 bytes, same
        /// constraints as `validate_package_name` in the install crate.
        toolset_name: String,
        /// Random installation identity, 32 lowercase hex characters.
        install_id: String,
        /// Version of the package requesting consent.
        package_version: String,
        /// SHA-256 of the package bytes, 64 lowercase hex characters.
        package_shasum: String,

        /// The signing-adjacent capability token being requested (e.g. `"sign-payment"`).
        ///
        /// Validated at construction: `[a-z0-9-]` charset, 1–64 bytes.
        capability: String,

        /// Destination decoded from the resolved envelope rather than
        /// toolset-supplied args.
        ///
        /// Validated at construction, deserialization, and store insertion. A
        /// `sign-payment` destination is a canonical G, M, or C address.
        /// `sign-rule-create` carries the smart-account C-strkey it proposes
        /// against.
        destination: String,

        /// Full asset identifier (`"XLM"` or `"<code>:<G-strkey>"`) from the
        /// authoritative envelope.
        ///
        /// Validated at construction: same rules as `summary_asset`.
        asset: String,

        /// Minimum amount bound in stroops for this grant bucket.
        ///
        /// The first-invoke gate computes the bucket `[amount_min, amount_max]`
        /// from the resolved envelope amount.  Amounts within this range
        /// match the grant; amounts exceeding `amount_max` trigger a re-prompt.
        amount_min_stroops: i64,

        /// Maximum amount bound in stroops for this grant bucket.
        ///
        /// The gate is re-prompted when the actual payment amount exceeds this
        /// value (conservative; re-prompt on exceed).
        amount_max_stroops: i64,
    },

    /// A trustline clawback opt-in record awaiting wallet-owner confirmation.
    ///
    /// Minted by `stellar_trustline` simulate and the CLI `trustline` command.
    /// The next simulate verifies the consent to clawback risk for this asset.
    /// Commit does not consume this opt-in record.
    ///
    /// Security: the `network`, `code`, and `issuer` fields are validated at
    /// construction time.  `issuer` is a canonical G-strkey; it is redacted to
    /// first-5-last-5 in the `Debug` impl.
    TrustlineClawbackOptIn {
        /// CAIP-2 chain id (e.g. `"stellar:testnet"`).
        ///
        /// Validated at construction: non-empty, ≤ 64 bytes.
        network: String,

        /// Asset code, uppercase, 1–12 alphanumeric ASCII characters.
        code: String,

        /// Canonical issuer G-strkey (56 chars, `^G[A-Z2-7]{55}$`).
        ///
        /// Displayed redacted (first-5-last-5) in the Debug impl.
        issuer: String,
    },

    /// A simulated `ChangeTrust` transaction awaiting wallet-owner HMAC attestation.
    TrustlineSimulated {
        /// Base64-encoded simulated `ChangeTrust` envelope.
        envelope_xdr_b64: String,
        /// Hex-encoded SHA-256 used by the envelope attestation.
        envelope_sha256_hex: String,
        /// Trustline holder G-strkey.
        summary_holder: String,
        /// Asset code, 1 to 12 ASCII alphanumeric characters.
        summary_asset_code: String,
        /// Asset issuer G-strkey.
        summary_asset_issuer: String,
        /// Limit in stroops; `None` means unlimited and `Some(0)` removes the trustline.
        summary_limit_stroops: Option<i64>,
        /// Simulated transaction fee in stroops.
        summary_simulated_fee_stroops: u32,
        /// Simulated sequence number.
        summary_simulated_seq_num: i64,
    },

    /// A simulated `ClaimClaimableBalance` transaction awaiting wallet-owner
    /// HMAC attestation.
    ///
    /// Serialised as a `claim_simulated = { ... }` sub-table (structurally
    /// distinct from the flat `PaymentSimulated` fields). Its HMAC attestation
    /// is stored in `PendingApproval::attestation_blob_b64`, and the attestation
    /// path in the MCP commit handler reads `envelope_sha256_hex` from this arm
    /// exactly as it reads the `PaymentSimulated` arm.
    ClaimSimulated {
        /// Base64-encoded simulated `ClaimClaimableBalance` transaction envelope
        /// XDR.
        ///
        /// Required at `_commit` time for hash-binding verification.
        envelope_xdr_b64: String,

        /// Hex-encoded SHA-256 of the envelope XDR bytes.
        ///
        /// Pre-computed at construction time; the HMAC attestation input.
        envelope_sha256_hex: String,

        /// Canonical 72-hex balance id being claimed.
        ///
        /// Validated on deserialisation: exactly 72 hex characters.
        summary_balance_id_hex72: String,

        /// `B...` strkey rendering of the balance id.
        ///
        /// Validated on deserialisation: `'B'` prefix, 56 characters.
        summary_balance_id_strkey: String,

        /// Asset identifier: `"XLM"` or `"<code>:<G-strkey>"`.
        ///
        /// Validated on deserialisation: same grammar as
        /// `PaymentSimulated::summary_asset`.
        summary_asset: Option<String>,

        /// Claim amount in stroops.
        summary_amount_stroops: Option<i64>,

        /// Claiming (source) account G-strkey.
        ///
        /// Validated on deserialisation: a valid Stellar G-strkey.
        summary_source: String,

        /// Simulated transaction fee in stroops.
        summary_simulated_fee_stroops: u32,

        /// Simulated sequence number.
        summary_simulated_seq_num: i64,
    },

    /// A passkey registration request awaiting a browser WebAuthn registration ceremony.
    ///
    /// The registration result is stored in `PendingApproval::registration_input`
    /// after `record_passkey_registration` is called by the bridge POST handler.
    RegisterPasskey {
        /// First-5-last-5 redaction of the C-strkey smart-account address.
        ///
        /// Shown in the browser-handoff registration UI for operator UX context.
        /// Validated at construction time to match `^C[A-Z2-7]{4}…[A-Z2-7]{5}$`.
        smart_account_redacted: String,

        /// OZ context rule IDs being registered (non-empty, max 8 entries).
        ///
        /// Validated at construction time: non-empty, max `RULE_IDS_MAX_COUNT`.
        rule_ids: Vec<u32>,

        /// 32-byte CSRF token generated by `generate_csrf_token()`.
        ///
        /// Hex-encoded in the registration URL query parameter; stored raw here.
        /// Compared against the POST body token via `subtle::ConstantTimeEq`
        /// in the bridge POST handler.
        ///
        /// Security: MUST NOT be logged.
        csrf_token: [u8; 32],

        /// WebAuthn Relying Party identifier the bridge will bind to.
        ///
        /// Must satisfy the DNS LDH-label charset `[A-Za-z0-9.-]` and must NOT
        /// be an IP address literal (WebAuthn-2 §5.1.2 explicitly forbids IP
        /// rpIds).  Use `"localhost"` for loopback operation; IP literals such
        /// as `"127.0.0.1"` are invalid and will be rejected by the validator.
        rp_id: String,

        /// Pre-generated 32-byte WebAuthn user handle.
        ///
        /// Generated by `generate_csrf_token()` (same entropy source).
        /// Stored raw; used as the `user.id` field in the WebAuthn registration
        /// ceremony. Stable per-user-account identifier in the passkey.
        ///
        /// Security: MUST NOT be logged.
        user_handle: [u8; 32],

        /// Registration ceremony result, populated by `record_passkey_registration`.
        ///
        /// `None` at issue time; `Some(RegistrationInput)` after the bridge POST
        /// handler records the browser's registration response.  One-shot: once
        /// set, cannot be overwritten.
        registration_input: Option<RegistrationInput>,

        /// The 32-byte challenge the registration page passes to
        /// `navigator.credentials.create()` and the bridge verifies the
        /// browser's response against.
        ///
        /// Generated from the OS CSPRNG at issue time. `None` only for an
        /// entry loaded without one: the bridge serves no page for it and
        /// [`PendingApprovalStore::record_passkey_registration`] records no
        /// registration into it.
        ///
        /// Security: MUST NOT be logged.
        registration_challenge: Option<[u8; 32]>,
    },

    /// A simulated agent-proposed context-rule installation awaiting
    /// wallet-owner HMAC attestation (Package D, GH issue #8).
    ///
    /// An MCP agent proposes an `add_context_rule` installation — including
    /// rules whose signer sets contain human passkeys — without ever holding
    /// rule-write authority. The proposal simulates (no signature required;
    /// see `stellar-agent-smart-account::managers::rules::simulate_install_rule`),
    /// parks here rendering the FULL resolved rule, and only an operator
    /// attestation over `proposal_sha256` (via `stellar_rule_create_commit`)
    /// lets the commit install it on-chain.
    ///
    /// Serialised as a `rule_proposal_simulated = { ... }` sub-table,
    /// structurally distinct from all other arms.
    RuleProposalSimulated {
        /// Full C-strkey of the smart-account contract. Needed at commit time
        /// to call `install_rule`.
        smart_account: String,

        /// First-5-last-5 redaction of `smart_account`, for display.
        ///
        /// Validated at construction time to match
        /// `^C[A-Z2-7]{4}…[A-Z2-7]{5}$` AND to be consistent with
        /// `smart_account` (recomputing the redaction from `smart_account`
        /// must equal this field) — closes a tamper vector where an on-disk
        /// edit sets the two fields to different accounts.
        smart_account_redacted: String,

        /// Network passphrase the proposal was simulated against.
        network_passphrase: String,

        /// CAIP-2 chain ID (e.g. `"stellar:testnet"`).
        chain_id: String,

        /// The fully-resolved rule definition snapshot — every signer as
        /// resolved bytes, every policy as `{policy_address, params_xdr_b64}`,
        /// the context type, name, expiry, and `auth_rule_ids`. Rendered in
        /// FULL on every approval surface so the operator consents to
        /// exactly what will be installed.
        definition: ContextRuleProposalSnapshot,

        /// Versioned SHA-256 digest of the account, network, chain, full
        /// displayed definition and summary line.
        /// See [`super::rule_proposal_digest`].
        /// Bound into the attestation HMAC exactly like `envelope_sha256_hex`
        /// for `PaymentSimulated` / `ClaimSimulated`.
        proposal_sha256: [u8; 32],

        /// Pre-computed, non-secret one-line summary for compact list
        /// rendering (`approve list` table row).
        summary_line: String,
    },

    /// A prepared sponsored MPP charge awaiting wallet-owner HMAC attestation.
    ///
    /// The challenge, prepared XDR, and eventual credential remain in the
    /// dedicated HMAC-protected MPP store. This approval record contains only
    /// the digests needed to bind consent and the non-secret terms shown to the
    /// operator.
    MppChargeSimulated {
        /// SHA-256 fingerprint binding profile, network, request context, and
        /// exact challenge terms.
        authorization_fingerprint: [u8; 32],
        /// The digests that let a surface check the displayed terms against
        /// `authorization_fingerprint`. Absent from entries prepared without
        /// binding digests; such entries are inconsistent.
        authorization_context: Option<super::mpp::MppAuthorizationContext>,
        /// SHA-256 of the authoritative prepared transaction artifact.
        prepared_artifact_hash: [u8; 32],
        /// Wallet profile that owns the payer account.
        profile: String,
        /// Supported CAIP-2 network identifier (`stellar:testnet`).
        chain_id: String,
        /// Canonical G-strkey payer account.
        payer: String,
        /// Bound transport (`http` or `mcp`).
        transport: String,
        /// Bound HTTPS authority or MCP server identifier.
        authority: String,
        /// Bound HTTP path or MCP operation name.
        target: String,
        /// Positive canonical decimal token amount.
        amount: String,
        /// Canonical Stellar asset contract C-strkey.
        currency: String,
        /// Canonical recipient G- or C-strkey.
        recipient: String,
        /// Challenge expiry as Unix seconds.
        challenge_expires_at_unix: u64,
        /// Simulated transaction fee in stroops.
        simulated_fee_stroops: u32,
    },

    /// A short-TTL tombstone left behind after the operator explicitly rejects
    /// a pending approval via [`PendingApprovalStore::reject`].
    ///
    /// Carries no summary data from the rejected entry — only the kind name it
    /// replaced — so a rejected payment's destination, amount, or other
    /// wallet-controlled summary fields never persist past the reject action.
    /// The commit-path attestation gate maps a live (non-expired) `Rejected`
    /// entry to the distinct `policy.approval_rejected` wire code, so the
    /// agent can tell "the operator said no" apart from "no decision yet".
    /// The entry expires on its stored schedule and is then collected.
    /// A rejected entry cannot be attested.
    Rejected {
        /// `kind_name()` of the entry before it was rejected (e.g.
        /// `"PaymentSimulated"`).
        original_kind_name: String,
    },

    /// A tombstone left behind when the approval is spent by a submission.
    ///
    /// Written on both the confirmed and the unknown-outcome arms of a
    /// commit. Marking rather than removing is what lets a retry be told apart
    /// from a first attempt: the
    /// commit gate maps a live `Consumed` entry to the distinct
    /// `policy.approval_consumed` wire code, so the agent learns its approval
    /// was already spent and on which transaction, instead of seeing the
    /// same shape as "no decision yet".
    ///
    /// The entry keeps its `attestation_blob_b64`, the evidence of the
    /// operator decision behind the submission. It also keeps the original
    /// entry's expiry. Collection requires independent durable consumption
    /// evidence, including when [`PendingApprovalStore::gc_expired_and_consumed`]
    /// collects it before expiry. A consumed entry cannot be attested.
    ///
    /// Summary data from the original entry does not survive: only the kind
    /// name it replaced, the value it was spent on, and what is known about
    /// the outcome.
    Consumed {
        /// `kind_name()` of the entry before it was consumed (e.g.
        /// `"PaymentSimulated"`).
        original_kind_name: String,
        /// The value the approval was spent on, 64 lowercase hex characters.
        /// A submission records its transaction hash. Other kinds record a
        /// kind-specific digest: an x402 payment its final-envelope digest,
        /// a rule proposal the proposal digest the operator attested.
        tx_hash: String,
        /// The first reported transaction outcome. Rule-proposal callers
        /// supply `unknown` before installation; the store retains that value.
        outcome: ConsumedOutcome,
    },
}

/// What the wallet knows about the transaction a [`ApprovalKind::Consumed`]
/// entry was spent on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumedOutcome {
    /// The transaction was confirmed in a ledger.
    Confirmed,
    /// The first consumption records an uncertain transaction outcome.
    /// Reconciliation updates receipt state; the consumed snapshot stays unchanged.
    Unknown,
}

impl ConsumedOutcome {
    /// Returns the stable wire label for this outcome.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Unknown => "unknown",
        }
    }

    /// Parses a wire label back into an outcome.
    ///
    /// # Errors
    ///
    /// Returns a message naming the accepted labels when `raw` is neither.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "confirmed" => Ok(Self::Confirmed),
            "unknown" => Ok(Self::Unknown),
            _ => Err(
                "Consumed.outcome must be confirmed or unknown; repair the pending approval record."
                    .to_owned(),
            ),
        }
    }
}

impl std::fmt::Display for ConsumedOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// Validates the on-disk invariants of a `Consumed` entry.
fn validate_consumed_invariants(
    original_kind_name: &str,
    tx_hash: &str,
    outcome: &str,
) -> Result<(), String> {
    if original_kind_name.is_empty() || original_kind_name.len() > 64 {
        return Err("Consumed.original_kind_name must be 1-64 characters".to_owned());
    }
    if matches!(original_kind_name, "Consumed" | "Rejected") {
        return Err("Consumed.original_kind_name must name a nonterminal kind".to_owned());
    }
    if tx_hash.len() != 64 || !tx_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Consumed.tx_hash must be 64 hex characters".to_owned());
    }
    if tx_hash.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("Consumed.tx_hash must be lowercase hex".to_owned());
    }
    ConsumedOutcome::parse(outcome).map(|_| ())
}

impl ApprovalKind {
    /// Returns the kind discriminator string used in error messages.
    #[must_use]
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::X402Payment { .. } => "X402Payment",
            Self::PaymentSimulated { .. } => "PaymentSimulated",
            Self::SignWithPasskey { .. } => "SignWithPasskey",
            Self::TrustlineClawbackOptIn { .. } => "TrustlineClawbackOptIn",
            Self::ClaimSimulated { .. } => "ClaimSimulated",
            Self::TrustlineSimulated { .. } => "TrustlineSimulated",
            Self::RegisterPasskey { .. } => "RegisterPasskey",
            Self::ToolsetFirstInvokeGate { .. } => "ToolsetFirstInvokeGate",
            Self::RuleProposalSimulated { .. } => "RuleProposalSimulated",
            Self::MppChargeSimulated { .. } => "MppChargeSimulated",
            Self::Rejected { .. } => "Rejected",
            Self::Consumed { .. } => "Consumed",
        }
    }

    /// Whether a record of this kind can carry a mainnet presence receipt:
    /// a kind with a protected consent path, or the consumed tombstone of one.
    #[must_use]
    pub(crate) fn admits_mainnet_presence(&self) -> bool {
        const MAINNET_CONSENT_KINDS: &[&str] = &[
            "PaymentSimulated",
            "ClaimSimulated",
            "TrustlineSimulated",
            "X402Payment",
            "TrustlineClawbackOptIn",
        ];
        match self {
            Self::Consumed {
                original_kind_name, ..
            } => MAINNET_CONSENT_KINDS.contains(&original_kind_name.as_str()),
            other => MAINNET_CONSENT_KINDS.contains(&other.kind_name()),
        }
    }

    /// Whether a record of this kind can bind the canonical intent digest:
    /// a classic payment, claim or trustline, or the consumed tombstone of
    /// one.
    #[must_use]
    pub(crate) fn admits_intent_subject(&self) -> bool {
        const INTENT_KINDS: &[&str] = &["PaymentSimulated", "ClaimSimulated", "TrustlineSimulated"];
        match self {
            Self::Consumed {
                original_kind_name, ..
            } => INTENT_KINDS.contains(&original_kind_name.as_str()),
            other => INTENT_KINDS.contains(&other.kind_name()),
        }
    }
}

/// Refuses an approver the version 4 record paths cannot store: a malformed
/// credential ID, or a mainnet passkey approver. Only the protected attester
/// records a mainnet passkey approver, with its receipt: under version 5 on
/// an envelope-text record and under version 6 on an intent-digest record.
fn refuse_version_4_approver(approver: &AttestedApprover) -> Result<(), ApprovalError> {
    if matches!(approver, AttestedApprover::MainnetPasskey { .. }) {
        return Err(ApprovalError::Invalid {
            reason: "a mainnet passkey approval is recorded only with its presence receipt"
                .to_owned(),
        });
    }
    if !approver.is_well_formed() {
        return Err(ApprovalError::Invalid {
            reason: "the approver's credential id is not canonical base64url".to_owned(),
        });
    }
    Ok(())
}

impl std::fmt::Debug for ApprovalKind {
    /// Redacted `Debug` impl for `ApprovalKind`.
    ///
    /// `SignWithPasskey` byte fields (`auth_digest`, `credential_id`,
    /// `csrf_token`) are emitted as length-only to prevent credential or
    /// challenge bytes from appearing in tracing events.
    ///
    /// `RegisterPasskey` byte fields (`csrf_token`, `user_handle`) are
    /// emitted as length-only.  `registration_input` is shown as
    /// `Some(<set>)` or `None`.
    ///
    /// `PaymentSimulated` fields contain no raw secrets and are shown fully.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::X402Payment { .. } => f.debug_struct("X402Payment").finish_non_exhaustive(),
            Self::PaymentSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_to,
                summary_amount_stroops,
                summary_asset,
                summary_memo,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
                sac_payment_context,
            } => f
                .debug_struct("PaymentSimulated")
                .field("envelope_xdr_b64", envelope_xdr_b64)
                .field("envelope_sha256_hex", envelope_sha256_hex)
                .field("summary_to", summary_to)
                .field("summary_amount_stroops", summary_amount_stroops)
                .field("summary_asset", summary_asset)
                .field("summary_memo", summary_memo)
                .field(
                    "summary_simulated_fee_stroops",
                    summary_simulated_fee_stroops,
                )
                .field("summary_simulated_seq_num", summary_simulated_seq_num)
                .field("sac_payment_context", sac_payment_context)
                .finish(),
            Self::SignWithPasskey {
                auth_digest,
                credential_id,
                smart_account_redacted,
                rule_ids,
                csrf_token,
                rp_id,
            } => f
                .debug_struct("SignWithPasskey")
                .field("auth_digest_len", &auth_digest.len())
                .field("credential_id_len", &credential_id.len())
                .field("smart_account_redacted", smart_account_redacted)
                .field("rule_ids", rule_ids)
                .field("csrf_token_len", &csrf_token.len())
                .field("rp_id", rp_id)
                .finish(),
            Self::RegisterPasskey {
                smart_account_redacted,
                rule_ids,
                csrf_token,
                rp_id,
                user_handle,
                registration_input,
                registration_challenge,
            } => {
                let reg_display = if registration_input.is_some() {
                    "Some(<set>)"
                } else {
                    "None"
                };
                f.debug_struct("RegisterPasskey")
                    .field("smart_account_redacted", smart_account_redacted)
                    .field("rule_ids", rule_ids)
                    .field("csrf_token_len", &csrf_token.len())
                    .field("rp_id", rp_id)
                    .field("user_handle_len", &user_handle.len())
                    .field("registration_input", &reg_display)
                    .field(
                        "registration_challenge_present",
                        &registration_challenge.is_some(),
                    )
                    .finish()
            }
            Self::ToolsetFirstInvokeGate {
                toolset_name,
                install_id,
                package_version,
                package_shasum,
                capability,
                destination,
                asset,
                amount_min_stroops,
                amount_max_stroops,
            } => {
                // Redact destination to first-5-last-5 to avoid logging full addresses.
                let dest_redacted = redact_g_strkey(destination);
                f.debug_struct("ToolsetFirstInvokeGate")
                    .field("toolset_name", toolset_name)
                    .field("install_id", install_id)
                    .field("package_version", package_version)
                    .field("package_shasum", package_shasum)
                    .field("capability", capability)
                    .field("destination_redacted", &dest_redacted)
                    .field("asset", asset)
                    .field("amount_min_stroops", amount_min_stroops)
                    .field("amount_max_stroops", amount_max_stroops)
                    .finish()
            }
            Self::TrustlineClawbackOptIn {
                network,
                code,
                issuer,
            } => {
                // Redact issuer G-strkey to first-5-last-5 to avoid logging full addresses.
                let issuer_redacted = redact_g_strkey(issuer);
                f.debug_struct("TrustlineClawbackOptIn")
                    .field("network", network)
                    .field("code", code)
                    .field("issuer_redacted", &issuer_redacted)
                    .finish()
            }
            Self::TrustlineSimulated {
                envelope_sha256_hex,
                summary_holder,
                summary_asset_code,
                summary_asset_issuer,
                summary_limit_stroops,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
                ..
            } => f
                .debug_struct("TrustlineSimulated")
                .field("envelope_sha256_hex", envelope_sha256_hex)
                .field("holder_redacted", &redact_g_strkey(summary_holder))
                .field("summary_asset_code", summary_asset_code)
                .field(
                    "asset_issuer_redacted",
                    &redact_g_strkey(summary_asset_issuer),
                )
                .field("summary_limit_stroops", summary_limit_stroops)
                .field(
                    "summary_simulated_fee_stroops",
                    summary_simulated_fee_stroops,
                )
                .field("summary_simulated_seq_num", summary_simulated_seq_num)
                .finish(),
            Self::ClaimSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_balance_id_hex72,
                summary_balance_id_strkey,
                summary_asset,
                summary_amount_stroops,
                summary_source,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
            } => {
                // All ClaimSimulated fields are public claim data (balance ids,
                // amounts, source account) — shown in full, same posture as
                // PaymentSimulated.
                f.debug_struct("ClaimSimulated")
                    .field("envelope_xdr_b64", envelope_xdr_b64)
                    .field("envelope_sha256_hex", envelope_sha256_hex)
                    .field("summary_balance_id_hex72", summary_balance_id_hex72)
                    .field("summary_balance_id_strkey", summary_balance_id_strkey)
                    .field("summary_asset", summary_asset)
                    .field("summary_amount_stroops", summary_amount_stroops)
                    .field("summary_source", summary_source)
                    .field(
                        "summary_simulated_fee_stroops",
                        summary_simulated_fee_stroops,
                    )
                    .field("summary_simulated_seq_num", summary_simulated_seq_num)
                    .finish()
            }
            Self::RuleProposalSimulated {
                smart_account_redacted,
                network_passphrase,
                chain_id,
                definition,
                proposal_sha256,
                summary_line,
                ..
            } => {
                // The resolved definition is operator-facing rule content, not a
                // secret — same posture as ClaimSimulated/PaymentSimulated. Only
                // `smart_account` (the full strkey) is omitted in favour of its
                // pre-computed redaction.
                f.debug_struct("RuleProposalSimulated")
                    .field("smart_account_redacted", smart_account_redacted)
                    .field("network_passphrase", network_passphrase)
                    .field("chain_id", chain_id)
                    .field("definition", definition)
                    .field("proposal_sha256_hex", &hex_encode(proposal_sha256))
                    .field("summary_line", summary_line)
                    .finish()
            }
            Self::MppChargeSimulated {
                authorization_fingerprint,
                prepared_artifact_hash,
                profile,
                chain_id,
                payer,
                transport,
                authority,
                target,
                amount,
                currency,
                recipient,
                challenge_expires_at_unix,
                simulated_fee_stroops,
                ..
            } => f
                .debug_struct("MppChargeSimulated")
                .field(
                    "authorization_fingerprint_hex",
                    &hex_encode(authorization_fingerprint),
                )
                .field(
                    "prepared_artifact_hash_hex",
                    &hex_encode(prepared_artifact_hash),
                )
                .field("profile", profile)
                .field("chain_id", chain_id)
                .field("payer_redacted", &redact_g_strkey(payer))
                .field("transport", transport)
                .field("authority", authority)
                .field("target", target)
                .field("amount", amount)
                .field("currency_redacted", &redact_g_strkey(currency))
                .field("recipient_redacted", &redact_g_strkey(recipient))
                .field("challenge_expires_at_unix", challenge_expires_at_unix)
                .field("simulated_fee_stroops", simulated_fee_stroops)
                .finish(),
            Self::Rejected { original_kind_name } => f
                .debug_struct("Rejected")
                .field("original_kind_name", original_kind_name)
                .finish(),
            Self::Consumed {
                original_kind_name,
                tx_hash,
                outcome,
            } => f
                .debug_struct("Consumed")
                .field("original_kind_name", original_kind_name)
                .field("tx_hash_redacted", &redact_tx_hash(tx_hash))
                .field("outcome", &outcome.label())
                .finish(),
        }
    }
}

/// Redacts a transaction hash to first-8-last-8 for debug and operator-facing
/// rendering, matching the redaction the error surface applies to the same
/// value.
pub(super) fn redact_tx_hash(hash: &str) -> String {
    if hash.len() > 16 {
        format!("{}...{}", &hash[..8], &hash[hash.len() - 8..])
    } else {
        hash.to_owned()
    }
}

/// Formats a byte slice as lowercase hex, for `Debug`/audit-facing rendering.
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// ApprovalKind serde — custom impl for untagged/structural disambiguation
// ─────────────────────────────────────────────────────────────────────────────

/// The refusal of an RP ID that is an IP address literal. WebAuthn-2 section
/// 5.1.2 forbids IP addresses as an RP ID; the text never repeats the address.
const RP_ID_IP_LITERAL_REASON: &str =
    "rp_id must be a DNS name, not an IP address literal; use localhost for loopback.";

/// The refusal of an approval asset of any malformed shape.
const APPROVAL_ASSET_REASON: &str = "asset must be XLM or a 1-12 character ASCII alphanumeric code followed by a colon and a G-strkey; repair the pending approval record.";

/// The refusal of a clawback approval code of any malformed shape.
const CLAWBACK_CODE_REASON: &str = "code must contain 1-12 uppercase ASCII alphanumeric characters [A-Z0-9]; repair the pending approval record.";

/// The refusal of a stored smart-account abbreviation of any malformed shape.
const SMART_ACCOUNT_REDACTED_REASON: &str = "smart_account_redacted must match ^C[A-Z2-7]{4}\\.\\.\\.[A-Z2-7]{5}$; repair the pending approval record.";

/// Redacts a G-strkey to first-5-last-5 characters for debug output and CLI
/// rendering, preventing full addresses from appearing in logs.
///
/// Returns `"<redacted>"` for strings shorter than 10 bytes or invalid slice boundaries.
pub fn redact_g_strkey(s: &str) -> String {
    if s.len() < 10 {
        return "<redacted>".to_owned();
    }
    let (Some(first5), Some(last5)) = (s.get(..5), s.get(s.len() - 5..)) else {
        return "<redacted>".to_owned();
    };
    format!("{first5}...{last5}")
}

/// Wire representation for `ApprovalKind::SignWithPasskey`.
///
/// Serialised as a `sign_with_passkey` sub-table, which is structurally
/// distinct from the flat `PaymentSimulated` fields.
#[derive(Clone, Serialize, Deserialize)]
struct SignWithPasskeyWire {
    auth_digest: [u8; 32],
    credential_id: Vec<u8>,
    smart_account_redacted: String,
    rule_ids: Vec<u32>,
    csrf_token: [u8; 32],
    /// `#[serde(default)]` ensures on-disk entries written before this field
    /// was added deserialise cleanly: a missing `rp_id` defaults to
    /// `"localhost"`, the value used by the bridge prior to this field
    /// becoming explicit.
    #[serde(default = "default_rp_id")]
    rp_id: String,
}

impl std::fmt::Debug for SignWithPasskeyWire {
    /// Length-only `Debug` for the byte fields (`auth_digest`, `credential_id`,
    /// `csrf_token`) so credential and challenge bytes never reach a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignWithPasskeyWire")
            .field("auth_digest_len", &self.auth_digest.len())
            .field("credential_id_len", &self.credential_id.len())
            .field("smart_account_redacted", &self.smart_account_redacted)
            .field("rule_ids", &self.rule_ids)
            .field("csrf_token_len", &self.csrf_token.len())
            .field("rp_id", &self.rp_id)
            .finish()
    }
}

/// Default RP-ID for `SignWithPasskey` entries that pre-date the explicit
/// `rp_id` field.  The bridge used `"localhost"` as a hardcoded placeholder,
/// so `"localhost"` is the correct default for all such entries.
fn default_rp_id() -> String {
    "localhost".to_owned()
}

/// Wire representation for `ApprovalKind::RegisterPasskey`.
///
/// Serialised as a `register_passkey` sub-table, structurally distinct from
/// both the flat `PaymentSimulated` fields and the `sign_with_passkey` sub-table.
#[derive(Clone, Serialize, Deserialize)]
struct RegisterPasskeyWire {
    smart_account_redacted: String,
    rule_ids: Vec<u32>,
    csrf_token: [u8; 32],
    rp_id: String,
    user_handle: [u8; 32],
    /// Absent for an entry written without a registration challenge; such an
    /// entry loads and records no registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registration_challenge: Option<[u8; 32]>,
}

impl std::fmt::Debug for RegisterPasskeyWire {
    /// Length-only `Debug` for the byte fields (`csrf_token`, `user_handle`)
    /// and presence-only for the registration challenge, so token, handle and
    /// challenge bytes never reach a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterPasskeyWire")
            .field("smart_account_redacted", &self.smart_account_redacted)
            .field("rule_ids", &self.rule_ids)
            .field("csrf_token_len", &self.csrf_token.len())
            .field("rp_id", &self.rp_id)
            .field("user_handle_len", &self.user_handle.len())
            .field(
                "registration_challenge_present",
                &self.registration_challenge.is_some(),
            )
            .finish()
    }
}

/// Wire representation for `ApprovalKind::ToolsetFirstInvokeGate`.
///
/// Serialised as a `toolset_first_invoke_gate = { ... }` sub-table, which is
/// structurally distinct from the flat `PaymentSimulated` fields and from
/// the other sub-tables.  This enables the cross-kind contamination checks
/// in the custom `Deserialize` impl.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ToolsetFirstInvokeGateWire {
    toolset_name: String,
    #[serde(default)]
    install_id: String,
    #[serde(default)]
    package_version: String,
    #[serde(default)]
    package_shasum: String,
    capability: String,
    destination: String,
    asset: String,
    amount_min_stroops: i64,
    amount_max_stroops: i64,
}

/// Wire representation for `ApprovalKind::TrustlineClawbackOptIn`.
///
/// Serialised as a `trustline_clawback_opt_in = { ... }` sub-table, structurally
/// distinct from all other arms.  Enables the cross-kind contamination checks
/// in the custom `Deserialize` impl.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrustlineClawbackOptInWire {
    network: String,
    code: String,
    issuer: String,
}

/// Wire representation for `ApprovalKind::TrustlineSimulated`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrustlineSimulatedWire {
    envelope_xdr_b64: String,
    envelope_sha256_hex: String,
    holder: String,
    asset_code: String,
    asset_issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit_stroops: Option<i64>,
    simulated_fee_stroops: u32,
    simulated_seq_num: i64,
}

/// Wire representation for `ApprovalKind::Rejected`.
///
/// Serialised as a `rejected = { ... }` sub-table, structurally distinct from
/// all other arms.  Enables the cross-kind contamination checks in the custom
/// `Deserialize` impl.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RejectedWire {
    original_kind_name: String,
}

/// Wire representation for `ApprovalKind::Consumed`.
///
/// Serialised as a `consumed = { ... }` sub-table, structurally distinct from
/// all other arms.  Enables the cross-kind contamination checks in the custom
/// `Deserialize` impl.  Unlike `rejected`, an entry carrying this sub-table
/// keeps its `attestation_blob_b64`: the attestation is the evidence of the
/// operator decision the consumed submission was made under.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConsumedWire {
    original_kind_name: String,
    tx_hash: String,
    outcome: String,
}

/// Wire representation for `ApprovalKind::ClaimSimulated`.
///
/// Serialised as a `claim_simulated = { ... }` sub-table, structurally distinct
/// from the flat `PaymentSimulated` fields and from all other sub-tables. This
/// enables the cross-kind contamination checks in the custom `Deserialize` impl.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClaimSimulatedWire {
    envelope_xdr_b64: String,
    envelope_sha256_hex: String,
    summary_balance_id_hex72: String,
    summary_balance_id_strkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    summary_asset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    summary_amount_stroops: Option<i64>,
    summary_source: String,
    summary_simulated_fee_stroops: u32,
    summary_simulated_seq_num: i64,
}

/// Stored Soroban payment intent and its optional authenticated domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct X402PaymentWire {
    intent_digest: String,
    root_invocation_xdr: String,
    payee: String,
    amount: String,
    asset: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    home_domain: Option<String>,
}

/// Wire representation for `ApprovalKind::RuleProposalSimulated`.
///
/// Serialised as a `rule_proposal_simulated = { ... }` sub-table, structurally
/// distinct from the flat `PaymentSimulated` fields and from all other
/// sub-tables. This enables the cross-kind contamination checks in the
/// custom `Deserialize` impl.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RuleProposalSimulatedWire {
    smart_account: String,
    smart_account_redacted: String,
    network_passphrase: String,
    chain_id: String,
    definition: ContextRuleProposalSnapshot,
    proposal_sha256: [u8; 32],
    summary_line: String,
}

/// Wire representation for `ApprovalKind::MppChargeSimulated`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct MppChargeSimulatedWire {
    authorization_fingerprint: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization_context: Option<super::mpp::MppAuthorizationContext>,
    prepared_artifact_hash: [u8; 32],
    profile: String,
    chain_id: String,
    payer: String,
    transport: String,
    authority: String,
    target: String,
    amount: String,
    currency: String,
    recipient: String,
    challenge_expires_at_unix: u64,
    simulated_fee_stroops: u32,
}

/// Receipt source spans let the reader cap each receipt before typed decoding.
#[derive(Deserialize)]
struct StoreReceiptSpans {
    #[serde(default)]
    pending: Vec<PendingReceiptSpan>,
}

#[derive(Deserialize)]
struct PendingReceiptSpan {
    mainnet_presence: Option<toml::Spanned<ReceiptSourceSpans>>,
}

type ReceiptFieldSpan = Option<toml::Spanned<serde::de::IgnoredAny>>;

/// TOML table spans cover headers; leaf spans include each field's raw bytes.
#[derive(Deserialize)]
struct ReceiptSourceSpans {
    version: ReceiptFieldSpan,
    request_id: ReceiptFieldSpan,
    random_b64url: ReceiptFieldSpan,
    policy_sequence: ReceiptFieldSpan,
    policy_digest_hex: ReceiptFieldSpan,
    policy_owner_hex: ReceiptFieldSpan,
    expected_origin: ReceiptFieldSpan,
    issued_at_unix_ms: ReceiptFieldSpan,
    expires_at_unix_ms: ReceiptFieldSpan,
    verified_at_unix_ms: ReceiptFieldSpan,
    assertion: Option<toml::Spanned<AssertionSourceSpans>>,
}

#[derive(Deserialize)]
struct AssertionSourceSpans {
    credential_id: ReceiptFieldSpan,
    authenticator_data: ReceiptFieldSpan,
    client_data_json: ReceiptFieldSpan,
    signature_compact: ReceiptFieldSpan,
}

impl ReceiptSourceSpans {
    fn serialized_span(&self, mut span: std::ops::Range<usize>) -> std::ops::Range<usize> {
        let mut include = |field: std::ops::Range<usize>| {
            span.start = span.start.min(field.start);
            span.end = span.end.max(field.end);
        };
        for field in [
            &self.version,
            &self.request_id,
            &self.random_b64url,
            &self.policy_sequence,
            &self.policy_digest_hex,
            &self.policy_owner_hex,
            &self.expected_origin,
            &self.issued_at_unix_ms,
            &self.expires_at_unix_ms,
            &self.verified_at_unix_ms,
        ]
        .into_iter()
        .flatten()
        {
            include(field.span());
        }
        if let Some(assertion) = &self.assertion {
            include(assertion.span());
            let fields = assertion.get_ref();
            for field in [
                &fields.credential_id,
                &fields.authenticator_data,
                &fields.client_data_json,
                &fields.signature_compact,
            ]
            .into_iter()
            .flatten()
            {
                include(field.span());
            }
        }
        span
    }
}

fn check_receipt_lengths(content: &str) -> Result<(), ApprovalError> {
    let spans: StoreReceiptSpans =
        toml::from_str(content).map_err(|error| ApprovalError::Toml {
            detail: super::error::toml_error_position(content, error.span().map(|span| span.start)),
        })?;
    for entry in spans.pending {
        if entry.mainnet_presence.is_some_and(|receipt| {
            receipt.get_ref().serialized_span(receipt.span()).len()
                > super::presence::MAINNET_PRESENCE_RECEIPT_MAX_BYTES
        }) {
            return Err(ApprovalError::InvalidEntry {
                detail: "mainnet_presence exceeds its serialized byte bound".to_owned(),
            });
        }
    }
    Ok(())
}

/// Flat on-disk representation of a `PendingApproval` entry.
///
/// Used by the custom `Serialize`/`Deserialize` impls to map the kinded
/// in-memory shape to one flat payment shape and one sub-table per other kind.
/// Each sub-table kind omits the payment-summary flat fields.
#[derive(Debug, Serialize, Deserialize)]
struct PendingApprovalOnDisk {
    #[serde(deserialize_with = "deserialize_approval_nonce")]
    approval_nonce: String,
    #[serde(deserialize_with = "deserialize_process_uid")]
    process_uid: String,
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    // An absent version decodes as version 2.
    #[serde(default = "legacy_attestation_version")]
    attestation_version: u32,
    // The subject's binding convention; absent reads as the envelope text,
    // which is also omitted on write so envelope records keep their bytes.
    #[serde(default, skip_serializing_if = "is_envelope_text")]
    subject_kind: SubjectKind,
    // The approver a version 4 attestation authenticates; absent on an
    // unattested record and on every record written under version 2 or 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attested_approver: Option<AttestedApproverWire>,
    // The presence receipt a version 5 or 6 attestation binds; present only
    // with a mainnet passkey approver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mainnet_presence: Option<MainnetPresenceReceipt>,
    // The strict sink handoff; present only beside a protected consent receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    consent_publication: Option<super::publication::ConsentPublicationV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,

    // PaymentSimulated flat fields — present iff sign_with_passkey is absent.
    #[serde(default)]
    envelope_xdr_b64: Option<String>,
    #[serde(default)]
    envelope_sha256_hex: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_summary_to")]
    summary_to: Option<String>,
    #[serde(default)]
    summary_amount_stroops: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_summary_asset")]
    summary_asset: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_summary_memo")]
    summary_memo: Option<String>,
    #[serde(default)]
    summary_simulated_fee_stroops: Option<u32>,
    #[serde(default)]
    summary_simulated_seq_num: Option<i64>,
    // Present only on a contract payment; TOML omits it on a classic record,
    // which keeps its bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sac_payment_context: Option<crate::sac_payment::SacPaymentContext>,

    // SignWithPasskey sub-table — present iff payment fields and register_passkey are absent.
    #[serde(default)]
    sign_with_passkey: Option<SignWithPasskeyWire>,

    // RegisterPasskey sub-table — present iff payment fields and sign_with_passkey are absent.
    #[serde(default)]
    register_passkey: Option<RegisterPasskeyWire>,

    // ToolsetFirstInvokeGate sub-table — present iff all other kind fields are absent.
    #[serde(default)]
    toolset_first_invoke_gate: Option<ToolsetFirstInvokeGateWire>,

    // TrustlineClawbackOptIn sub-table — present iff all other kind fields are absent.
    #[serde(default)]
    trustline_clawback_opt_in: Option<TrustlineClawbackOptInWire>,

    // TrustlineSimulated sub-table follows the structural kind routing.
    #[serde(default)]
    trustline_simulated: Option<TrustlineSimulatedWire>,

    // ClaimSimulated sub-table — present iff all other kind fields are absent.
    #[serde(default)]
    claim_simulated: Option<ClaimSimulatedWire>,
    #[serde(default)]
    x402_payment: Option<X402PaymentWire>,

    // RuleProposalSimulated sub-table — present iff all other kind fields are absent.
    #[serde(default)]
    rule_proposal_simulated: Option<RuleProposalSimulatedWire>,

    // MppChargeSimulated sub-table — present iff all other kind fields are absent.
    #[serde(default)]
    mpp_charge_simulated: Option<MppChargeSimulatedWire>,

    // Rejected sub-table — present iff all other kind fields are absent.
    #[serde(default)]
    rejected: Option<RejectedWire>,

    // Consumed sub-table — present iff all other kind sub-tables and the
    // PaymentSimulated flat fields are absent. `attestation_blob_b64` may
    // accompany it.
    #[serde(default)]
    consumed: Option<ConsumedWire>,

    // Cross-kind attestation/result fields.
    #[serde(default)]
    attestation_blob_b64: Option<String>,
    #[serde(default)]
    passkey_assertion: Option<AssertionInput>,
    #[serde(default)]
    registration_input: Option<RegistrationInput>,
}

/// Whether `kind` is the default subject kind, which the inbox omits.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes the field by reference"
)]
fn is_envelope_text(kind: &SubjectKind) -> bool {
    *kind == SubjectKind::EnvelopeText
}

/// The layout of an attestation stored before records named theirs.
fn legacy_attestation_version() -> u32 {
    super::attestation::ATTESTATION_VERSION_V2
}

/// On-disk form of [`AttestedApprover`]: `{ kind = "local" }`,
/// `{ kind = "remote", credential_id_b64url = "<id>" }` or
/// `{ kind = "mainnet_passkey", credential_id_b64url = "<id>" }`.
///
/// Unknown fields refuse, and so do a local approver that names a credential
/// and a remote or mainnet passkey approver whose credential ID is absent or
/// not canonical base64url, so a hand-edited approver never decodes as a
/// different one.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestedApproverWire {
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_id_b64url: Option<String>,
}

impl AttestedApproverWire {
    fn from_approver(approver: &AttestedApprover) -> Self {
        match approver {
            AttestedApprover::Local => Self {
                kind: "local".to_owned(),
                credential_id_b64url: None,
            },
            AttestedApprover::Remote {
                credential_id_b64url,
            } => Self {
                kind: "remote".to_owned(),
                credential_id_b64url: Some(credential_id_b64url.clone()),
            },
            AttestedApprover::MainnetPasskey {
                credential_id_b64url,
            } => Self {
                kind: "mainnet_passkey".to_owned(),
                credential_id_b64url: Some(credential_id_b64url.clone()),
            },
        }
    }

    fn into_approver(self) -> Result<AttestedApprover, String> {
        let approver = match (self.kind.as_str(), self.credential_id_b64url) {
            ("local", None) => AttestedApprover::Local,
            ("remote", Some(credential_id_b64url)) => AttestedApprover::Remote {
                credential_id_b64url,
            },
            ("mainnet_passkey", Some(credential_id_b64url)) => AttestedApprover::MainnetPasskey {
                credential_id_b64url,
            },
            _ => return Err("attested_approver is malformed".to_owned()),
        };
        if !approver.is_well_formed() {
            return Err("attested_approver names a malformed credential id".to_owned());
        }
        Ok(approver)
    }
}

/// Optional `summary_to` deserializer: a present value has the G or C shape
/// `^[GC][A-Z2-7]{55}$` or the M shape `^M[A-Z2-7]{68}$`, and `None` passes
/// through unchanged.
///
/// The shape check keeps control text out of terminal renderings. The entry
/// check decides the canonical form: [`DestinationCheck::Strict`] refuses
/// any other text, and a stored entry loads and refuses each use instead.
fn deserialize_opt_summary_to<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt: Option<String> = Option::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(s) if strkey_shaped(&s, b"GC", 56) || strkey_shaped(&s, b"M", 69) => Ok(Some(s)),
        Some(_) => Err(serde::de::Error::custom(SUMMARY_TO_SHAPE_REASON)),
    }
}

/// Why a stored payment summary's destination does not load.
const SUMMARY_TO_SHAPE_REASON: &str = "summary_to must have the shape of a G account, M address \
     or C contract; repair the pending approval record.";

/// Why a payment summary's destination refuses.
const SUMMARY_TO_REASON: &str =
    "summary_to must be a canonical G account or M address; repair the pending approval record.";

/// Why a contract payment summary's destination refuses.
const CONTRACT_SUMMARY_TO_REASON: &str = "a contract payment's summary_to must be a canonical C \
     contract; repair the pending approval record.";

fn summary_to_reason(context: Option<&crate::sac_payment::SacPaymentContext>) -> &'static str {
    if context.is_some() {
        CONTRACT_SUMMARY_TO_REASON
    } else {
        SUMMARY_TO_REASON
    }
}

fn is_payment_account(text: &str) -> bool {
    crate::payment_accounts::PaymentAccount::parse(text).is_ok()
}

/// Whether a payment summary names the destination its record admits: a
/// canonical C contract with a contract payment context, otherwise a
/// canonical G account or M address.
fn payment_destination_admitted(
    summary_to: &str,
    context: Option<&crate::sac_payment::SacPaymentContext>,
) -> bool {
    match context {
        Some(_) => crate::sac_payment::is_canonical_contract(summary_to),
        None => is_payment_account(summary_to),
    }
}

/// Whether `text` is `len` characters: one of `prefixes`, then `[A-Z2-7]`.
fn strkey_shaped(text: &str, prefixes: &[u8], len: usize) -> bool {
    text.len() == len
        && prefixes.contains(&text.as_bytes()[0])
        && text[1..]
            .chars()
            .all(|c| matches!(c, 'A'..='Z' | '2'..='7'))
}

/// Whether a payment summary names a destination its record does not admit,
/// or a `sign-payment` request names one other than a canonical G, M, or C address.
pub(crate) fn holds_refused_destination(kind: &ApprovalKind) -> bool {
    match kind {
        ApprovalKind::PaymentSimulated {
            summary_to,
            sac_payment_context,
            ..
        } => !payment_destination_admitted(summary_to, sac_payment_context.as_ref()),
        ApprovalKind::ToolsetFirstInvokeGate {
            capability,
            destination,
            ..
        } => super::toolset_grant::check_grant_destination(capability, destination).is_err(),
        _ => false,
    }
}

/// Optional `summary_asset` deserialiser.
fn deserialize_opt_summary_asset<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt: Option<String> = Option::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(s) => {
            if s == "XLM" {
                return Ok(Some(s));
            }
            if let Some((code, issuer)) = s.split_once(':') {
                let code_valid = !code.is_empty()
                    && code.len() <= 12
                    && code.chars().all(|c| c.is_ascii_alphanumeric());
                let issuer_valid = issuer.len() == 56
                    && issuer.starts_with('G')
                    && issuer[1..]
                        .chars()
                        .all(|c| matches!(c, 'A'..='Z' | '2'..='7'));
                if code_valid && issuer_valid {
                    return Ok(Some(s));
                }
            }
            Err(serde::de::Error::custom(
                "summary_asset must be XLM or a 1-12 character ASCII alphanumeric code followed by a colon and a G-strkey; repair the pending approval record.",
            ))
        }
    }
}

/// Optional `summary_memo` deserialiser.
fn deserialize_opt_summary_memo<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt: Option<String> = Option::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(s) => {
            if s.len() > 28 {
                return Err(serde::de::Error::custom(format!(
                    "summary_memo must be ≤ 28 bytes (Stellar MemoText limit), got {} bytes",
                    s.len()
                )));
            }
            if !s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                return Err(serde::de::Error::custom(
                    "summary_memo must contain only printable ASCII (graphic chars or space)",
                ));
            }
            Ok(Some(s))
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// PendingApproval
// ─────────────────────────────────────────────────────────────────────────────

/// A single pending wallet-issued approval record.
///
/// The `kind` field discriminates between the approval flows:
///
/// - [`ApprovalKind::PaymentSimulated`]: simulate-then-commit payment flow.
///   Attested via HMAC-SHA256 blob stored in `attestation_blob_b64`.
/// - [`ApprovalKind::SignWithPasskey`]: browser WebAuthn signing ceremony flow.
///   The assertion bytes are stored in `passkey_assertion` after the bridge
///   POST handler calls `record_passkey_assertion`.
/// - [`ApprovalKind::RegisterPasskey`]: browser WebAuthn registration ceremony
///   flow. The registration result is stored in `registration_input` after the
///   bridge POST handler calls `record_passkey_registration`.
///
/// # Legacy TOML compatibility
///
/// On-disk files that contain the payment-summary fields flat on the
/// `[[pending]]` entry load cleanly as `kind: PaymentSimulated { ... }`
/// via the custom `Deserialize` impl — no migration step required.
///
/// # Field notes
///
/// - `approval_nonce`: random, URL-safe base64 no-pad, 16 bytes → 22 chars.
///   Validated on deserialisation to reject tampered entries.
/// - `process_uid`: numeric UID on Unix, Windows SID on Windows, or
///   `"non-unix-stub"` on other non-Unix targets.
///   Validated on deserialisation to reject Unicode-direction-mark injection.
/// - `attestation_blob_b64`: set by `record_attestation` or the kind's own
///   `record_*_attestation` method; see the field doc. One-shot; cannot be
///   overwritten.
/// - `passkey_assertion`: set by `record_passkey_assertion` (SignWithPasskey only).
///   One-shot; cannot be overwritten.
/// - `registration_input` (embedded in `ApprovalKind::RegisterPasskey`): set by
///   `record_passkey_registration` — RegisterPasskey only. One-shot; cannot be overwritten.
/// - The result fields are mutually exclusive by construction (each lives in its own arm).
#[derive(Clone)]
#[non_exhaustive]
pub struct PendingApproval {
    /// Wallet-issued approval identifier.
    ///
    /// Random, URL-safe base64 no-pad encoding of 16 `OsRng` bytes (22 chars).
    /// Validated on deserialisation: must be exactly 22 chars and contain only
    /// base64url-alphabet characters.
    pub approval_nonce: String,

    /// Platform-stable user identity bound at attestation time.
    ///
    /// Set to the value of `process_uid_for_attestation()` at the time the
    /// simulate path stores this entry.  The `record_attestation` path confirms
    /// the attesting user matches this value (enforced by the HMAC input domain).
    ///
    /// Validated on deserialisation: must be numeric ASCII, a Windows SID, or
    /// `"non-unix-stub"`.
    pub process_uid: String,

    /// Unix epoch timestamp (milliseconds) when this entry was created.
    pub created_at_unix_ms: u64,

    /// Unix epoch timestamp (milliseconds) when this entry expires.
    ///
    /// Entries with `expires_at_unix_ms <= now` are treated as expired.
    pub expires_at_unix_ms: u64,

    /// Rule-provided explanation displayed to the operator; never a trust input.
    pub reason: Option<String>,

    /// The kind-discriminated approval data.
    ///
    /// Carries all fields specific to the approval flow
    /// (`PaymentSimulated` or `SignWithPasskey`).
    pub kind: ApprovalKind,

    /// HMAC-SHA256 attestation blob, base64-encoded (URL-safe no-pad).
    ///
    /// `None` until the operator runs `stellar-agent approve --id <nonce> --profile <name>`.
    /// Set by `record_attestation` (`PaymentSimulated` / `ClaimSimulated` / `TrustlineSimulated`,
    /// over `envelope_sha256_hex`), by `record_rule_proposal_attestation`
    /// (`RuleProposalSimulated`, over `proposal_sha256`), or by
    /// `record_trustline_clawback_opt_in_attestation`
    /// (`TrustlineClawbackOptIn`, over the opt-in digest). It is the generic
    /// slot every digest-HMAC-attestable kind shares. Once set, this field
    /// cannot be overwritten.
    pub attestation_blob_b64: Option<String>,

    /// WebAuthn assertion bytes recorded by the bridge POST handler.
    ///
    /// `None` until `record_passkey_assertion` is called by the bridge.
    /// Set by `record_passkey_assertion` — SignWithPasskey only.
    /// Once set, this field cannot be overwritten.
    pub passkey_assertion: Option<AssertionInput>,

    /// The layout `attestation_blob_b64` is computed under.
    ///
    /// [`super::attestation::PENDING_ATTESTATION_VERSION`] for every record
    /// this build creates and for every attestation it records, which covers
    /// the record's kind, its lifetime and [`Self::attested_approver`]. A
    /// record written without the field reads as
    /// [`super::attestation::ATTESTATION_VERSION_V2`]; a record under any
    /// version other than 4 verifies nothing (see [`Self::attestation_scope`]).
    pub attestation_version: u32,

    /// Who approved this record, as its version 4 attestation authenticates
    /// it.
    ///
    /// `None` on an unattested record. Set in the same store replacement as
    /// `attestation_blob_b64` and `attestation_version`, from the verified
    /// identity of the approving surface. An attested record without an
    /// approver never verifies: missing provenance is never read as local.
    pub attested_approver: Option<AttestedApprover>,

    /// The WebAuthn presence receipt of a protected consent.
    ///
    /// Present only with a version 5 or 6 attestation and a
    /// [`AttestedApprover::MainnetPasskey`] approver. The protected attester
    /// writes all three in one store replacement: version 5 on an
    /// envelope-text record, version 6 on an intent-digest record. Distinct from
    /// [`Self::passkey_assertion`], which belongs to `SignWithPasskey`. A
    /// consumed tombstone retains it with the blob it is bound into.
    pub mainnet_presence: Option<MainnetPresenceReceipt>,

    /// The sink handoff of a strict protected consent, stored in the same
    /// replacement as the blob and receipt it binds.
    ///
    /// Present only with [`Self::mainnet_presence`]. A compatibility,
    /// standard or clawback opt-in consent stores none. Only
    /// [`super::publication::verify_consent_publication`] reads its sink. A
    /// consumed tombstone retains it with its blob.
    pub consent_publication: Option<super::publication::ConsentPublicationV1>,

    /// The binding convention of the approved subject.
    ///
    /// [`SubjectKind::EnvelopeText`] for every record a constructor writes,
    /// and [`SubjectKind::IntentDigest`] for a payment, claim or trustline
    /// whose consent binds the canonical intent digest. The attestation
    /// layout follows it (see [`Self::attestation_scope`]), so an edited
    /// value selects no layout or one the stored blob fails. A consumed
    /// tombstone keeps it; a rejected tombstone writes the default.
    pub subject_kind: SubjectKind,
}

impl std::fmt::Debug for PendingApproval {
    /// Redacted `Debug` impl: `passkey_assertion` shows length-only fields when
    /// present; `attestation_blob_b64` is redacted to `Some(<set>)` / `None`.
    /// `ApprovalKind::RegisterPasskey` embeds `registration_input` and its
    /// `Debug` impl (in `ApprovalKind`) likewise redacts it.
    ///
    /// Raw assertion bytes MUST NOT appear in debug output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let attest_display = if self.attestation_blob_b64.is_some() {
            "Some(<set>)"
        } else {
            "None"
        };
        let passkey_display = if let Some(ref a) = self.passkey_assertion {
            format!(
                "Some(credential_id_len={} authenticator_data_len={} \
                 client_data_json_len={} signature_compact_len={})",
                a.credential_id.len(),
                a.authenticator_data.len(),
                a.client_data_json.len(),
                a.signature_compact.len()
            )
        } else {
            "None".to_owned()
        };
        f.debug_struct("PendingApproval")
            .field("approval_nonce", &self.approval_nonce)
            .field("process_uid", &self.process_uid)
            .field("created_at_unix_ms", &self.created_at_unix_ms)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("reason", &self.reason)
            .field("kind", &self.kind)
            .field("attestation_blob_b64", &attest_display)
            .field("passkey_assertion", &passkey_display)
            .field("attestation_version", &self.attestation_version)
            .field("attested_approver", &self.attested_approver)
            .field("mainnet_presence", &self.mainnet_presence)
            .field("consent_publication", &self.consent_publication)
            .field("subject_kind", &self.subject_kind)
            .finish()
    }
}

impl Serialize for PendingApproval {
    /// Custom serializer maps each kind to its structurally distinct TOML representation.
    ///
    /// - `PaymentSimulated`: serialises the payment-summary fields flat on
    ///   the entry (no sub-tables; preserves on-disk compatibility).
    /// - `TrustlineSimulated`: serializes a `trustline_simulated = { ... }` sub-table
    ///   and omits the payment-summary flat fields.
    /// - `SignWithPasskey`: serialises a `sign_with_passkey = { ... }` sub-table
    ///   and omits the payment-summary flat fields.
    /// - `RegisterPasskey`: serialises a `register_passkey = { ... }` sub-table.
    /// - `ToolsetFirstInvokeGate`: serialises a `toolset_first_invoke_gate = { ... }`
    ///   sub-table.
    /// - `TrustlineClawbackOptIn`: serialises a `trustline_clawback_opt_in = { ... }`
    ///   sub-table.
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Decompose kind into flat wire fields.
        let (
            envelope_xdr_b64,
            envelope_sha256_hex,
            summary_to,
            summary_amount_stroops,
            summary_asset,
            summary_memo,
            summary_simulated_fee_stroops,
            summary_simulated_seq_num,
            sign_with_passkey,
            register_passkey,
            toolset_first_invoke_gate,
            trustline_clawback_opt_in,
            claim_simulated,
            rule_proposal_simulated,
            mpp_charge_simulated,
            rejected,
            consumed,
            trustline_simulated,
            // registration_input lives inside the RegisterPasskey arm; extract it here
            // so it can be written to the top-level on-disk field.
            registration_input_for_disk,
        ) = match &self.kind {
            ApprovalKind::X402Payment { .. } => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None,
            ),
            ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_to,
                summary_amount_stroops,
                summary_asset,
                summary_memo,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
                sac_payment_context: _,
            } => (
                Some(envelope_xdr_b64.as_str()),
                Some(envelope_sha256_hex.as_str()),
                Some(summary_to.as_str()),
                Some(*summary_amount_stroops),
                Some(summary_asset.as_str()),
                summary_memo.as_deref(),
                Some(*summary_simulated_fee_stroops),
                Some(*summary_simulated_seq_num),
                None::<SignWithPasskeyWire>,
                None::<RegisterPasskeyWire>,
                None::<ToolsetFirstInvokeGateWire>,
                None::<TrustlineClawbackOptInWire>,
                None::<ClaimSimulatedWire>,
                None::<RuleProposalSimulatedWire>,
                None::<MppChargeSimulatedWire>,
                None::<RejectedWire>,
                None::<ConsumedWire>,
                None::<TrustlineSimulatedWire>,
                None::<RegistrationInput>,
            ),
            ApprovalKind::SignWithPasskey {
                auth_digest,
                credential_id,
                smart_account_redacted,
                rule_ids,
                csrf_token,
                rp_id,
            } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(SignWithPasskeyWire {
                    auth_digest: *auth_digest,
                    credential_id: credential_id.clone(),
                    smart_account_redacted: smart_account_redacted.clone(),
                    rule_ids: rule_ids.clone(),
                    csrf_token: *csrf_token,
                    rp_id: rp_id.clone(),
                }),
                None::<RegisterPasskeyWire>,
                None::<ToolsetFirstInvokeGateWire>,
                None::<TrustlineClawbackOptInWire>,
                None::<ClaimSimulatedWire>,
                None::<RuleProposalSimulatedWire>,
                None::<MppChargeSimulatedWire>,
                None::<RejectedWire>,
                None::<ConsumedWire>,
                None::<TrustlineSimulatedWire>,
                None::<RegistrationInput>,
            ),
            ApprovalKind::RegisterPasskey {
                smart_account_redacted,
                rule_ids,
                csrf_token,
                rp_id,
                user_handle,
                registration_input,
                registration_challenge,
            } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None::<SignWithPasskeyWire>,
                Some(RegisterPasskeyWire {
                    smart_account_redacted: smart_account_redacted.clone(),
                    rule_ids: rule_ids.clone(),
                    csrf_token: *csrf_token,
                    rp_id: rp_id.clone(),
                    user_handle: *user_handle,
                    registration_challenge: *registration_challenge,
                }),
                None::<ToolsetFirstInvokeGateWire>,
                None::<TrustlineClawbackOptInWire>,
                None::<ClaimSimulatedWire>,
                None::<RuleProposalSimulatedWire>,
                None::<MppChargeSimulatedWire>,
                None::<RejectedWire>,
                None::<ConsumedWire>,
                None::<TrustlineSimulatedWire>,
                registration_input.clone(),
            ),
            ApprovalKind::ToolsetFirstInvokeGate {
                toolset_name,
                install_id,
                package_version,
                package_shasum,
                capability,
                destination,
                asset,
                amount_min_stroops,
                amount_max_stroops,
            } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None::<SignWithPasskeyWire>,
                None::<RegisterPasskeyWire>,
                Some(ToolsetFirstInvokeGateWire {
                    toolset_name: toolset_name.clone(),
                    install_id: install_id.clone(),
                    package_version: package_version.clone(),
                    package_shasum: package_shasum.clone(),
                    capability: capability.clone(),
                    destination: destination.clone(),
                    asset: asset.clone(),
                    amount_min_stroops: *amount_min_stroops,
                    amount_max_stroops: *amount_max_stroops,
                }),
                None::<TrustlineClawbackOptInWire>,
                None::<ClaimSimulatedWire>,
                None::<RuleProposalSimulatedWire>,
                None::<MppChargeSimulatedWire>,
                None::<RejectedWire>,
                None::<ConsumedWire>,
                None::<TrustlineSimulatedWire>,
                None::<RegistrationInput>,
            ),
            ApprovalKind::TrustlineClawbackOptIn {
                network,
                code,
                issuer,
            } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None::<SignWithPasskeyWire>,
                None::<RegisterPasskeyWire>,
                None::<ToolsetFirstInvokeGateWire>,
                Some(TrustlineClawbackOptInWire {
                    network: network.clone(),
                    code: code.clone(),
                    issuer: issuer.clone(),
                }),
                None::<ClaimSimulatedWire>,
                None::<RuleProposalSimulatedWire>,
                None::<MppChargeSimulatedWire>,
                None::<RejectedWire>,
                None::<ConsumedWire>,
                None::<TrustlineSimulatedWire>,
                None::<RegistrationInput>,
            ),
            ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_holder,
                summary_asset_code,
                summary_asset_issuer,
                summary_limit_stroops,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
            } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None::<SignWithPasskeyWire>,
                None::<RegisterPasskeyWire>,
                None::<ToolsetFirstInvokeGateWire>,
                None::<TrustlineClawbackOptInWire>,
                None::<ClaimSimulatedWire>,
                None::<RuleProposalSimulatedWire>,
                None::<MppChargeSimulatedWire>,
                None::<RejectedWire>,
                None::<ConsumedWire>,
                Some(TrustlineSimulatedWire {
                    envelope_xdr_b64: envelope_xdr_b64.clone(),
                    envelope_sha256_hex: envelope_sha256_hex.clone(),
                    holder: summary_holder.clone(),
                    asset_code: summary_asset_code.clone(),
                    asset_issuer: summary_asset_issuer.clone(),
                    limit_stroops: *summary_limit_stroops,
                    simulated_fee_stroops: *summary_simulated_fee_stroops,
                    simulated_seq_num: *summary_simulated_seq_num,
                }),
                None::<RegistrationInput>,
            ),
            ApprovalKind::ClaimSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_balance_id_hex72,
                summary_balance_id_strkey,
                summary_asset,
                summary_amount_stroops,
                summary_source,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
            } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None::<SignWithPasskeyWire>,
                None::<RegisterPasskeyWire>,
                None::<ToolsetFirstInvokeGateWire>,
                None::<TrustlineClawbackOptInWire>,
                Some(ClaimSimulatedWire {
                    envelope_xdr_b64: envelope_xdr_b64.clone(),
                    envelope_sha256_hex: envelope_sha256_hex.clone(),
                    summary_balance_id_hex72: summary_balance_id_hex72.clone(),
                    summary_balance_id_strkey: summary_balance_id_strkey.clone(),
                    summary_asset: summary_asset.clone(),
                    summary_amount_stroops: *summary_amount_stroops,
                    summary_source: summary_source.clone(),
                    summary_simulated_fee_stroops: *summary_simulated_fee_stroops,
                    summary_simulated_seq_num: *summary_simulated_seq_num,
                }),
                None::<RuleProposalSimulatedWire>,
                None::<MppChargeSimulatedWire>,
                None::<RejectedWire>,
                None::<ConsumedWire>,
                None::<TrustlineSimulatedWire>,
                None::<RegistrationInput>,
            ),
            ApprovalKind::RuleProposalSimulated {
                smart_account,
                smart_account_redacted,
                network_passphrase,
                chain_id,
                definition,
                proposal_sha256,
                summary_line,
            } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None::<SignWithPasskeyWire>,
                None::<RegisterPasskeyWire>,
                None::<ToolsetFirstInvokeGateWire>,
                None::<TrustlineClawbackOptInWire>,
                None::<ClaimSimulatedWire>,
                Some(RuleProposalSimulatedWire {
                    smart_account: smart_account.clone(),
                    smart_account_redacted: smart_account_redacted.clone(),
                    network_passphrase: network_passphrase.clone(),
                    chain_id: chain_id.clone(),
                    definition: definition.clone(),
                    proposal_sha256: *proposal_sha256,
                    summary_line: summary_line.clone(),
                }),
                None::<MppChargeSimulatedWire>,
                None::<RejectedWire>,
                None::<ConsumedWire>,
                None::<TrustlineSimulatedWire>,
                None::<RegistrationInput>,
            ),
            ApprovalKind::MppChargeSimulated {
                authorization_fingerprint,
                authorization_context,
                prepared_artifact_hash,
                profile,
                chain_id,
                payer,
                transport,
                authority,
                target,
                amount,
                currency,
                recipient,
                challenge_expires_at_unix,
                simulated_fee_stroops,
            } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None::<SignWithPasskeyWire>,
                None::<RegisterPasskeyWire>,
                None::<ToolsetFirstInvokeGateWire>,
                None::<TrustlineClawbackOptInWire>,
                None::<ClaimSimulatedWire>,
                None::<RuleProposalSimulatedWire>,
                Some(MppChargeSimulatedWire {
                    authorization_fingerprint: *authorization_fingerprint,
                    authorization_context: *authorization_context,
                    prepared_artifact_hash: *prepared_artifact_hash,
                    profile: profile.clone(),
                    chain_id: chain_id.clone(),
                    payer: payer.clone(),
                    transport: transport.clone(),
                    authority: authority.clone(),
                    target: target.clone(),
                    amount: amount.clone(),
                    currency: currency.clone(),
                    recipient: recipient.clone(),
                    challenge_expires_at_unix: *challenge_expires_at_unix,
                    simulated_fee_stroops: *simulated_fee_stroops,
                }),
                None::<RejectedWire>,
                None::<ConsumedWire>,
                None::<TrustlineSimulatedWire>,
                None::<RegistrationInput>,
            ),
            ApprovalKind::Rejected { original_kind_name } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None::<SignWithPasskeyWire>,
                None::<RegisterPasskeyWire>,
                None::<ToolsetFirstInvokeGateWire>,
                None::<TrustlineClawbackOptInWire>,
                None::<ClaimSimulatedWire>,
                None::<RuleProposalSimulatedWire>,
                None::<MppChargeSimulatedWire>,
                Some(RejectedWire {
                    original_kind_name: original_kind_name.clone(),
                }),
                None::<ConsumedWire>,
                None::<TrustlineSimulatedWire>,
                None::<RegistrationInput>,
            ),
            ApprovalKind::Consumed {
                original_kind_name,
                tx_hash,
                outcome,
            } => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None::<SignWithPasskeyWire>,
                None::<RegisterPasskeyWire>,
                None::<ToolsetFirstInvokeGateWire>,
                None::<TrustlineClawbackOptInWire>,
                None::<ClaimSimulatedWire>,
                None::<RuleProposalSimulatedWire>,
                None::<MppChargeSimulatedWire>,
                None::<RejectedWire>,
                Some(ConsumedWire {
                    original_kind_name: original_kind_name.clone(),
                    tx_hash: tx_hash.clone(),
                    outcome: outcome.label().to_owned(),
                }),
                None::<TrustlineSimulatedWire>,
                None::<RegistrationInput>,
            ),
        };

        let x402_payment = match &self.kind {
            ApprovalKind::X402Payment {
                intent_digest,
                root_invocation_xdr,
                payee,
                amount,
                asset,
                home_domain,
            } => Some(X402PaymentWire {
                intent_digest: crate::hex::encode(intent_digest),
                root_invocation_xdr: root_invocation_xdr.clone(),
                payee: payee.clone(),
                amount: amount.clone(),
                asset: asset.clone(),
                home_domain: home_domain.clone(),
            }),
            _ => None,
        };
        let on_disk = PendingApprovalOnDisk {
            x402_payment,
            approval_nonce: self.approval_nonce.clone(),
            process_uid: self.process_uid.clone(),
            created_at_unix_ms: self.created_at_unix_ms,
            expires_at_unix_ms: self.expires_at_unix_ms,
            attestation_version: self.attestation_version,
            subject_kind: self.subject_kind,
            attested_approver: self
                .attested_approver
                .as_ref()
                .map(AttestedApproverWire::from_approver),
            mainnet_presence: self.mainnet_presence.clone(),
            consent_publication: self.consent_publication.clone(),
            reason: self.reason.clone(),
            envelope_xdr_b64: envelope_xdr_b64.map(ToOwned::to_owned),
            envelope_sha256_hex: envelope_sha256_hex.map(ToOwned::to_owned),
            summary_to: summary_to.map(ToOwned::to_owned),
            summary_amount_stroops,
            summary_asset: summary_asset.map(ToOwned::to_owned),
            summary_memo: summary_memo.map(ToOwned::to_owned),
            summary_simulated_fee_stroops,
            summary_simulated_seq_num,
            sac_payment_context: match &self.kind {
                ApprovalKind::PaymentSimulated {
                    sac_payment_context,
                    ..
                } => sac_payment_context.clone(),
                _ => None,
            },
            sign_with_passkey,
            register_passkey,
            toolset_first_invoke_gate,
            trustline_clawback_opt_in,
            claim_simulated,
            rule_proposal_simulated,
            mpp_charge_simulated,
            rejected,
            consumed,
            attestation_blob_b64: self.attestation_blob_b64.clone(),
            passkey_assertion: self.passkey_assertion.clone(),
            trustline_simulated,
            registration_input: registration_input_for_disk,
        };
        on_disk.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PendingApproval {
    /// Custom deserialiser: routes the flat on-disk shape to the kinded
    /// in-memory shape and rejects tampered or cross-kind-contaminated entries.
    ///
    /// A census rejects multiple kind sub-tables before routing the entry:
    /// all competing kind sub-tables must be absent.
    ///
    /// 1. `sign_with_passkey` present → `ApprovalKind::SignWithPasskey`.
    ///    - All `PaymentSimulated` flat fields MUST be absent.
    ///    - `attestation_blob_b64` MUST be absent.
    ///    - `registration_input` MUST be absent.
    ///    - `register_passkey` sub-table MUST be absent.
    ///    - `toolset_first_invoke_gate` sub-table MUST be absent.
    ///    - `trustline_clawback_opt_in` sub-table MUST be absent.
    ///    - Validates `SignWithPasskey` invariants on reload.
    ///
    /// 2. `register_passkey` present → `ApprovalKind::RegisterPasskey`.
    ///    - All `PaymentSimulated` flat fields MUST be absent.
    ///    - `attestation_blob_b64` MUST be absent.
    ///    - `passkey_assertion` MUST be absent.
    ///    - `sign_with_passkey` sub-table MUST be absent.
    ///    - `toolset_first_invoke_gate` sub-table MUST be absent.
    ///    - `trustline_clawback_opt_in` sub-table MUST be absent.
    ///    - Validates `RegisterPasskey` invariants on reload.
    ///
    /// 3. `toolset_first_invoke_gate` present → `ApprovalKind::ToolsetFirstInvokeGate`.
    ///    - All `PaymentSimulated` flat fields MUST be absent.
    ///    - `attestation_blob_b64` MUST be absent.
    ///    - `passkey_assertion` MUST be absent.
    ///    - `registration_input` MUST be absent.
    ///    - `sign_with_passkey`, `register_passkey`, and `trustline_clawback_opt_in`
    ///      sub-tables MUST be absent.
    ///    - Validates `ToolsetFirstInvokeGate` field invariants on reload.
    ///
    /// 4. `trustline_clawback_opt_in` present → `ApprovalKind::TrustlineClawbackOptIn`.
    ///    - All `PaymentSimulated` flat fields MUST be absent.
    ///    - `passkey_assertion` and `registration_input` MUST be absent.
    ///    - `attestation_blob_b64` MAY be present: it holds the operator's
    ///      HMAC once the opt-in is attested.
    ///    - All other sub-tables MUST be absent.
    ///    - Validates `TrustlineClawbackOptIn` field invariants on reload.
    ///
    /// 5. `trustline_simulated` present: `ApprovalKind::TrustlineSimulated`.
    ///    - All payment flat fields, `passkey_assertion`, and `registration_input` must be absent.
    ///    - `attestation_blob_b64` may hold the operator's envelope HMAC.
    ///    - Validates trustline identifiers and the limit on reload.
    ///
    /// 6. `claim_simulated` present: `ApprovalKind::ClaimSimulated`.
    /// 7. `rule_proposal_simulated` present: `ApprovalKind::RuleProposalSimulated`.
    /// 8. `mpp_charge_simulated` present: `ApprovalKind::MppChargeSimulated`.
    /// 9. `rejected` present: `ApprovalKind::Rejected`.
    /// 10. `consumed` present: `ApprovalKind::Consumed`.
    /// 11. Otherwise: `ApprovalKind::PaymentSimulated` from flat fields.
    ///    - `passkey_assertion` MUST be absent.
    ///    - `registration_input` MUST be absent.
    ///
    /// This routing handles both the flat-field legacy format and all current
    /// sub-table arm shapes, while closing tampered-on-disk attack vectors via
    /// cross-kind field contamination checks and construction-time validators.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = PendingApprovalOnDisk::deserialize(deserializer)?;
        Self::from_on_disk(raw, DestinationCheck::Strict)
    }
}

/// How decoding treats a payment destination.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DestinationCheck {
    /// A request from outside the store: the destination must be a
    /// canonical address admitted by its payment context.
    Strict,
    /// A stored entry: the destination needs only its stored shape, and each
    /// use of the entry checks the canonical form.
    Shape,
}

/// A stored entry decoded with [`DestinationCheck::Shape`].
struct StoredEntry(PendingApproval);

impl<'de> Deserialize<'de> for StoredEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = PendingApprovalOnDisk::deserialize(deserializer)?;
        PendingApproval::from_on_disk(raw, DestinationCheck::Shape).map(Self)
    }
}

/// The store file decoded with [`DestinationCheck::Shape`].
#[derive(Deserialize)]
struct StoredFile {
    #[serde(default)]
    pending: Vec<StoredEntry>,
    #[serde(default)]
    payment_recovery: Option<toml::Value>,
}

impl PendingApproval {
    fn from_on_disk<E: serde::de::Error>(
        mut raw: PendingApprovalOnDisk,
        destinations: DestinationCheck,
    ) -> Result<Self, E> {
        let subject_kind = raw.subject_kind;

        // An approver is recorded together with the blob it authenticates;
        // one without the other is a hand-edited record.
        let attested_approver = match raw.attested_approver.take() {
            None => None,
            Some(_) if raw.attestation_blob_b64.is_none() => {
                return Err(serde::de::Error::custom(
                    "attested_approver is present without an attestation",
                ));
            }
            Some(wire) => Some(wire.into_approver().map_err(serde::de::Error::custom)?),
        };
        // A presence receipt, a mainnet passkey approver for the receipt's
        // credential and a protected consent version (5 or 6) are recorded
        // together. Any one without the others marks a hand-edited or
        // cross-version record. Which of the two versions belongs to the
        // record's subject kind is the attestation scope's decision.
        let mainnet_presence = raw.mainnet_presence.take();
        let passkey_approver = matches!(
            attested_approver,
            Some(AttestedApprover::MainnetPasskey { .. })
        );
        let mainnet_version = matches!(
            raw.attestation_version,
            super::attestation::MAINNET_ATTESTATION_VERSION
                | super::attestation::MAINNET_INTENT_ATTESTATION_VERSION
        );
        let same_credential = match (&attested_approver, &mainnet_presence) {
            (
                Some(AttestedApprover::MainnetPasskey {
                    credential_id_b64url,
                }),
                Some(receipt),
            ) => receipt.credential_id_b64url() == *credential_id_b64url,
            _ => true,
        };
        if mainnet_presence.is_some() && raw.attestation_blob_b64.is_none() {
            return Err(serde::de::Error::custom(
                "mainnet_presence is present without an attestation",
            ));
        }
        if mainnet_presence.is_some() != passkey_approver
            || passkey_approver != mainnet_version
            || !same_credential
        {
            return Err(serde::de::Error::custom(
                "mainnet_presence, a mainnet_passkey approver and a mainnet attestation version \
                 are recorded together",
            ));
        }
        let consent_publication = raw.consent_publication.take();
        if consent_publication.is_some() && mainnet_presence.is_none() {
            return Err(serde::de::Error::custom(
                "consent_publication is present without a mainnet consent",
            ));
        }

        let present_subtables = [
            ("sign_with_passkey", raw.sign_with_passkey.is_some()),
            ("register_passkey", raw.register_passkey.is_some()),
            (
                "toolset_first_invoke_gate",
                raw.toolset_first_invoke_gate.is_some(),
            ),
            (
                "trustline_clawback_opt_in",
                raw.trustline_clawback_opt_in.is_some(),
            ),
            ("trustline_simulated", raw.trustline_simulated.is_some()),
            ("claim_simulated", raw.claim_simulated.is_some()),
            ("x402_payment", raw.x402_payment.is_some()),
            (
                "rule_proposal_simulated",
                raw.rule_proposal_simulated.is_some(),
            ),
            ("mpp_charge_simulated", raw.mpp_charge_simulated.is_some()),
            ("rejected", raw.rejected.is_some()),
            ("consumed", raw.consumed.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, present)| present.then_some(name))
        .collect::<Vec<_>>();
        if present_subtables.len() > 1 {
            return Err(serde::de::Error::custom(format!(
                "cross-kind field contamination: approval entry carries multiple kind sub-tables: {}",
                present_subtables.join(", ")
            )));
        }
        if raw.sac_payment_context.is_some() && !present_subtables.is_empty() {
            return Err(serde::de::Error::custom(
                "cross-kind field contamination: only a payment entry carries sac_payment_context",
            ));
        }

        let kind = if let Some(swp) = raw.sign_with_passkey {
            // Cross-kind contamination check: SignWithPasskey must not carry
            // PaymentSimulated flat fields, attestation blob, registration_input,
            // register_passkey, or toolset_first_invoke_gate sub-tables.
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("attestation_blob_b64", raw.attestation_blob_b64.is_some()),
                ("register_passkey", raw.register_passkey.is_some()),
                ("registration_input", raw.registration_input.is_some()),
                (
                    "toolset_first_invoke_gate",
                    raw.toolset_first_invoke_gate.is_some(),
                ),
                (
                    "trustline_clawback_opt_in",
                    raw.trustline_clawback_opt_in.is_some(),
                ),
                ("trustline_simulated", raw.trustline_simulated.is_some()),
                ("claim_simulated", raw.claim_simulated.is_some()),
                (
                    "rule_proposal_simulated",
                    raw.rule_proposal_simulated.is_some(),
                ),
                ("rejected", raw.rejected.is_some()),
                ("consumed", raw.consumed.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: SignWithPasskey entry must not carry \
                         field `{field}`",
                    )));
                }
            }

            // Run construction-time invariants on the on-disk SignWithPasskey
            // fields. Closes the tamper-defence gap on the deserialise path.
            validate_sign_with_passkey_invariants(
                &swp.credential_id,
                &swp.rule_ids,
                &swp.smart_account_redacted,
                &swp.rp_id,
            )
            .map_err(serde::de::Error::custom)?;

            if let Some(ref assertion) = raw.passkey_assertion {
                validate_assertion_input_invariants(assertion).map_err(serde::de::Error::custom)?;
            }

            ApprovalKind::SignWithPasskey {
                auth_digest: swp.auth_digest,
                credential_id: swp.credential_id,
                smart_account_redacted: swp.smart_account_redacted,
                rule_ids: swp.rule_ids,
                csrf_token: swp.csrf_token,
                rp_id: swp.rp_id,
            }
        } else if let Some(rp) = raw.register_passkey {
            // Cross-kind contamination check: RegisterPasskey must not carry
            // PaymentSimulated flat fields, attestation blob, passkey_assertion,
            // sign_with_passkey, or toolset_first_invoke_gate sub-tables.
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("attestation_blob_b64", raw.attestation_blob_b64.is_some()),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                (
                    "toolset_first_invoke_gate",
                    raw.toolset_first_invoke_gate.is_some(),
                ),
                (
                    "trustline_clawback_opt_in",
                    raw.trustline_clawback_opt_in.is_some(),
                ),
                ("trustline_simulated", raw.trustline_simulated.is_some()),
                ("claim_simulated", raw.claim_simulated.is_some()),
                (
                    "rule_proposal_simulated",
                    raw.rule_proposal_simulated.is_some(),
                ),
                ("rejected", raw.rejected.is_some()),
                ("consumed", raw.consumed.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: RegisterPasskey entry must not carry \
                         field `{field}`",
                    )));
                }
            }

            // Run construction-time invariants on the on-disk RegisterPasskey fields.
            validate_register_passkey_invariants(
                &rp.smart_account_redacted,
                &rp.rule_ids,
                &rp.rp_id,
            )
            .map_err(serde::de::Error::custom)?;

            // Validate registration_input if present (close tamper gap on result field).
            if let Some(ref ri) = raw.registration_input {
                validate_registration_input_invariants(
                    &ri.credential_id,
                    &ri.public_key_uncompressed_sec1,
                    ri.attestation_blob_b64.as_deref(),
                    &ri.transports,
                )
                .map_err(serde::de::Error::custom)?;
            }

            // Extract registration_input from the flat on-disk field into the arm.
            let embedded_registration_input = raw.registration_input;

            ApprovalKind::RegisterPasskey {
                smart_account_redacted: rp.smart_account_redacted,
                rule_ids: rp.rule_ids,
                csrf_token: rp.csrf_token,
                rp_id: rp.rp_id,
                user_handle: rp.user_handle,
                registration_input: embedded_registration_input,
                registration_challenge: rp.registration_challenge,
            }
        } else if let Some(sfig) = raw.toolset_first_invoke_gate {
            // Cross-kind contamination check: ToolsetFirstInvokeGate must not carry
            // PaymentSimulated flat fields, passkey_assertion, registration_input,
            // or any other sub-table (sign_with_passkey and register_passkey are
            // already ruled out by the if-else chain above).
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("attestation_blob_b64", raw.attestation_blob_b64.is_some()),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                ("registration_input", raw.registration_input.is_some()),
                (
                    "trustline_clawback_opt_in",
                    raw.trustline_clawback_opt_in.is_some(),
                ),
                ("trustline_simulated", raw.trustline_simulated.is_some()),
                ("claim_simulated", raw.claim_simulated.is_some()),
                (
                    "rule_proposal_simulated",
                    raw.rule_proposal_simulated.is_some(),
                ),
                ("rejected", raw.rejected.is_some()),
                ("consumed", raw.consumed.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: ToolsetFirstInvokeGate entry must not \
                         carry field `{field}`",
                    )));
                }
            }

            // Validate ToolsetFirstInvokeGate field invariants on reload.
            validate_toolset_first_invoke_gate_invariants(
                &sfig.toolset_name,
                &sfig.capability,
                &sfig.destination,
                &sfig.asset,
                sfig.amount_min_stroops,
                sfig.amount_max_stroops,
                destinations,
            )
            .map_err(serde::de::Error::custom)?;

            ApprovalKind::ToolsetFirstInvokeGate {
                toolset_name: sfig.toolset_name,
                install_id: sfig.install_id,
                package_version: sfig.package_version,
                package_shasum: sfig.package_shasum,
                capability: sfig.capability,
                destination: sfig.destination,
                asset: sfig.asset,
                amount_min_stroops: sfig.amount_min_stroops,
                amount_max_stroops: sfig.amount_max_stroops,
            }
        } else if let Some(tcoi) = raw.trustline_clawback_opt_in {
            // Cross-kind contamination check: TrustlineClawbackOptIn must not carry
            // PaymentSimulated flat fields, passkey-related fields, or other sub-tables.
            // `sign_with_passkey`, `register_passkey`, and `toolset_first_invoke_gate`
            // are already ruled out by the if-else chain above.
            //
            // `attestation_blob_b64` is DELIBERATELY excluded from this list:
            // `record_trustline_clawback_opt_in_attestation` stores the
            // operator's HMAC there, and the trustline gate
            // (`verify_attested_trustline_clawback_opt_in`) clears only by
            // verifying that stored blob. An attested opt-in legitimately
            // carries this field.
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                ("registration_input", raw.registration_input.is_some()),
                ("trustline_simulated", raw.trustline_simulated.is_some()),
                ("claim_simulated", raw.claim_simulated.is_some()),
                (
                    "rule_proposal_simulated",
                    raw.rule_proposal_simulated.is_some(),
                ),
                ("rejected", raw.rejected.is_some()),
                ("consumed", raw.consumed.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: TrustlineClawbackOptIn entry must not \
                         carry field `{field}`",
                    )));
                }
            }

            // Validate TrustlineClawbackOptIn field invariants on reload.
            validate_trustline_clawback_opt_in_invariants(&tcoi.network, &tcoi.code, &tcoi.issuer)
                .map_err(serde::de::Error::custom)?;

            ApprovalKind::TrustlineClawbackOptIn {
                network: tcoi.network,
                code: tcoi.code,
                issuer: tcoi.issuer,
            }
        } else if let Some(ts) = raw.trustline_simulated {
            // Check flat fields and competing sub-tables for cross-kind contamination.
            // The sub-table checks repeat the census for parity with the other arms.
            // Trustline attestations are allowed.
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                ("registration_input", raw.registration_input.is_some()),
                (
                    "rule_proposal_simulated",
                    raw.rule_proposal_simulated.is_some(),
                ),
                ("rejected", raw.rejected.is_some()),
                ("consumed", raw.consumed.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: TrustlineSimulated entry must not carry \
                         field `{field}`",
                    )));
                }
            }

            validate_trustline_simulated_invariants(
                &ts.holder,
                &ts.asset_code,
                &ts.asset_issuer,
                ts.limit_stroops,
            )
            .map_err(serde::de::Error::custom)?;
            ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64: ts.envelope_xdr_b64,
                envelope_sha256_hex: ts.envelope_sha256_hex,
                summary_holder: ts.holder,
                summary_asset_code: ts.asset_code,
                summary_asset_issuer: ts.asset_issuer,
                summary_limit_stroops: ts.limit_stroops,
                summary_simulated_fee_stroops: ts.simulated_fee_stroops,
                summary_simulated_seq_num: ts.simulated_seq_num,
            }
        } else if let Some(payment) = raw.x402_payment {
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                ("registration_input", raw.registration_input.is_some()),
                (
                    "rule_proposal_simulated",
                    raw.rule_proposal_simulated.is_some(),
                ),
                ("rejected", raw.rejected.is_some()),
                ("consumed", raw.consumed.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: X402Payment entry must not carry \
                         field `{field}`",
                    )));
                }
            }

            use stellar_xdr::ReadXdr as _;
            let digest = crate::hex::decode_hex32(&payment.intent_digest)
                .map_err(serde::de::Error::custom)?;
            if payment.intent_digest != crate::hex::encode(&digest) {
                return Err(serde::de::Error::custom(
                    "intent digest must be lowercase hex",
                ));
            }
            stellar_xdr::SorobanAuthorizedInvocation::from_xdr_base64(
                &payment.root_invocation_xdr,
                stellar_agent_xdr_limits::untrusted_decode_limits(
                    payment.root_invocation_xdr.len(),
                ),
            )
            .map_err(serde::de::Error::custom)?;
            if !payment
                .amount
                .parse::<i128>()
                .is_ok_and(|amount| amount > 0)
            {
                return Err(serde::de::Error::custom(
                    "x402 amount must be a positive i128",
                ));
            }
            ApprovalKind::X402Payment {
                intent_digest: digest,
                root_invocation_xdr: payment.root_invocation_xdr,
                payee: payment.payee,
                amount: payment.amount,
                asset: payment.asset,
                home_domain: payment.home_domain,
            }
        } else if let Some(cs) = raw.claim_simulated {
            // Cross-kind contamination check: ClaimSimulated must not carry
            // PaymentSimulated flat fields, passkey-related fields, or any
            // other sub-table. `sign_with_passkey`, `register_passkey`,
            // `toolset_first_invoke_gate`, and `trustline_clawback_opt_in` are
            // already ruled out by the if-else chain above.
            //
            // `attestation_blob_b64` is DELIBERATELY excluded from this list:
            // `attest_and_persist`'s ClaimSimulated arm shares the generic
            // HMAC-blob attestation path with PaymentSimulated (over
            // `envelope_sha256_hex`), so a genuinely-attested ClaimSimulated
            // entry legitimately carries this field. Listing it here would
            // make every attested ClaimSimulated entry fail to reload.
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                ("registration_input", raw.registration_input.is_some()),
                (
                    "rule_proposal_simulated",
                    raw.rule_proposal_simulated.is_some(),
                ),
                ("rejected", raw.rejected.is_some()),
                ("consumed", raw.consumed.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: ClaimSimulated entry must not carry \
                         field `{field}`",
                    )));
                }
            }

            // Validate ClaimSimulated field invariants on reload.
            validate_claim_simulated_invariants(
                &cs.summary_balance_id_hex72,
                &cs.summary_balance_id_strkey,
                cs.summary_asset.as_deref(),
                cs.summary_amount_stroops,
                &cs.summary_source,
            )
            .map_err(serde::de::Error::custom)?;

            ApprovalKind::ClaimSimulated {
                envelope_xdr_b64: cs.envelope_xdr_b64,
                envelope_sha256_hex: cs.envelope_sha256_hex,
                summary_balance_id_hex72: cs.summary_balance_id_hex72,
                summary_balance_id_strkey: cs.summary_balance_id_strkey,
                summary_asset: cs.summary_asset,
                summary_amount_stroops: cs.summary_amount_stroops,
                summary_source: cs.summary_source,
                summary_simulated_fee_stroops: cs.summary_simulated_fee_stroops,
                summary_simulated_seq_num: cs.summary_simulated_seq_num,
            }
        } else if let Some(rps) = raw.rule_proposal_simulated {
            // Cross-kind contamination check: RuleProposalSimulated must not
            // carry PaymentSimulated flat fields, passkey-related fields, or
            // any other sub-table.
            // `reason` is displayed and the digest does not bind it, so a rule
            // entry never carries one.
            // `sign_with_passkey`, `register_passkey`,
            // `toolset_first_invoke_gate`, `trustline_clawback_opt_in`, and
            // `claim_simulated` are already ruled out by the if-else chain
            // above.
            //
            // `attestation_blob_b64` is DELIBERATELY excluded from this list:
            // `attest_and_persist`'s RuleProposalSimulated arm shares the
            // generic HMAC-blob attestation path with PaymentSimulated /
            // ClaimSimulated (over `proposal_sha256` in place of an envelope
            // hash — see `record_rule_proposal_attestation`), so a
            // genuinely-attested RuleProposalSimulated entry legitimately
            // carries this field. Listing it here would make every attested
            // RuleProposalSimulated entry fail to reload — exactly the defect
            // `rule_proposal_remote_browser_testnet_acceptance.rs` caught.
            for (field, present) in [
                ("reason", raw.reason.is_some()),
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                ("registration_input", raw.registration_input.is_some()),
                ("rejected", raw.rejected.is_some()),
                ("consumed", raw.consumed.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: RuleProposalSimulated entry must not \
                         carry field `{field}`",
                    )));
                }
            }

            // Validate smart_account (full C-strkey) and its consistency with
            // the pre-computed smart_account_redacted field — closes a tamper
            // vector where an on-disk edit sets the two fields to different
            // accounts.
            validate_smart_account_full(&rps.smart_account).map_err(serde::de::Error::custom)?;
            validate_smart_account_redacted(&rps.smart_account_redacted)
                .map_err(serde::de::Error::custom)?;
            if redact_g_strkey(&rps.smart_account) != rps.smart_account_redacted {
                return Err(serde::de::Error::custom(
                    "RuleProposalSimulated: smart_account_redacted does not match the redaction \
                     of smart_account",
                ));
            }

            // Validate the resolved-definition snapshot invariants on reload.
            validate_context_rule_proposal_snapshot(&rps.definition)
                .map_err(serde::de::Error::custom)?;

            ApprovalKind::RuleProposalSimulated {
                smart_account: rps.smart_account,
                smart_account_redacted: rps.smart_account_redacted,
                network_passphrase: rps.network_passphrase,
                chain_id: rps.chain_id,
                definition: rps.definition,
                proposal_sha256: rps.proposal_sha256,
                summary_line: rps.summary_line,
            }
        } else if let Some(mpp) = raw.mpp_charge_simulated {
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                ("registration_input", raw.registration_input.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: MppChargeSimulated entry must not carry field `{field}`",
                    )));
                }
            }
            validate_mpp_charge_simulated_invariants(&mpp).map_err(serde::de::Error::custom)?;
            ApprovalKind::MppChargeSimulated {
                authorization_fingerprint: mpp.authorization_fingerprint,
                authorization_context: mpp.authorization_context,
                prepared_artifact_hash: mpp.prepared_artifact_hash,
                profile: mpp.profile,
                chain_id: mpp.chain_id,
                payer: mpp.payer,
                transport: mpp.transport,
                authority: mpp.authority,
                target: mpp.target,
                amount: mpp.amount,
                currency: mpp.currency,
                recipient: mpp.recipient,
                challenge_expires_at_unix: mpp.challenge_expires_at_unix,
                simulated_fee_stroops: mpp.simulated_fee_stroops,
            }
        } else if let Some(r) = raw.rejected {
            // Cross-kind contamination check: Rejected must not carry
            // PaymentSimulated flat fields, passkey-related fields, attestation
            // blob, or any other sub-table. `sign_with_passkey`, `register_passkey`,
            // `toolset_first_invoke_gate`, `trustline_clawback_opt_in`,
            // `claim_simulated`, and `rule_proposal_simulated` are already ruled
            // out by the if-else chain above.
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("attestation_blob_b64", raw.attestation_blob_b64.is_some()),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                ("registration_input", raw.registration_input.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: Rejected entry must not carry \
                         field `{field}`",
                    )));
                }
            }

            if r.original_kind_name.is_empty() || r.original_kind_name.len() > 64 {
                return Err(serde::de::Error::custom(
                    "Rejected.original_kind_name must be 1-64 characters",
                ));
            }

            ApprovalKind::Rejected {
                original_kind_name: r.original_kind_name,
            }
        } else if let Some(c) = raw.consumed {
            // Cross-kind contamination check: Consumed must not carry
            // PaymentSimulated flat fields or passkey-related fields. The
            // attestation blob is NOT in this list: a consumed entry keeps the
            // attestation it was committed under. Every other sub-table is
            // already ruled out by the if-else chain above.
            for (field, present) in [
                ("envelope_xdr_b64", raw.envelope_xdr_b64.is_some()),
                ("envelope_sha256_hex", raw.envelope_sha256_hex.is_some()),
                ("summary_to", raw.summary_to.is_some()),
                (
                    "summary_amount_stroops",
                    raw.summary_amount_stroops.is_some(),
                ),
                ("summary_asset", raw.summary_asset.is_some()),
                ("summary_memo", raw.summary_memo.is_some()),
                (
                    "summary_simulated_fee_stroops",
                    raw.summary_simulated_fee_stroops.is_some(),
                ),
                (
                    "summary_simulated_seq_num",
                    raw.summary_simulated_seq_num.is_some(),
                ),
                ("passkey_assertion", raw.passkey_assertion.is_some()),
                ("registration_input", raw.registration_input.is_some()),
            ] {
                if present {
                    return Err(serde::de::Error::custom(format!(
                        "cross-kind field contamination: Consumed entry must not carry \
                         field `{field}`",
                    )));
                }
            }

            validate_consumed_invariants(&c.original_kind_name, &c.tx_hash, &c.outcome)
                .map_err(serde::de::Error::custom)?;

            ApprovalKind::Consumed {
                original_kind_name: c.original_kind_name,
                tx_hash: c.tx_hash,
                outcome: ConsumedOutcome::parse(&c.outcome).map_err(serde::de::Error::custom)?,
            }
        } else {
            // Cross-kind contamination check: an entry routed to PaymentSimulated
            // MUST NOT carry a passkey_assertion or registration_input (which only
            // SignWithPasskey / RegisterPasskey arms can ever produce).
            if raw.passkey_assertion.is_some() {
                return Err(serde::de::Error::custom(
                    "cross-kind field contamination: PaymentSimulated entry must not carry \
                     SignWithPasskey field `passkey_assertion`",
                ));
            }
            if raw.registration_input.is_some() {
                return Err(serde::de::Error::custom(
                    "cross-kind field contamination: PaymentSimulated entry must not carry \
                     RegisterPasskey field `registration_input`",
                ));
            }

            // Legacy / PaymentSimulated path — require all payment-summary fields.
            let envelope_xdr_b64 = raw
                .envelope_xdr_b64
                .ok_or_else(|| serde::de::Error::missing_field("envelope_xdr_b64"))?;
            let envelope_sha256_hex = raw
                .envelope_sha256_hex
                .ok_or_else(|| serde::de::Error::missing_field("envelope_sha256_hex"))?;
            let summary_to = raw
                .summary_to
                .ok_or_else(|| serde::de::Error::missing_field("summary_to"))?;
            if destinations == DestinationCheck::Strict
                && !payment_destination_admitted(&summary_to, raw.sac_payment_context.as_ref())
            {
                return Err(serde::de::Error::custom(summary_to_reason(
                    raw.sac_payment_context.as_ref(),
                )));
            }
            let summary_amount_stroops = raw
                .summary_amount_stroops
                .ok_or_else(|| serde::de::Error::missing_field("summary_amount_stroops"))?;
            let summary_asset = raw
                .summary_asset
                .ok_or_else(|| serde::de::Error::missing_field("summary_asset"))?;
            let summary_simulated_fee_stroops = raw
                .summary_simulated_fee_stroops
                .ok_or_else(|| serde::de::Error::missing_field("summary_simulated_fee_stroops"))?;
            let summary_simulated_seq_num = raw
                .summary_simulated_seq_num
                .ok_or_else(|| serde::de::Error::missing_field("summary_simulated_seq_num"))?;
            ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_to,
                summary_amount_stroops,
                summary_asset,
                summary_memo: raw.summary_memo,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
                sac_payment_context: raw.sac_payment_context,
            }
        };

        if mainnet_presence.is_some() && !kind.admits_mainnet_presence() {
            return Err(serde::de::Error::custom(
                "mainnet_presence is present on a kind without a mainnet consent",
            ));
        }
        if subject_kind == SubjectKind::IntentDigest && !kind.admits_intent_subject() {
            return Err(serde::de::Error::custom(
                "subject_kind intent-digest is recorded only on a payment, claim or trustline",
            ));
        }

        Ok(PendingApproval {
            approval_nonce: raw.approval_nonce,
            process_uid: raw.process_uid,
            created_at_unix_ms: raw.created_at_unix_ms,
            expires_at_unix_ms: raw.expires_at_unix_ms,
            reason: raw.reason,
            kind,
            attestation_blob_b64: raw.attestation_blob_b64,
            passkey_assertion: raw.passkey_assertion,
            attestation_version: raw.attestation_version,
            attested_approver,
            mainnet_presence,
            consent_publication,
            subject_kind,
        })
    }
}

impl PendingApproval {
    /// Constructs a payment approval from its retained envelope and captured interval.
    /// The exact memo remains in the envelope; the legacy summary memo is absent.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Expired`] outside the supplied interval and
    /// [`ApprovalError::InvalidEntry`] for an envelope that is not one payment.
    pub fn new_payment_pending_until(
        envelope_xdr_b64: String,
        process_uid: String,
        created_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        now_ms: u64,
        reason: Option<String>,
    ) -> Result<Self, ApprovalError> {
        use crate::envelope_decode::{ClassicOperation, ClassicTransactionKind, classic_summary};
        if now_ms < created_at_unix_ms || now_ms >= expires_at_unix_ms {
            return Err(ApprovalError::Expired);
        }
        let summary = classic_summary(&envelope_xdr_b64, ClassicTransactionKind::Payment).map_err(
            |error| ApprovalError::InvalidEntry {
                detail: error.to_string(),
            },
        )?;
        let ClassicOperation::Payment {
            destination,
            asset,
            amount_stroops,
        } = summary.operation
        else {
            return Err(ApprovalError::InvalidEntry {
                detail: "the envelope must contain one payment".to_owned(),
            });
        };
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let envelope_sha256_hex =
            crate::hex::encode(&super::subject::approval_subject_classic(&envelope_xdr_b64));
        Ok(Self {
            approval_nonce: URL_SAFE_NO_PAD.encode(raw),
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason,
            kind: ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_to: destination,
                summary_amount_stroops: amount_stroops,
                summary_asset: asset,
                summary_memo: None,
                summary_simulated_fee_stroops: summary.fee_stroops,
                summary_simulated_seq_num: summary.seq_num,
                sac_payment_context: None,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Constructs a contract payment approval from its envelope and validated
    /// context, created now and expiring `ttl_ms` later.
    ///
    /// The summary is the verified transfer's, so the record names the full C
    /// recipient and carries the context its every use proves again.
    ///
    /// # Errors
    ///
    /// The closed contract payment reasons of
    /// [`crate::sac_payment::verify_sac_payment`], `approval.expired` for a
    /// zero lifetime, and `approval.record_failed` for a clock failure or an
    /// expiry beyond `u64`.
    pub fn new_sac_payment_pending(
        envelope_xdr: String,
        context: crate::sac_payment::SacPaymentContext,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, crate::error::WalletError> {
        use crate::error::{ApprovalFailure, WalletError};
        let record = |error| super::attest::record_error(&error);
        if ttl_ms == 0 {
            return Err(WalletError::Approval(ApprovalFailure::Expired {
                detail: "a zero lifetime expires the approval at creation".to_owned(),
            }));
        }
        let created_at_unix_ms = approval_now_unix_ms().map_err(record)?;
        let expires_at_unix_ms = created_at_unix_ms.checked_add(ttl_ms).ok_or_else(|| {
            record(ApprovalError::InvalidEntry {
                detail: "the approval expiry exceeds the clock range".to_owned(),
            })
        })?;
        Self::new_sac_payment_pending_until(
            envelope_xdr,
            context,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            created_at_unix_ms,
        )
    }

    /// Constructs contextual consent with the captured absolute interval.
    /// Persistence and retries never extend the supplied end.
    ///
    /// # Errors
    /// Returns the closed SAC verification reasons, or `approval.expired`
    /// when `now_ms` lies outside the captured interval.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "preserve the public constructor's owned context API"
    )]
    pub fn new_sac_payment_pending_until(
        envelope_xdr: String,
        context: crate::sac_payment::SacPaymentContext,
        process_uid: String,
        created_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        now_ms: u64,
    ) -> Result<Self, crate::error::WalletError> {
        let payment = crate::sac_payment::verify_sac_payment(&envelope_xdr, &context)?;
        if now_ms < created_at_unix_ms || now_ms >= expires_at_unix_ms {
            return Err(super::attest::record_error(&ApprovalError::Expired));
        }
        Ok(Self::from_verified_sac_payment_until(
            envelope_xdr,
            &payment,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
        ))
    }

    /// Builds an entry from verified facts after the caller checks the interval.
    fn from_verified_sac_payment_until(
        envelope_xdr: String,
        payment: &crate::sac_payment::VerifiedSacPayment,
        process_uid: String,
        created_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    ) -> Self {
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let envelope_sha256_hex =
            crate::hex::encode(&super::subject::approval_subject_classic(&envelope_xdr));
        Self {
            approval_nonce: URL_SAFE_NO_PAD.encode(raw),
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::PaymentSimulated {
                summary_to: payment.destination(),
                summary_amount_stroops: payment.amount_stroops(),
                summary_asset: payment.asset_text(),
                summary_memo: None,
                summary_simulated_fee_stroops: payment.transaction().fee,
                summary_simulated_seq_num: payment.transaction().seq_num.0,
                envelope_xdr_b64: envelope_xdr,
                envelope_sha256_hex,
                sac_payment_context: Some(payment.context().clone()),
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        }
    }

    /// Applies the policy rule's lifetime and explanation while retaining the wallet-issued nonce.
    #[must_use]
    pub fn with_policy_request(mut self, request: &crate::policy::ApprovalRequest) -> Self {
        self.expires_at_unix_ms = self
            .created_at_unix_ms
            .saturating_add(u64::from(request.ttl_seconds) * 1_000);
        self.reason = request.reason.clone();
        self
    }

    /// The kind and lifetime a version 3 attestation of this record covers:
    /// its kind name, creation time, and expiry, as stored.
    #[must_use]
    pub fn attested_lifetime(&self) -> super::attestation::AttestedLifetime<'_> {
        super::attestation::AttestedLifetime::new(
            self.kind.kind_name(),
            self.created_at_unix_ms,
            self.expires_at_unix_ms,
        )
    }

    /// The layout this record's attestation is verified under, or `None`,
    /// which verifies nothing. Version 4 needs a recorded local or remote
    /// approver. Version 5 needs a mainnet passkey approver and its presence
    /// receipt, and version 6 needs both on an intent-digest record.
    ///
    /// A record under version 2 or 3 returns `None`. So does one without a
    /// well-formed approver, or one whose version, approver and receipt do
    /// not belong together. Editing a record's version or deleting its
    /// approver or receipt therefore never selects a layout that ignores who
    /// approved it. The
    /// record's [`Self::subject_kind`] selects among the layouts, so a
    /// version that belongs to the other subject kind also returns `None`.
    #[must_use]
    pub fn attestation_scope(&self) -> Option<super::attestation::AttestationScope<'_>> {
        super::attestation::AttestationScope::pending_for_subject(
            self.attestation_version,
            self.attested_lifetime(),
            self.attested_approver.as_ref(),
            self.mainnet_presence.as_ref(),
            self.subject_kind,
        )
    }

    /// Returns the request bound to this persisted approval.
    #[must_use]
    pub fn approval_request(&self) -> crate::policy::ApprovalRequest {
        let ttl = self
            .expires_at_unix_ms
            .saturating_sub(self.created_at_unix_ms)
            / 1_000;
        let mut request = crate::policy::ApprovalRequest::new(
            self.approval_nonce.clone(),
            u32::try_from(ttl).unwrap_or(u32::MAX),
        );
        request.reason = self.reason.clone();
        request
    }

    /// Constructs a new unattested `PaymentSimulated` approval.
    ///
    /// Generates a random `approval_nonce` from `OsRng`, derives
    /// `envelope_sha256_hex` from the supplied XDR bytes, and computes
    /// `created_at_unix_ms` + `expires_at_unix_ms` from the current system
    /// time and `ttl_ms`.
    ///
    /// # Parameters
    ///
    /// - `envelope_xdr_b64`: base64-encoded envelope XDR (simulated).
    /// - `envelope_xdr_bytes`: the envelope's base64 text bytes for SHA-256 computation.
    /// - `summary_to`: destination, a canonical G account or M address.
    /// - `summary_amount_stroops`: payment amount in stroops.
    /// - `summary_asset`: asset identifier (e.g. `"XLM"`).
    /// - `summary_memo`: optional memo.
    /// - `summary_simulated_fee_stroops`: total simulated transaction fee in stroops.
    /// - `summary_simulated_seq_num`: simulated sequence number.
    /// - `process_uid`: platform-stable user identity from
    ///   `process_uid_for_attestation()`.
    /// - `ttl_ms`: time-to-live in milliseconds (use [`DEFAULT_TTL_MS`] for 24 h).
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::InvalidEntry`] if `summary_to` is not a
    /// canonical G account or M address, and [`ApprovalError::Io`] if the
    /// system clock is unavailable.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use base64::Engine as _;
    /// use stellar_agent_core::approval::store::{PendingApproval, DEFAULT_TTL_MS};
    /// use stellar_agent_core::approval::user_id::process_uid_for_attestation;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// let xdr_bytes = b"fake-envelope-xdr";
    /// let xdr_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(xdr_bytes);
    /// let uid = process_uid_for_attestation()?;
    /// let entry = PendingApproval::new_payment_pending(
    ///     xdr_b64,
    ///     xdr_bytes,
    ///     "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H".to_owned(),
    ///     1_000_000,
    ///     "XLM".to_owned(),
    ///     None,
    ///     100,
    ///     12345,
    ///     uid,
    ///     DEFAULT_TTL_MS,
    /// )?;
    /// assert!(entry.attestation_blob_b64.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn new_payment_pending(
        envelope_xdr_b64: String,
        envelope_xdr_bytes: &[u8],
        summary_to: String,
        summary_amount_stroops: i64,
        summary_asset: String,
        summary_memo: Option<String>,
        summary_simulated_fee_stroops: u32,
        summary_simulated_seq_num: i64,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        if crate::payment_accounts::PaymentAccount::parse(&summary_to).is_err() {
            return Err(ApprovalError::InvalidEntry {
                detail: SUMMARY_TO_REASON.to_owned(),
            });
        }
        // Generate 16-byte random nonce and encode as URL-safe base64 no-pad.
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let approval_nonce = URL_SAFE_NO_PAD.encode(raw);

        // Compute SHA-256 of envelope XDR bytes and format as lowercase hex.
        let hash = super::attestation::envelope_sha256(envelope_xdr_bytes);
        let envelope_sha256_hex = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();

        // Current time from system clock.
        let created_at_unix_ms = approval_now_unix_ms()?;

        let expires_at_unix_ms = created_at_unix_ms.saturating_add(ttl_ms);

        Ok(Self {
            approval_nonce,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_to,
                summary_amount_stroops,
                summary_asset,
                summary_memo,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
                sac_payment_context: None,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Alias for [`Self::new_payment_pending`]; deprecated in favour of calling
    /// `new_payment_pending` directly.
    ///
    /// # Errors
    ///
    /// See [`Self::new_payment_pending`].
    #[deprecated(
        since = "0.1.0",
        note = "use `PendingApproval::new_payment_pending` instead (renamed alias, \
                identical behaviour)"
    )]
    #[allow(clippy::too_many_arguments)]
    pub fn new_unattested(
        envelope_xdr_b64: String,
        envelope_xdr_bytes: &[u8],
        summary_to: String,
        summary_amount_stroops: i64,
        summary_asset: String,
        summary_memo: Option<String>,
        summary_simulated_fee_stroops: u32,
        summary_simulated_seq_num: i64,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        Self::new_payment_pending(
            envelope_xdr_b64,
            envelope_xdr_bytes,
            summary_to,
            summary_amount_stroops,
            summary_asset,
            summary_memo,
            summary_simulated_fee_stroops,
            summary_simulated_seq_num,
            process_uid,
            ttl_ms,
        )
    }

    /// Constructs a new `SignWithPasskey` approval pending a browser WebAuthn
    /// assertion.
    ///
    /// All `SignWithPasskey`-specific fields are validated at construction time:
    ///
    /// - `credential_id`: 16–64 bytes (CTAP2 §4.2 / WebAuthn-2 §5.4.7).
    /// - `rule_ids`: non-empty, max 8 entries (OZ context-rule batch limit).
    /// - `smart_account_redacted`: must match the first-5-last-5 redaction
    ///   shape of a C-strkey (`^C[A-Z2-7]{4}\.\.\.[A-Z2-7]{5}$`).
    /// - `auth_digest`: any 32 bytes accepted (caller-supplied digest).
    /// - `csrf_token`: any 32 bytes accepted (caller generates via
    ///   [`generate_csrf_token`]).
    ///
    /// # Parameters
    ///
    /// - `auth_digest`: 32-byte challenge bound to the WebAuthn ceremony.
    /// - `credential_id`: the expected credential identifier (16–64 bytes).
    /// - `smart_account_redacted`: first-5-last-5 redaction of the C-strkey.
    /// - `rule_ids`: OZ context rule IDs being satisfied (1–8 entries).
    /// - `csrf_token`: 32-byte CSRF token (generate via [`generate_csrf_token`]).
    /// - `process_uid`: from `process_uid_for_attestation()`.
    /// - `ttl_ms`: time-to-live in milliseconds.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if any field fails validation.
    /// - [`ApprovalError::Io`] if the system clock is unavailable.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::approval::store::{
    ///     PendingApproval, generate_csrf_token, DEFAULT_TTL_MS,
    /// };
    /// use stellar_agent_core::approval::user_id::process_uid_for_attestation;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// let uid = process_uid_for_attestation()?;
    /// let csrf = generate_csrf_token();
    /// let entry = PendingApproval::new_passkey_pending(
    ///     [0u8; 32],
    ///     vec![0u8; 32],
    ///     "CAAAA...BBBBB".to_owned(),
    ///     vec![1, 2],
    ///     csrf,
    ///     "localhost".to_owned(),
    ///     uid,
    ///     DEFAULT_TTL_MS,
    /// )?;
    /// assert!(entry.passkey_assertion.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[allow(
        clippy::too_many_arguments,
        reason = "7 kind-specific parameters + 2 platform fields; extracting a config struct is lower value than the clarity cost"
    )]
    pub fn new_passkey_pending(
        auth_digest: [u8; 32],
        credential_id: Vec<u8>,
        smart_account_redacted: String,
        rule_ids: Vec<u32>,
        csrf_token: [u8; 32],
        rp_id: String,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        // Run kind-invariant checks. Same helper is invoked from the custom
        // Deserialize impl so tampered on-disk entries are rejected at load.
        validate_sign_with_passkey_invariants(
            &credential_id,
            &rule_ids,
            &smart_account_redacted,
            &rp_id,
        )
        .map_err(|reason| ApprovalError::Invalid { reason })?;

        // Generate nonce and timestamps.
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let approval_nonce = URL_SAFE_NO_PAD.encode(raw);

        let created_at_unix_ms = approval_now_unix_ms()?;

        let expires_at_unix_ms = created_at_unix_ms.saturating_add(ttl_ms);

        Ok(Self {
            approval_nonce,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::SignWithPasskey {
                auth_digest,
                credential_id,
                smart_account_redacted,
                rule_ids,
                csrf_token,
                rp_id,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Constructs a new `RegisterPasskey` approval pending a browser WebAuthn
    /// registration ceremony.
    ///
    /// All `RegisterPasskey`-specific fields are validated at construction time:
    ///
    /// - `smart_account_redacted`: must match the first-5-last-5 redaction shape
    ///   of a C-strkey (`^C[A-Z2-7]{4}\.\.\.[A-Z2-7]{5}$`).
    /// - `rule_ids`: non-empty, max 8 entries (OZ context-rule batch limit).
    /// - `rp_id`: 1–253 bytes, DNS LDH-label charset `[A-Za-z0-9.-]` per
    ///   RFC 1035 §2.3.4 + WebAuthn-2 §5.1.2.
    /// - `csrf_token`: any 32 bytes accepted at this layer (caller generates
    ///   via [`generate_csrf_token`]).
    /// - `user_handle`: any 32 bytes accepted at this layer (see Security
    ///   below).
    ///
    /// # Parameters
    ///
    /// Parameter order mirrors [`Self::new_passkey_pending`]: kind-specific
    /// fields first, platform fields last.
    ///
    /// - `smart_account_redacted`: first-5-last-5 redaction of the C-strkey.
    /// - `rule_ids`: OZ context rule IDs being registered (1–8 entries).
    /// - `csrf_token`: 32-byte CSRF token (generate via [`generate_csrf_token`]).
    /// - `rp_id`: WebAuthn RP-ID the bridge is binding (e.g. `"localhost"`).
    ///   Must NOT be an IP address literal (WebAuthn-2 §5.1.2 forbids IP rpIds).
    /// - `user_handle`: pre-generated 32-byte WebAuthn user handle (see
    ///   Security below).
    /// - `process_uid`: from `process_uid_for_attestation()`.
    /// - `ttl_ms`: time-to-live in milliseconds.
    ///
    /// # Security
    ///
    /// Callers MUST generate `user_handle` from a cryptographically secure
    /// random source (e.g. `rand_core::OsRng` via [`generate_csrf_token`]).
    /// A non-random or zero handle (`[0u8; 32]`) silently passes validation
    /// at this layer but creates a stable cross-session correlation surface
    /// inside the WebAuthn authenticator, violating WebAuthn-2 §6.1.2
    /// ("the user handle ... is intended to be an opaque byte sequence not
    /// relatable to the user"). The same caller-discipline applies to
    /// `csrf_token`.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if any field fails validation.
    /// - [`ApprovalError::Io`] if the system clock is unavailable.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::approval::store::{
    ///     PendingApproval, generate_csrf_token, DEFAULT_TTL_MS,
    /// };
    /// use stellar_agent_core::approval::user_id::process_uid_for_attestation;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// let uid = process_uid_for_attestation()?;
    /// let csrf = generate_csrf_token();
    /// let user_handle = generate_csrf_token();
    /// let entry = PendingApproval::new_register_passkey_pending(
    ///     "CAAAA...BBBBB".to_owned(),
    ///     vec![1, 2],
    ///     csrf,
    ///     "localhost".to_owned(),
    ///     user_handle,
    ///     uid,
    ///     DEFAULT_TTL_MS,
    /// )?;
    /// assert!(matches!(
    ///     entry.kind,
    ///     stellar_agent_core::approval::ApprovalKind::RegisterPasskey { .. }
    /// ));
    /// # Ok(())
    /// # }
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn new_register_passkey_pending(
        smart_account_redacted: String,
        rule_ids: Vec<u32>,
        csrf_token: [u8; 32],
        rp_id: String,
        user_handle: [u8; 32],
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        // Run kind-invariant checks. Same helper is invoked from the custom
        // Deserialize impl so tampered on-disk entries are rejected at load.
        validate_register_passkey_invariants(&smart_account_redacted, &rule_ids, &rp_id)
            .map_err(|reason| ApprovalError::Invalid { reason })?;

        // Generate nonce, registration challenge and timestamps.
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let approval_nonce = URL_SAFE_NO_PAD.encode(raw);
        let mut registration_challenge = [0u8; 32];
        OsRng.fill_bytes(&mut registration_challenge);

        let created_at_unix_ms = approval_now_unix_ms()?;

        let expires_at_unix_ms = created_at_unix_ms.saturating_add(ttl_ms);

        Ok(Self {
            approval_nonce,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::RegisterPasskey {
                smart_account_redacted,
                rule_ids,
                csrf_token,
                rp_id,
                user_handle,
                registration_input: None,
                registration_challenge: Some(registration_challenge),
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Constructs a new `ToolsetFirstInvokeGate` approval pending out-of-band
    /// operator approval for a toolset's first signing-adjacent capability invocation.
    ///
    /// Called by the gated resolver when a toolset invokes a `sign-payment`
    /// action and no current, matching grant exists.
    ///
    /// Payment terms are validated at construction and deserialization. The
    /// installation fields are checked before display and approval, so a store
    /// containing a request without them still opens.
    ///
    /// # Parameters
    ///
    /// - `toolset_name`: package name of the toolset (must pass `[a-z0-9-]` charset).
    /// - `install_id`: random identity from the authenticated install record.
    /// - `package_version`: package version from that record.
    /// - `package_shasum`: package SHA-256 from that record.
    /// - `capability`: capability token (e.g. `"sign-payment"`).
    /// - `destination`: canonical G, M, or C address for `sign-payment`,
    ///   or C-strkey for `sign-rule-create`, from the authoritative envelope.
    /// - `asset`: full `"code:issuer"` or `"XLM"` from the authoritative envelope.
    /// - `amount_min_stroops`: bucket lower bound in stroops.
    /// - `amount_max_stroops`: bucket upper bound in stroops.
    /// - `process_uid`: from `process_uid_for_attestation()`.
    /// - `ttl_ms`: time-to-live in milliseconds.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if any field fails validation.
    /// - [`ApprovalError::Io`] if the system clock is unavailable.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::approval::store::{PendingApproval, DEFAULT_TTL_MS};
    /// use stellar_agent_core::approval::user_id::process_uid_for_attestation;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// let uid = process_uid_for_attestation()?;
    /// let entry = PendingApproval::new_toolset_first_invoke_gate_pending(
    ///     "my-toolset".to_owned(),
    ///     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
    ///     "1.0.0".to_owned(),
    ///     "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
    ///     "sign-payment".to_owned(),
    ///     "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H".to_owned(),
    ///     "XLM".to_owned(),
    ///     0_i64,
    ///     10_000_000_i64,
    ///     uid,
    ///     DEFAULT_TTL_MS,
    /// )?;
    /// assert!(matches!(
    ///     entry.kind,
    ///     stellar_agent_core::approval::ApprovalKind::ToolsetFirstInvokeGate { .. }
    /// ));
    /// # Ok(())
    /// # }
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn new_toolset_first_invoke_gate_pending(
        toolset_name: String,
        install_id: String,
        package_version: String,
        package_shasum: String,
        capability: String,
        destination: String,
        asset: String,
        amount_min_stroops: i64,
        amount_max_stroops: i64,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        // Run kind-invariant checks.  Same helper invoked from the custom
        // Deserialize impl so tampered on-disk entries are rejected at load.
        validate_toolset_first_invoke_gate_invariants(
            &toolset_name,
            &capability,
            &destination,
            &asset,
            amount_min_stroops,
            amount_max_stroops,
            DestinationCheck::Strict,
        )
        .map_err(|reason| ApprovalError::Invalid { reason })?;

        // Generate nonce and timestamps.
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let approval_nonce = URL_SAFE_NO_PAD.encode(raw);

        let created_at_unix_ms = approval_now_unix_ms()?;
        let expires_at_unix_ms = created_at_unix_ms.saturating_add(ttl_ms);

        Ok(Self {
            approval_nonce,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::ToolsetFirstInvokeGate {
                toolset_name,
                install_id,
                package_version,
                package_shasum,
                capability,
                destination,
                asset,
                amount_min_stroops,
                amount_max_stroops,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Constructs a new `TrustlineClawbackOptIn` approval pending operator
    /// confirmation of the clawback risk for the specified asset.
    ///
    /// Minted by `stellar_trustline` simulate and the CLI `trustline` command.
    /// The next simulate verifies it; commit does not consume it.
    /// All fields are validated at construction time.
    ///
    /// # Parameters
    ///
    /// - `network`: CAIP-2 chain id (non-empty, at most 64 bytes).
    /// - `code`: asset code, uppercase, 1–12 alphanumeric ASCII characters.
    /// - `issuer`: canonical G-strkey of the asset issuer.
    /// - `process_uid`: from `process_uid_for_attestation()`.
    /// - `ttl_ms`: time-to-live in milliseconds (use [`DEFAULT_TTL_MS`]).
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if any field fails validation.
    /// - [`ApprovalError::Io`] if the system clock is unavailable.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::approval::store::{PendingApproval, DEFAULT_TTL_MS};
    /// use stellar_agent_core::approval::user_id::process_uid_for_attestation;
    /// use stellar_agent_core::approval::ApprovalKind;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// let uid = process_uid_for_attestation()?;
    /// let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
    ///     "stellar:testnet".to_owned(),
    ///     "USDC".to_owned(),
    ///     "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
    ///     uid,
    ///     DEFAULT_TTL_MS,
    /// )?;
    /// assert!(matches!(entry.kind, ApprovalKind::TrustlineClawbackOptIn { .. }));
    /// # Ok(())
    /// # }
    /// ```
    pub fn new_trustline_clawback_opt_in_pending(
        network: String,
        code: String,
        issuer: String,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        validate_trustline_clawback_opt_in_invariants(&network, &code, &issuer)
            .map_err(|reason| ApprovalError::Invalid { reason })?;

        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let approval_nonce = URL_SAFE_NO_PAD.encode(raw);

        let created_at_unix_ms = approval_now_unix_ms()?;
        let expires_at_unix_ms = created_at_unix_ms.saturating_add(ttl_ms);

        Ok(Self {
            approval_nonce,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::TrustlineClawbackOptIn {
                network,
                code,
                issuer,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Constructs an unattested `TrustlineSimulated` approval with a fresh nonce.
    ///
    /// `envelope_xdr_bytes` contains the envelope's base64 text bytes for hashing.
    /// A missing limit means unlimited; zero means removal.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Invalid`] for unsafe summary fields or
    /// [`ApprovalError::Io`] if the system clock is unavailable.
    #[allow(clippy::too_many_arguments)]
    pub fn new_trustline_pending(
        envelope_xdr_b64: String,
        envelope_xdr_bytes: &[u8],
        holder: String,
        asset_code: String,
        asset_issuer: String,
        limit_stroops: Option<i64>,
        simulated_fee_stroops: u32,
        simulated_seq_num: i64,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        validate_trustline_simulated_invariants(&holder, &asset_code, &asset_issuer, limit_stroops)
            .map_err(|reason| ApprovalError::Invalid { reason })?;
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let approval_nonce = URL_SAFE_NO_PAD.encode(raw);
        let envelope_sha256_hex =
            hex_encode(&super::attestation::envelope_sha256(envelope_xdr_bytes));
        let created_at_unix_ms = approval_now_unix_ms()?;
        Ok(Self {
            approval_nonce,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms: created_at_unix_ms.saturating_add(ttl_ms),
            reason: None,
            kind: ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_holder: holder,
                summary_asset_code: asset_code,
                summary_asset_issuer: asset_issuer,
                summary_limit_stroops: limit_stroops,
                summary_simulated_fee_stroops: simulated_fee_stroops,
                summary_simulated_seq_num: simulated_seq_num,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Constructs a new unattested `ClaimSimulated` approval.
    ///
    /// Generates a random `approval_nonce` from `OsRng`, derives
    /// `envelope_sha256_hex` from the supplied XDR bytes, and computes
    /// `created_at_unix_ms` + `expires_at_unix_ms` from the current system time
    /// and `ttl_ms`. All summary fields are validated at construction time.
    ///
    /// # Parameters
    ///
    /// - `envelope_xdr_b64`: base64-encoded simulated `ClaimClaimableBalance`
    ///   envelope XDR.
    /// - `envelope_xdr_bytes`: the envelope's base64 text bytes for SHA-256 computation.
    /// - `balance_id_hex72`: canonical 72-hex balance id being claimed.
    /// - `balance_id_strkey`: `B...` strkey rendering of the balance id.
    /// - `asset`: asset identifier (`"XLM"` or `"<code>:<G-strkey>"`).
    /// - `amount_stroops`: claim amount in stroops (strictly positive).
    /// - `source`: claiming (source) account G-strkey.
    /// - `simulated_fee_stroops`: total simulated transaction fee in stroops.
    /// - `simulated_seq_num`: simulated sequence number.
    /// - `process_uid`: platform-stable user identity from
    ///   `process_uid_for_attestation()`.
    /// - `ttl_ms`: time-to-live in milliseconds (use [`DEFAULT_TTL_MS`]).
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if any summary field fails validation.
    /// - [`ApprovalError::Io`] if the system clock is unavailable.
    #[allow(clippy::too_many_arguments)]
    pub fn new_claim_pending(
        envelope_xdr_b64: String,
        envelope_xdr_bytes: &[u8],
        balance_id_hex72: String,
        balance_id_strkey: String,
        asset: String,
        amount_stroops: i64,
        source: String,
        simulated_fee_stroops: u32,
        simulated_seq_num: i64,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        Self::new_claim_pending_with_value(
            envelope_xdr_b64,
            envelope_xdr_bytes,
            balance_id_hex72,
            balance_id_strkey,
            Some(asset),
            Some(amount_stroops),
            source,
            simulated_fee_stroops,
            simulated_seq_num,
            process_uid,
            ttl_ms,
        )
    }

    /// Constructs a claim approval whose asset and amount are unknown before execution.
    ///
    /// # Errors
    /// Returns an approval error for invalid identifiers or an unavailable clock.
    #[allow(
        clippy::too_many_arguments,
        reason = "the envelope and its decoded claim summary"
    )]
    pub fn new_claim_pending_unvalued(
        envelope_xdr_b64: String,
        envelope_xdr_bytes: &[u8],
        balance_id_hex72: String,
        balance_id_strkey: String,
        source: String,
        simulated_fee_stroops: u32,
        simulated_seq_num: i64,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        Self::new_claim_pending_with_value(
            envelope_xdr_b64,
            envelope_xdr_bytes,
            balance_id_hex72,
            balance_id_strkey,
            None,
            None,
            source,
            simulated_fee_stroops,
            simulated_seq_num,
            process_uid,
            ttl_ms,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the envelope and its decoded claim summary"
    )]
    fn new_claim_pending_with_value(
        envelope_xdr_b64: String,
        envelope_xdr_bytes: &[u8],
        balance_id_hex72: String,
        balance_id_strkey: String,
        asset: Option<String>,
        amount_stroops: Option<i64>,
        source: String,
        simulated_fee_stroops: u32,
        simulated_seq_num: i64,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        validate_claim_simulated_invariants(
            &balance_id_hex72,
            &balance_id_strkey,
            asset.as_deref(),
            amount_stroops,
            &source,
        )
        .map_err(|reason| ApprovalError::Invalid { reason })?;

        // Generate 16-byte random nonce and encode as URL-safe base64 no-pad.
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let approval_nonce = URL_SAFE_NO_PAD.encode(raw);

        // Compute SHA-256 of envelope XDR bytes and format as lowercase hex.
        let hash = super::attestation::envelope_sha256(envelope_xdr_bytes);
        let envelope_sha256_hex = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();

        let created_at_unix_ms = approval_now_unix_ms()?;
        let expires_at_unix_ms = created_at_unix_ms.saturating_add(ttl_ms);

        Ok(Self {
            approval_nonce,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::ClaimSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_balance_id_hex72: balance_id_hex72,
                summary_balance_id_strkey: balance_id_strkey,
                summary_asset: asset,
                summary_amount_stroops: amount_stroops,
                summary_source: source,
                summary_simulated_fee_stroops: simulated_fee_stroops,
                summary_simulated_seq_num: simulated_seq_num,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Constructs a pending Soroban payment bound to its network and invocation.
    ///
    /// The payee, the amount and the token contract the record shows are
    /// derived from `root`. Its root call must be `transfer(from, to, amount)`
    /// with address `from` and `to` arguments and a positive amount. Only the
    /// root call's function name and arguments are checked, and the
    /// sub-invocations of `root` are not inspected.
    ///
    /// # Errors
    /// Returns an approval error for an invocation that is not such a
    /// transfer, a nonpositive amount, invalid XDR, or clock failure.
    pub fn new_x402_pending(
        network_id: &[u8; 32],
        root: &stellar_xdr::SorobanAuthorizedInvocation,
        home_domain: Option<String>,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        use stellar_xdr::WriteXdr as _;
        let terms = x402_transfer_terms(root).ok_or_else(|| ApprovalError::Invalid {
            reason: "x402 invocation must be one transfer(from, to, amount) call".to_owned(),
        })?;
        if terms.amount <= 0 {
            return Err(ApprovalError::Invalid {
                reason: "x402 amount must be positive".to_owned(),
            });
        }
        let intent_digest =
            super::subject::soroban_intent_digest(network_id, root).map_err(|error| {
                ApprovalError::Invalid {
                    reason: error.to_string(),
                }
            })?;
        let root_invocation_xdr =
            root.to_xdr_base64(stellar_xdr::Limits::none())
                .map_err(|error| ApprovalError::Invalid {
                    reason: error.to_string(),
                })?;
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let created_at_unix_ms = approval_now_unix_ms()?;
        Ok(Self {
            approval_nonce: URL_SAFE_NO_PAD.encode(raw),
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms: created_at_unix_ms.saturating_add(ttl_ms),
            reason: None,
            kind: ApprovalKind::X402Payment {
                intent_digest,
                root_invocation_xdr,
                payee: terms.payee,
                amount: terms.amount.to_string(),
                asset: terms.asset,
                home_domain,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Constructs a new unattested `RuleProposalSimulated` approval
    /// (Package D, GH issue #8).
    ///
    /// Generates a random `approval_nonce` from `OsRng`, computes
    /// `smart_account_redacted` from `smart_account`, computes the proposal
    /// digest with [`super::rule_proposal_digest`], and computes
    /// `created_at_unix_ms` + `expires_at_unix_ms` from the current system
    /// time and `ttl_ms`. `definition` and `smart_account` are validated at
    /// construction time.
    ///
    /// # Parameters
    ///
    /// - `smart_account`: full C-strkey of the smart-account contract.
    /// - `network_passphrase`: network the proposal was simulated against.
    /// - `chain_id`: CAIP-2 chain ID (e.g. `"stellar:testnet"`).
    /// - `definition`: the fully-resolved rule definition snapshot.
    /// - `summary_line`: pre-computed, non-secret one-line summary.
    /// - `process_uid`: platform-stable user identity from
    ///   `process_uid_for_attestation()`.
    /// - `ttl_ms`: time-to-live in milliseconds (use [`DEFAULT_TTL_MS`]).
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if `smart_account` is not a valid
    ///   C-strkey or `definition` fails its field invariants.
    /// - [`ApprovalError::Io`] if the system clock is unavailable.
    #[allow(
        clippy::too_many_arguments,
        reason = "irreducible propose-time field set (smart-account identity + network + \
                  resolved definition + display summary + platform fields)"
    )]
    pub fn new_rule_proposal_pending(
        smart_account: String,
        network_passphrase: String,
        chain_id: String,
        definition: ContextRuleProposalSnapshot,
        summary_line: String,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        validate_smart_account_full(&smart_account)
            .map_err(|reason| ApprovalError::Invalid { reason })?;
        validate_context_rule_proposal_snapshot(&definition)
            .map_err(|reason| ApprovalError::Invalid { reason })?;

        let proposal_sha256 = super::rule_proposal_digest(
            &smart_account,
            &network_passphrase,
            &chain_id,
            &definition,
            &summary_line,
        );
        let smart_account_redacted = redact_g_strkey(&smart_account);

        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let approval_nonce = URL_SAFE_NO_PAD.encode(raw);

        let created_at_unix_ms = approval_now_unix_ms()?;
        let expires_at_unix_ms = created_at_unix_ms.saturating_add(ttl_ms);

        Ok(Self {
            approval_nonce,
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::RuleProposalSimulated {
                smart_account,
                smart_account_redacted,
                network_passphrase,
                chain_id,
                definition,
                proposal_sha256,
                summary_line,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Constructs an unattested sponsored MPP charge approval.
    ///
    /// The approval expiry is capped by both `ttl_ms` and the challenge
    /// expiry. The prepared artifact hash is the digest placed in the generic
    /// HMAC attestation slot.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Invalid`] for unsupported or unsafe terms and
    /// [`ApprovalError::Io`] if the system clock is unavailable.
    #[allow(
        clippy::too_many_arguments,
        reason = "MPP approval must carry every operator-visible bound term"
    )]
    pub fn new_mpp_charge_pending(
        authorization_fingerprint: [u8; 32],
        prepared_artifact_hash: [u8; 32],
        profile: String,
        chain_id: String,
        payer: String,
        transport: String,
        authority: String,
        target: String,
        amount: String,
        currency: String,
        recipient: String,
        challenge_expires_at_unix: u64,
        simulated_fee_stroops: u32,
        process_uid: String,
        ttl_ms: u64,
    ) -> Result<Self, ApprovalError> {
        let created_at_unix_ms = approval_now_unix_ms()?;
        Self::new_mpp_charge_pending_at(
            authorization_fingerprint,
            prepared_artifact_hash,
            profile,
            chain_id,
            payer,
            transport,
            authority,
            target,
            amount,
            currency,
            recipient,
            challenge_expires_at_unix,
            simulated_fee_stroops,
            process_uid,
            ttl_ms,
            created_at_unix_ms,
        )
    }

    /// Creates a pending MPP charge approval using the caller's captured clock.
    ///
    /// This is used by prepare orchestration so challenge validation, durable
    /// authorization state, and approval expiry share one time observation.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Invalid`] for unsupported, unsafe, or already
    /// expired terms.
    #[allow(
        clippy::too_many_arguments,
        reason = "MPP approval must carry every operator-visible bound term"
    )]
    pub fn new_mpp_charge_pending_at(
        authorization_fingerprint: [u8; 32],
        prepared_artifact_hash: [u8; 32],
        profile: String,
        chain_id: String,
        payer: String,
        transport: String,
        authority: String,
        target: String,
        amount: String,
        currency: String,
        recipient: String,
        challenge_expires_at_unix: u64,
        simulated_fee_stroops: u32,
        process_uid: String,
        ttl_ms: u64,
        created_at_unix_ms: u64,
    ) -> Result<Self, ApprovalError> {
        let wire = MppChargeSimulatedWire {
            authorization_fingerprint,
            authorization_context: None,
            prepared_artifact_hash,
            profile: profile.clone(),
            chain_id: chain_id.clone(),
            payer: payer.clone(),
            transport: transport.clone(),
            authority: authority.clone(),
            target: target.clone(),
            amount: amount.clone(),
            currency: currency.clone(),
            recipient: recipient.clone(),
            challenge_expires_at_unix,
            simulated_fee_stroops,
        };
        validate_mpp_charge_simulated_invariants(&wire)
            .map_err(|reason| ApprovalError::Invalid { reason })?;

        let challenge_expires_at_ms = challenge_expires_at_unix.saturating_mul(1_000);
        if challenge_expires_at_ms <= created_at_unix_ms {
            return Err(ApprovalError::Invalid {
                reason: "MPP challenge is already expired".to_owned(),
            });
        }
        let expires_at_unix_ms = created_at_unix_ms
            .saturating_add(ttl_ms.min(MPP_APPROVAL_MAX_TTL_MS))
            .min(challenge_expires_at_ms);
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);

        Ok(Self {
            approval_nonce: URL_SAFE_NO_PAD.encode(raw),
            process_uid,
            created_at_unix_ms,
            expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::MppChargeSimulated {
                authorization_fingerprint,
                authorization_context: None,
                prepared_artifact_hash,
                profile,
                chain_id,
                payer,
                transport,
                authority,
                target,
                amount,
                currency,
                recipient,
                challenge_expires_at_unix,
                simulated_fee_stroops,
            },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        })
    }

    /// Returns `true` if this entry has expired relative to `now_unix_ms`.
    #[must_use]
    pub fn is_expired(&self, now_unix_ms: u64) -> bool {
        self.expires_at_unix_ms <= now_unix_ms
    }
}

fn validate_mpp_charge_simulated_invariants(mpp: &MppChargeSimulatedWire) -> Result<(), String> {
    fn valid_strkey(value: &str, prefixes: &[char]) -> bool {
        value.len() == 56
            && value
                .chars()
                .next()
                .is_some_and(|prefix| prefixes.contains(&prefix))
            && value[1..]
                .chars()
                .all(|c| matches!(c, 'A'..='Z' | '2'..='7'))
    }
    fn valid_display(value: &str, max: usize) -> bool {
        !value.is_empty()
            && value.len() <= max
            && value.chars().all(|c| c.is_ascii_graphic() || c == ' ')
    }

    if !valid_display(&mpp.profile, 128) {
        return Err("MPP profile must be 1-128 printable ASCII bytes".to_owned());
    }
    if mpp.chain_id != "stellar:testnet" {
        return Err("MPP approvals support only stellar:testnet".to_owned());
    }
    if !valid_strkey(&mpp.payer, &['G']) {
        return Err("MPP payer must be a canonical G-strkey".to_owned());
    }
    if !matches!(mpp.transport.as_str(), "http" | "mcp") {
        return Err("MPP transport must be http or mcp".to_owned());
    }
    if !valid_display(&mpp.authority, 512) || !valid_display(&mpp.target, 512) {
        return Err("MPP authority and target must be 1-512 printable ASCII bytes".to_owned());
    }
    let parsed = mpp
        .amount
        .parse::<i128>()
        .map_err(|_| "MPP amount must be a canonical positive decimal integer".to_owned())?;
    if parsed <= 0 || parsed.to_string() != mpp.amount {
        return Err("MPP amount must be a canonical positive decimal integer".to_owned());
    }
    if !valid_strkey(&mpp.currency, &['C']) {
        return Err("MPP currency must be a canonical asset-contract C-strkey".to_owned());
    }
    if !valid_strkey(&mpp.recipient, &['G', 'C']) {
        return Err("MPP recipient must be a canonical G- or C-strkey".to_owned());
    }
    if mpp.challenge_expires_at_unix == 0 {
        return Err("MPP challenge expiry must be nonzero".to_owned());
    }
    Ok(())
}

/// Runs all `SignWithPasskey` field invariants (credential_id length, rule_ids
/// bounds, redaction shape, rp_id charset) against the supplied references and
/// returns the first failing reason.
///
/// Invoked from both `PendingApproval::new_passkey_pending` and the custom
/// `Deserialize<PendingApproval>` impl so tampered on-disk entries are
/// rejected at load time.
///
/// `rp_id` is validated with the same DNS LDH-label charset as
/// `RegisterPasskey.rp_id` — both arms flow `rp_id` into rendered HTML so
/// injection defence is identical.
fn validate_sign_with_passkey_invariants(
    credential_id: &[u8],
    rule_ids: &[u32],
    smart_account_redacted: &str,
    rp_id: &str,
) -> Result<(), String> {
    // credential_id length (CTAP2 §4.2 / WebAuthn-2 §5.4.7).
    if credential_id.len() < CREDENTIAL_ID_MIN_BYTES
        || credential_id.len() > CREDENTIAL_ID_MAX_BYTES
    {
        return Err(format!(
            "credential_id must be {CREDENTIAL_ID_MIN_BYTES}–{CREDENTIAL_ID_MAX_BYTES} bytes \
             (CTAP2 §4.2 / WebAuthn-2 §5.4.7), got {} bytes",
            credential_id.len()
        ));
    }

    // rule_ids: non-empty, max RULE_IDS_MAX_COUNT.
    if rule_ids.is_empty() {
        return Err(
            "rule_ids must be non-empty (at least one context rule ID required)".to_owned(),
        );
    }
    if rule_ids.len() > RULE_IDS_MAX_COUNT {
        return Err(format!(
            "rule_ids must have at most {RULE_IDS_MAX_COUNT} entries \
             (OZ context-rule batch limit), got {}",
            rule_ids.len()
        ));
    }

    // rp_id: DNS LDH-label charset (RFC 1035 §2.3.4 + WebAuthn-2 §5.1.2).
    if rp_id.is_empty() {
        return Err("rp_id must not be empty".to_owned());
    }
    if rp_id.len() > 253 {
        return Err(format!(
            "rp_id must be at most 253 bytes (RFC 1035 §2.3.4 DNS name length \
             limit), got {} bytes",
            rp_id.len()
        ));
    }
    // Structural IP-literal rejection.  The LDH-label charset (digits + dot)
    // accepts IPv4 literals like "127.0.0.1", but WebAuthn-2 §5.1.2 explicitly
    // forbids IP addresses as rpId.  `parse::<std::net::IpAddr>()` rejects
    // both IPv4 and IPv6 in one pass.
    if rp_id.parse::<std::net::IpAddr>().is_ok() {
        return Err(RP_ID_IP_LITERAL_REASON.to_owned());
    }
    if !rp_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(
            "rp_id must contain only DNS LDH-label characters [A-Za-z0-9.-] \
             per RFC 1035 §2.3.4 + WebAuthn-2 §5.1.2"
                .to_owned(),
        );
    }

    validate_smart_account_redacted(smart_account_redacted)
}

fn validate_assertion_input_invariants(assertion: &AssertionInput) -> Result<(), String> {
    validate_signature_compact(&assertion.signature_compact).map_err(|err| err.to_string())
}

/// Maximum byte length for toolset name and capability token in a
/// `ToolsetFirstInvokeGate` entry.
const TOOLSET_GATE_FIELD_MAX_BYTES: usize = 64;

/// Validates all `ToolsetFirstInvokeGate` field invariants.
///
/// Invoked from both `PendingApproval::new_toolset_first_invoke_gate_pending` and
/// the custom `Deserialize<PendingApproval>` impl so tampered on-disk entries
/// are rejected at `PendingApprovalStore::open`.
///
/// Validates:
/// - `toolset_name`: `[a-z0-9-]` charset, 1–64 bytes.
/// - `capability`: `[a-z0-9-]` charset, 1–64 bytes.
/// - `destination`: a canonical G, M, or C address for `sign-payment`;
///   otherwise `^[GC][A-Z2-7]{55}$`. [`DestinationCheck::Shape`] admits a
///   stored `sign-payment` destination of that shape or `^M[A-Z2-7]{68}$`,
///   and each use of the entry checks the canonical form.
/// - `asset`: `"XLM"` or `"<code>:<G-strkey>"` (same rules as `summary_asset`).
/// - `amount_min_stroops` ≤ `amount_max_stroops`.
/// - `amount_max_stroops` > 0.
#[allow(clippy::too_many_arguments)]
fn validate_toolset_first_invoke_gate_invariants(
    toolset_name: &str,
    capability: &str,
    destination: &str,
    asset: &str,
    amount_min_stroops: i64,
    amount_max_stroops: i64,
    destinations: DestinationCheck,
) -> Result<(), String> {
    // toolset_name: 1–64 bytes, [a-z0-9-] charset.
    if toolset_name.is_empty() || toolset_name.len() > TOOLSET_GATE_FIELD_MAX_BYTES {
        return Err(format!(
            "toolset_name must be 1–{TOOLSET_GATE_FIELD_MAX_BYTES} bytes, \
             got {} bytes",
            toolset_name.len()
        ));
    }
    if !toolset_name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(
            "toolset_name must contain 1-64 characters from [a-z0-9-]; repair the pending approval record."
                .to_owned(),
        );
    }

    // capability: 1–64 bytes, [a-z0-9-] charset.
    if capability.is_empty() || capability.len() > TOOLSET_GATE_FIELD_MAX_BYTES {
        return Err(format!(
            "capability must be 1–{TOOLSET_GATE_FIELD_MAX_BYTES} bytes, \
             got {} bytes",
            capability.len()
        ));
    }
    if !capability
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(
            "capability must contain 1-64 characters from [a-z0-9-]; repair the pending approval record."
                .to_owned(),
        );
    }

    // destination: a `sign-payment` destination is a canonical G, M, or
    // C address. Other capabilities keep a G- or C-shaped strkey:
    // `sign-rule-create` carries the smart-account contract it proposes
    // against, so a different smart account re-prompts.
    let shaped = strkey_shaped(destination, b"GC", 56);
    let payment = capability == super::toolset_grant::SIGN_PAYMENT_CAPABILITY;
    let stored_shape = shaped || strkey_shaped(destination, b"M", 69);
    if destinations == DestinationCheck::Strict || !stored_shape {
        super::toolset_grant::check_grant_destination(capability, destination)
            .map_err(|reason| format!("{reason}; repair the pending approval record."))?;
    }
    if !payment && !shaped {
        return Err(
            "destination must match ^[GC][A-Z2-7]{55}$; repair the pending approval record."
                .to_owned(),
        );
    }

    // asset: "XLM" or "<code>:<G-strkey>".
    if asset == "XLM" {
        // valid
    } else if let Some((code, issuer)) = asset.split_once(':') {
        let code_valid =
            !code.is_empty() && code.len() <= 12 && code.chars().all(|c| c.is_ascii_alphanumeric());
        let issuer_valid = issuer.len() == 56
            && issuer.starts_with('G')
            && issuer[1..]
                .chars()
                .all(|c| matches!(c, 'A'..='Z' | '2'..='7'));
        if !code_valid || !issuer_valid {
            return Err(APPROVAL_ASSET_REASON.to_owned());
        }
    } else {
        return Err(APPROVAL_ASSET_REASON.to_owned());
    }

    // amount_min_stroops ≥ 0, max > 0, and min ≤ max.
    if amount_min_stroops < 0 {
        return Err(
            "amount_min_stroops must be nonnegative; repair the pending approval record."
                .to_owned(),
        );
    }
    if amount_max_stroops <= 0 {
        return Err(
            "amount_max_stroops must be positive; repair the pending approval record.".to_owned(),
        );
    }
    if amount_min_stroops > amount_max_stroops {
        return Err(
            "amount_min_stroops must be no greater than amount_max_stroops; repair the pending approval record."
                .to_owned(),
        );
    }

    Ok(())
}

/// Validates all `TrustlineClawbackOptIn` field invariants.
///
/// Invoked from both `PendingApproval::new_trustline_clawback_opt_in_pending`
/// and the custom `Deserialize<PendingApproval>` impl so tampered on-disk
/// entries are rejected at `PendingApprovalStore::open`.
///
/// Validates:
/// - `network`: CAIP-2 chain id, non-empty and at most 64 bytes.
/// - `code`: 1–12 bytes, `[A-Z0-9]` uppercase alphanumeric charset.
/// - `issuer`: valid Stellar G-strkey (56 chars, `^G[A-Z2-7]{55}$`).
fn validate_trustline_clawback_opt_in_invariants(
    network: &str,
    code: &str,
    issuer: &str,
) -> Result<(), String> {
    // The stored CAIP-2 chain id is non-empty and bounded to 64 bytes.
    if network.is_empty() {
        return Err("network must not be empty".to_owned());
    }
    if network.len() > 64 {
        return Err(format!(
            "network must be at most 64 bytes, got {} bytes",
            network.len()
        ));
    }

    // code: 1–12 bytes, uppercase ASCII alphanumeric [A-Z0-9].
    // Stellar asset codes are uppercase (normalised at resolution time).
    if code.is_empty() || code.len() > 12 {
        return Err(CLAWBACK_CODE_REASON.to_owned());
    }
    if !code
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Err(CLAWBACK_CODE_REASON.to_owned());
    }

    // issuer: valid Stellar G-strkey (56 chars, G + 55 base32).
    let issuer_valid = issuer.len() == 56
        && issuer.starts_with('G')
        && issuer[1..]
            .chars()
            .all(|c| matches!(c, 'A'..='Z' | '2'..='7'));
    if !issuer_valid {
        return Err(
            "issuer must match ^G[A-Z2-7]{55}$; repair the pending approval record.".to_owned(),
        );
    }

    Ok(())
}

/// Validates trustline identifiers and limits at construction and reload.
fn validate_trustline_simulated_invariants(
    holder: &str,
    asset_code: &str,
    asset_issuer: &str,
    limit_stroops: Option<i64>,
) -> Result<(), String> {
    for (label, account) in [("holder", holder), ("issuer", asset_issuer)] {
        if account.len() != 56
            || !account.starts_with('G')
            || !account
                .bytes()
                .skip(1)
                .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
        {
            return Err(format!("trustline {label} must match ^G[A-Z2-7]{{55}}$"));
        }
    }
    if asset_code.is_empty()
        || asset_code.len() > 12
        || !asset_code.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(
            "trustline asset code must be 1 to 12 ASCII alphanumeric characters".to_owned(),
        );
    }
    if limit_stroops.is_some_and(|limit| limit < 0) {
        return Err("trustline limit must not be negative".to_owned());
    }
    Ok(())
}

/// Validates all `ClaimSimulated` summary field invariants.
///
/// Invoked from both `PendingApproval::new_claim_pending` and the custom
/// `Deserialize<PendingApproval>` impl so tampered on-disk entries are rejected
/// at `PendingApprovalStore::open`.
///
/// Validates:
/// - `balance_id_hex72`: exactly 72 ASCII hex characters.
/// - `balance_id_strkey`: `'B'` prefix + 57 base32 characters (58 total), the
///   `stellar_strkey::ClaimableBalance::V0` shape. A claimable-balance strkey
///   encodes a 1-byte type discriminant ahead of the 32-byte hash, so its
///   base32 body is two characters longer than a 56-char account strkey.
/// - `asset`: `"XLM"` or `"<code>:<G-strkey>"` (same grammar as
///   `deserialize_opt_summary_asset`).
/// - `amount_stroops`: strictly positive (a claimable balance always carries a
///   positive amount).
/// - `source`: a valid Stellar G-strkey (56 chars, `^G[A-Z2-7]{55}$`).
///
/// The numeric `summary_simulated_fee_stroops` / `summary_simulated_seq_num`
/// fields need no validation beyond their wire type (mirrors how
/// `TrustlineClawbackOptIn` validates only its string fields).
fn validate_claim_simulated_invariants(
    balance_id_hex72: &str,
    balance_id_strkey: &str,
    asset: Option<&str>,
    amount_stroops: Option<i64>,
    source: &str,
) -> Result<(), String> {
    // balance_id_hex72: exactly 72 ASCII hex characters.
    if balance_id_hex72.len() != 72 || !balance_id_hex72.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "balance_id_hex72 must be exactly 72 hex characters, got {} characters",
            balance_id_hex72.len()
        ));
    }

    // balance_id_strkey: 'B' prefix, 58 chars, base32 body.
    let strkey_valid = balance_id_strkey.len() == 58
        && balance_id_strkey.starts_with('B')
        && balance_id_strkey[1..]
            .chars()
            .all(|c| matches!(c, 'A'..='Z' | '2'..='7'));
    if !strkey_valid {
        return Err(
            "balance_id_strkey must be a valid claimable-balance strkey (58 chars, \
             ^B[A-Z2-7]{57}$)"
                .to_owned(),
        );
    }

    match (asset, amount_stroops) {
        (None, None) => {}
        (Some(asset), Some(amount_stroops)) => {
            // asset: "XLM" or "<code>:<G-strkey>", the grammar of summary_asset.
            let asset_valid = asset == "XLM"
                || asset.split_once(':').is_some_and(|(code, issuer)| {
                    !code.is_empty()
                        && code.len() <= 12
                        && code.chars().all(|c| c.is_ascii_alphanumeric())
                        && issuer.len() == 56
                        && issuer.starts_with('G')
                        && issuer[1..]
                            .chars()
                            .all(|c| matches!(c, 'A'..='Z' | '2'..='7'))
                });
            if !asset_valid {
                return Err(APPROVAL_ASSET_REASON.to_owned());
            }

            // amount_stroops: strictly positive.
            if amount_stroops <= 0 {
                return Err(
                    "amount_stroops must be strictly positive; repair the pending approval record."
                        .to_owned(),
                );
            }
        }
        _ => return Err("claim asset and amount must both be present or absent".to_owned()),
    }

    // source: valid Stellar G-strkey.
    let source_valid = source.len() == 56
        && source.starts_with('G')
        && source[1..]
            .chars()
            .all(|c| matches!(c, 'A'..='Z' | '2'..='7'));
    if !source_valid {
        return Err(
            "source must match ^G[A-Z2-7]{55}$; repair the pending approval record.".to_owned(),
        );
    }

    Ok(())
}

/// Runs all `RegisterPasskey` field invariants and returns the first failing
/// reason.
///
/// Invoked from both `PendingApproval::new_register_passkey_pending` and the
/// custom `Deserialize<PendingApproval>` impl so tampered on-disk entries are
/// rejected at `PendingApprovalStore::open`.
fn validate_register_passkey_invariants(
    smart_account_redacted: &str,
    rule_ids: &[u32],
    rp_id: &str,
) -> Result<(), String> {
    // smart_account_redacted: first-5-last-5 C-strkey redaction shape.
    validate_smart_account_redacted(smart_account_redacted)?;

    // rule_ids: non-empty, max RULE_IDS_MAX_COUNT.
    if rule_ids.is_empty() {
        return Err(
            "rule_ids must be non-empty (at least one context rule ID required)".to_owned(),
        );
    }
    if rule_ids.len() > RULE_IDS_MAX_COUNT {
        return Err(format!(
            "rule_ids must have at most {RULE_IDS_MAX_COUNT} entries \
             (OZ context-rule batch limit), got {}",
            rule_ids.len()
        ));
    }

    // rp_id: 1–253 bytes, DNS LDH-label charset `[A-Za-z0-9.-]` per
    // RFC 1035 §2.3.4 + WebAuthn-2 §5.1.2 "valid domain string".
    // The LDH-label charset prevents HTML-injection metacharacters from
    // reaching approval-UI rendering surfaces via tampered on-disk files.
    // Legitimate values (`localhost`, production hostnames) round-trip unchanged.
    if rp_id.is_empty() {
        return Err("rp_id must not be empty".to_owned());
    }
    if rp_id.len() > 253 {
        return Err(format!(
            "rp_id must be at most 253 bytes (RFC 1035 §2.3.4 DNS name length \
             limit), got {} bytes",
            rp_id.len()
        ));
    }
    // Structural IP-literal rejection per WebAuthn-2 §5.1.2.
    // `parse::<std::net::IpAddr>()` rejects both IPv4 ("127.0.0.1") and IPv6
    // ("::1", "[::1]") — a tampered on-disk TOML with an IP-literal rp_id
    // would pass the charset guard (IPv4 digits + dot ⊂ LDH) but be rejected
    // here before reaching the bridge's HTML renderer.
    if rp_id.parse::<std::net::IpAddr>().is_ok() {
        return Err(RP_ID_IP_LITERAL_REASON.to_owned());
    }
    if !rp_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(
            "rp_id must contain only DNS LDH-label characters [A-Za-z0-9.-] \
             per RFC 1035 §2.3.4 + WebAuthn-2 §5.1.2"
                .to_owned(),
        );
    }

    Ok(())
}

/// Validates the `smart_account_redacted` string against the first-5-last-5
/// redaction shape of a C-strkey.
///
/// Expected shape: `^C[A-Z2-7]{4}\.\.\.[A-Z2-7]{5}$`
/// Total: 1 (`C`) + 4 (base32) + 3 (`...`) + 5 (base32) = 13 chars.
///
/// Returns `Ok(())` on success, `Err(reason)` on failure.
fn validate_smart_account_redacted(s: &str) -> Result<(), String> {
    let is_base32 = |b: &u8| matches!(*b, b'A'..=b'Z' | b'2'..=b'7');
    let bytes = s.as_bytes();
    let valid = bytes.len() == 13
        && bytes[0] == b'C'
        && bytes[1..5].iter().all(is_base32)
        && &bytes[5..8] == b"..."
        && bytes[8..13].iter().all(is_base32);
    if valid {
        Ok(())
    } else {
        Err(SMART_ACCOUNT_REDACTED_REASON.to_owned())
    }
}

/// Validates a FULL smart-account C-strkey: 56 characters, `C` prefix,
/// base32 `[A-Z2-7]` body.
///
/// Unlike `validate_smart_account_redacted` (which validates an already-
/// redacted display string), `RuleProposalSimulated::smart_account` stores
/// the full strkey — required at commit time to call `install_rule`.
fn validate_smart_account_full(s: &str) -> Result<(), String> {
    let valid = s.len() == 56
        && s.starts_with('C')
        && s[1..].chars().all(|c| matches!(c, 'A'..='Z' | '2'..='7'));
    if valid {
        Ok(())
    } else {
        Err(
            "smart_account must match ^C[A-Z2-7]{55}$; repair the pending approval record."
                .to_owned(),
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// generate_csrf_token
// ─────────────────────────────────────────────────────────────────────────────

/// Generates a random 32-byte CSRF token via `OsRng`.
///
/// The canonical token-generation path for callers constructing a
/// [`PendingApproval`] of kind [`ApprovalKind::SignWithPasskey`] or
/// [`ApprovalKind::RegisterPasskey`].  The token is hex-encoded in the
/// approval URL and compared against the POST body token via
/// `subtle::ConstantTimeEq` in the bridge POST handler.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::approval::store::generate_csrf_token;
///
/// let t1 = generate_csrf_token();
/// let t2 = generate_csrf_token();
/// assert_eq!(t1.len(), 32);
/// assert_ne!(t1, t2, "two tokens should almost certainly differ");
/// ```
#[must_use]
pub fn generate_csrf_token() -> [u8; 32] {
    let mut token = [0u8; 32];
    OsRng.fill_bytes(&mut token);
    token
}

/// Outcome of a failed [`PendingApprovalStore::verify_rule_proposal_gate`]
/// call (Package D, GH issue #8).
///
/// Two variants only: `Rejected` for a live operator-rejection tombstone
/// (the caller maps this to the distinct `policy.approval_rejected` wire
/// code, mirroring the pay/claim gate's `Rejected` handling) and `Refused`
/// for every other refusal reason (unknown nonce, expired, wrong kind,
/// digest mismatch, HMAC mismatch) — collapsed into one variant so the wire
/// caller cannot distinguish WHY the gate refused, preserving the same
/// indistinguishability invariant `stellar-agent-mcp`'s
/// `verify_attestation_gate` upholds for `PaymentSimulated` / `ClaimSimulated`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleProposalGateError {
    /// A live (non-expired) `Rejected` tombstone exists for this nonce — the
    /// operator explicitly declined the proposal.
    Rejected,
    /// Every other refusal reason (unknown nonce, expired, wrong kind, digest
    /// mismatch, HMAC mismatch), deliberately indistinguishable to the caller.
    Refused,
}

impl std::fmt::Display for RuleProposalGateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected => write!(f, "rule proposal was rejected by the operator"),
            Self::Refused => write!(f, "rule proposal gate refused"),
        }
    }
}

impl std::error::Error for RuleProposalGateError {}

// ─────────────────────────────────────────────────────────────────────────────
// On-disk schema
// ─────────────────────────────────────────────────────────────────────────────

/// Internal TOML schema: top-level wrapper for the `[[pending]]` array.
#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    #[serde(default)]
    pending: Vec<PendingApproval>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    payment_recovery: Vec<recovery::Recovery>,
}

mod recovery;
pub use recovery::PaymentRecoveryContext;

// ─────────────────────────────────────────────────────────────────────────────
// PendingApprovalStore
// ─────────────────────────────────────────────────────────────────────────────

/// TOML-file-backed store of pending wallet approvals.
///
/// Acquires an exclusive advisory lock on a sidecar `.lock` file for its
/// entire lifetime.  All mutations persist immediately via atomic
/// temp-file rename.  Drop releases the lock.
///
/// # Single-writer invariant
///
/// Only one `PendingApprovalStore` per profile file is permitted across all
/// processes.  Use `Arc<Mutex<PendingApprovalStore>>` to share within a
/// process.
///
/// # Non-goals
///
/// The file is NOT a security boundary.  The integrity guarantee is the
/// HMAC-keyed `attestation_blob` (PaymentSimulated) or the pre-verified
/// `passkey_assertion` (SignWithPasskey).  On-load entry validation
/// (`approval_nonce` length + base64url alphabet; `process_uid`
/// numeric-or-stub) defends against tty-rendering attacks via a tampered
/// store file.
pub struct PendingApprovalStore {
    /// Path to the TOML store file.
    path: PathBuf,
    /// In-memory list of pending approvals.
    entries: Vec<PendingApproval>,
    payment_recovery: Vec<recovery::Recovery>,
    /// Caller-supplied evidence bound to serialized consumed snapshots for this session.
    collection_evidence: std::collections::BTreeMap<String, String>,
    /// Exclusive advisory lock on the sidecar `.lock` file.
    ///
    /// Held for the lifetime of `PendingApprovalStore`.  Released on drop.
    _lock: LockHandle,
}

impl std::fmt::Debug for PendingApprovalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingApprovalStore")
            .field("path", &self.path)
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl PendingApprovalStore {
    /// The path that scopes test-only persistence faults.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Opens the approval store at `path`.
    ///
    /// Creates the parent directory with mode `0o700` on Unix.  Acquires an
    /// exclusive advisory lock on `<path>.lock`.  Loads existing entries from
    /// the TOML file if it exists, rejecting any entry whose `approval_nonce`
    /// or `process_uid` fails format validation with
    /// [`ApprovalError::InvalidEntry`].
    ///
    /// A stored payment summary destination needs only the G shape
    /// `^G[A-Z2-7]{55}$` or the M shape `^M[A-Z2-7]{68}$` to load, and a
    /// `sign-payment` request also admits the C shape. An entry whose
    /// destination fails the canonical check is an ordinary entry. Each use
    /// that reads its destination checks the canonical form and refuses alone.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::WriterLocked`] if the lock file is held by another process.
    /// - [`ApprovalError::Io`] on I/O failure.
    /// - [`ApprovalError::Toml`] if the existing file cannot be parsed.
    /// - [`ApprovalError::InvalidEntry`] if any entry fails nonce/uid validation,
    ///   recovery shape validation, or duplicate recovery identity checks.
    ///   Unversioned mainnet with an operation normalizes to protected mainnet;
    ///   unversioned testnet without an operation normalizes to standard testnet.
    ///   Other unversioned recovery shapes refuse. Opening never rewrites the file.
    ///
    /// # Examples
    ///
    /// This example is `no_run` because it creates and locks an on-disk
    /// approval-store file.
    ///
    /// ```no_run
    /// use std::path::PathBuf;
    /// use stellar_agent_core::approval::store::PendingApprovalStore;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// let store = PendingApprovalStore::open(PathBuf::from("/tmp/approvals/default.toml"))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn open(path: PathBuf) -> Result<Self, ApprovalError> {
        // Create parent directory with mode 0o700 on Unix.
        let parent = path.parent().ok_or_else(|| {
            ApprovalError::from_io_detail(
                io::ErrorKind::InvalidInput,
                "approval store path must have a parent directory",
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(ApprovalError::from_io)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent).map_err(ApprovalError::from_io)?;
        }

        // Acquire the lock BEFORE reading the file.
        let lock_path = lock_path(&path);
        let lock = LockHandle::acquire(&lock_path)?;

        // Load existing entries if the file exists.
        let (entries, payment_recovery) = if path.exists() {
            let content = fs::read_to_string(&path).map_err(ApprovalError::from_io)?;
            check_receipt_lengths(&content)?;
            let stored =
                toml::from_str::<StoredFile>(&content).map_err(|e| ApprovalError::Toml {
                    detail: super::error::toml_error_position(&content, e.span().map(|s| s.start)),
                })?;
            let pending: Vec<PendingApproval> =
                stored.pending.into_iter().map(|stored| stored.0).collect();
            // Serde validators on approval_nonce and process_uid run during
            // TOML deserialisation.  Double-check nonce length for defence-in-depth.
            for entry in &pending {
                if entry.approval_nonce.len() != EXPECTED_NONCE_LEN {
                    return Err(ApprovalError::InvalidEntry {
                        detail: format!(
                            "approval_nonce has wrong length: {}",
                            entry.approval_nonce.len()
                        ),
                    });
                }
            }
            let recovery = stored
                .payment_recovery
                .map(|value| {
                    value.try_into().map_err(|_| ApprovalError::InvalidEntry {
                        detail: "the payment recovery section is malformed".to_owned(),
                    })
                })
                .transpose()?
                .unwrap_or_default();
            (pending, recovery)
        } else {
            (Vec::new(), Vec::new())
        };

        let mut store = Self {
            path,
            entries,
            payment_recovery,
            collection_evidence: std::collections::BTreeMap::new(),
            _lock: lock,
        };
        store.normalize_recovery()?;
        Ok(store)
    }

    /// Inserts a new `PendingApproval` entry and persists the store.
    ///
    /// Before inserting, expired payloads are pruned from memory. Consumed
    /// tombstones require independent durable evidence. The pruned state is persisted
    /// together with the new entry in a single atomic write, so no intermediate
    /// persist occurs on the prune step alone.
    ///
    /// After pruning, the cap counts distinct nonces across retained payloads
    /// and recovery bindings. At 4,096 nonces the insert refuses and persists
    /// any eligible collection.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::InvalidEntry`] if a payment destination does not
    ///   have the canonical form its record admits.
    /// - [`ApprovalError::PendingStoreFull`] if retained payloads and bindings
    ///   still occupy 4,096 distinct nonces after eligible collection.
    /// - [`ApprovalError::DuplicateNonce`] if `entry.approval_nonce` already exists.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    ///
    /// # Examples
    ///
    /// This example is `no_run` because it opens and persists an on-disk
    /// approval-store file.
    ///
    /// ```no_run
    /// # use stellar_agent_core::approval::store::{PendingApprovalStore, PendingApproval, DEFAULT_TTL_MS};
    /// # use stellar_agent_core::approval::user_id::process_uid_for_attestation;
    /// # fn run() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// # let mut store = PendingApprovalStore::open(std::path::PathBuf::from("/tmp/t/default.toml"))?;
    /// let uid = process_uid_for_attestation()?;
    /// let now_ms = 1_700_000_000_000_u64; // caller-supplied current time
    /// let entry = PendingApproval::new_payment_pending(
    ///     "b64xdr".to_owned(), b"xdr",
    ///     "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H".to_owned(),
    ///     1000, "XLM".to_owned(), None, 100, 1, uid, DEFAULT_TTL_MS)?;
    /// store.insert(entry, now_ms)?;
    /// # Ok(()) }
    /// ```
    pub fn insert(
        &mut self,
        entry: PendingApproval,
        now_unix_ms: u64,
    ) -> Result<(), ApprovalError> {
        if holds_refused_destination(&entry.kind) {
            return Err(ApprovalError::InvalidEntry {
                detail: "a payment destination must have the canonical form its record admits"
                    .to_owned(),
            });
        }
        // Step 1: prune expired payloads; consumed tombstones require evidence.
        self.prune_recovery(now_unix_ms);
        self.prune_protected_payloads(now_unix_ms, false);

        // Step 2: enforce the hard cap after pruning.
        if self.retained_count() >= MAX_PENDING_APPROVALS {
            // Persist the pruned state even on rejection so the next open sees
            // a clean store.
            self.persist()?;
            return Err(ApprovalError::pending_store_full(MAX_PENDING_APPROVALS));
        }

        // Step 3: duplicate-nonce guard.
        if self
            .entries
            .iter()
            .any(|e| e.approval_nonce == entry.approval_nonce)
            || self.binds_nonce(&entry.approval_nonce)
        {
            return Err(ApprovalError::duplicate_nonce(&entry.approval_nonce));
        }

        // Step 4: push and persist (single atomic write for prune + insert).
        self.collection_evidence.remove(&entry.approval_nonce);
        self.entries.push(entry);
        self.persist()
    }

    /// Returns a reference to the entry with the given `approval_nonce`, or
    /// `None` if absent.
    ///
    /// A use that reads the entry's payment destination checks it with
    /// [`super::verify_stored_destination`].
    ///
    /// # Examples
    ///
    /// This example is `no_run` because it opens an on-disk approval-store
    /// file.
    ///
    /// ```no_run
    /// # use stellar_agent_core::approval::store::PendingApprovalStore;
    /// # fn run() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// # let store = PendingApprovalStore::open(std::path::PathBuf::from("/tmp/t/d.toml"))?;
    /// let entry = store.get("some-nonce");
    /// assert!(entry.is_none()); // empty store
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn get(&self, approval_nonce: &str) -> Option<&PendingApproval> {
        self.entries
            .iter()
            .find(|e| e.approval_nonce == approval_nonce)
    }

    /// Refuses a use of the entry [`Self::get`] selects for `approval_nonce`
    /// when its destination fails the classic, contextual SAC, or grant checks.
    fn refuse_destination(&self, approval_nonce: &str) -> Result<(), ApprovalError> {
        match self.get(approval_nonce) {
            Some(entry) if holds_refused_destination(&entry.kind) => {
                Err(ApprovalError::destination_refused(approval_nonce))
            }
            _ => Ok(()),
        }
    }

    /// Verifies an attested MPP approval against the exact stored digests.
    ///
    /// This accessor intentionally returns only a boolean so
    /// absence, expiry, wrong kind, substitution, malformed base64, and HMAC
    /// failure remain indistinguishable at credential-commit boundaries.
    #[must_use]
    pub fn verify_mpp_charge_attestation(
        &self,
        key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
        approval_nonce: &str,
        authorization_fingerprint: &[u8; 32],
        prepared_artifact_hash: &[u8; 32],
        now_unix_ms: u64,
    ) -> bool {
        use super::attestation::verify_attestation;

        let Some(entry) = self.get(approval_nonce) else {
            return false;
        };
        if entry.is_expired(now_unix_ms) || super::mpp::verify_mpp_entry_terms(&entry.kind).is_err()
        {
            return false;
        }
        let ApprovalKind::MppChargeSimulated {
            profile,
            chain_id,
            authorization_fingerprint: stored_fingerprint,
            prepared_artifact_hash: stored_artifact,
            ..
        } = &entry.kind
        else {
            return false;
        };
        if profile != binding.profile_name || chain_id != binding.chain_id {
            return false;
        }
        if stored_fingerprint != authorization_fingerprint
            || stored_artifact != prepared_artifact_hash
        {
            return false;
        }
        let Some(encoded) = entry.attestation_blob_b64.as_deref() else {
            return false;
        };
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(encoded) else {
            return false;
        };
        let Ok(blob) = <[u8; 32]>::try_from(bytes) else {
            return false;
        };
        let Some(scope) = entry.attestation_scope() else {
            return false;
        };
        verify_attestation(
            key,
            binding,
            &entry.approval_nonce,
            &super::mpp::approval_subject(authorization_fingerprint, prepared_artifact_hash),
            &entry.process_uid,
            &scope,
            &blob,
        )
    }

    /// Returns the total number of pending approvals currently in the store.
    ///
    /// Every retained payload counts, including expired, rejected and consumed
    /// entries. Consumed tombstones require independent evidence for collection.
    /// Recovery bindings without payloads contribute to the capacity limit,
    /// but this method counts payloads only.
    ///
    /// Useful for assertions in integration tests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the store contains no pending approvals.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns a cloned, read-only, redacted view of every pending approval.
    ///
    /// This is the only way to enumerate the store's contents from outside
    /// this module — `entries` stays private. Every
    /// [`super::view::PendingApprovalView`] carries the same non-secret
    /// summary fields the CLI `approve --id <nonce> --profile <name>` prompt renders.
    /// It excludes raw secrets such as `csrf_token`, credential bytes, and
    /// attestation blob contents. Callers such as `approve list` and a resident
    /// approval-inbox server share this redaction for pending-entry rendering.
    ///
    /// Order matches insertion order; expired entries are included (with
    /// `expired: true`) rather than filtered, so a caller that wants to
    /// distinguish "no pending approvals" from "only expired ones remain"
    /// can do so.
    #[must_use]
    pub fn snapshot(&self, now_unix_ms: u64) -> Vec<super::view::PendingApprovalView> {
        self.entries
            .iter()
            .map(|e| super::view::PendingApprovalView::from_entry(e, now_unix_ms))
            .collect()
    }

    /// Records a digest-HMAC attestation for a payment, claim, trustline, or MPP charge.
    ///
    /// Payments, claims, and trustlines bind `envelope_sha256_hex`.
    /// MPP charges bind the prepared artifact hash.
    /// The matching gate checks the digest and verifies the HMAC in constant time.
    /// The 32-byte blob is encoded as URL-safe base64 without padding and stored
    /// in `attestation_blob_b64`.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if `approver` is a remote approver whose
    ///   credential ID is not canonical base64url, or a mainnet passkey
    ///   approver, which only the protected attester records.
    /// - [`ApprovalError::NotFound`] if no entry with `approval_nonce` exists.
    /// - [`ApprovalError::Expired`] if the entry's TTL has elapsed.
    /// - [`ApprovalError::AlreadyAttested`] if the blob is already set.
    /// - [`ApprovalError::DestinationRefused`] if the entry's payment
    ///   destination fails the classic, contextual SAC, or grant checks.
    /// - [`ApprovalError::WrongKind`] if the entry is not a supported
    ///   digest-attested approval kind.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    pub fn record_attestation(
        &mut self,
        approval_nonce: &str,
        attestation_blob: [u8; 32],
        approver: AttestedApprover,
    ) -> Result<(), ApprovalError> {
        let now_ms = approval_now_unix_ms()?;
        self.record_attestation_at(approval_nonce, attestation_blob, approver, now_ms)
    }

    /// [`Self::record_attestation`] with the expiry checked against `now_ms`,
    /// so a caller that already checked expiry uses one clock read for both.
    pub(crate) fn record_attestation_at(
        &mut self,
        approval_nonce: &str,
        attestation_blob: [u8; 32],
        approver: AttestedApprover,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        refuse_version_4_approver(&approver)?;
        self.check_payment_recovery_at(approval_nonce, now_ms)?;
        self.refuse_destination(approval_nonce)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == approval_nonce)
            .ok_or(ApprovalError::NotFound)?;

        if entry.is_expired(now_ms) {
            return Err(ApprovalError::Expired);
        }

        // These kinds share the digest-HMAC attestation path.
        if !matches!(
            entry.kind,
            ApprovalKind::PaymentSimulated { .. }
                | ApprovalKind::ClaimSimulated { .. }
                | ApprovalKind::TrustlineSimulated { .. }
                | ApprovalKind::MppChargeSimulated { .. }
                | ApprovalKind::X402Payment { .. }
        ) {
            return Err(ApprovalError::WrongKind {
                expected: "PaymentSimulated, ClaimSimulated, TrustlineSimulated, MppChargeSimulated, \
                           or X402Payment",
                actual: entry.kind.kind_name(),
            });
        }

        if entry.attestation_blob_b64.is_some() {
            return Err(ApprovalError::AlreadyAttested);
        }

        // The blob, its layout and the approver it authenticates are written
        // in one store replacement.
        entry.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode(attestation_blob));
        entry.attestation_version = super::attestation::PENDING_ATTESTATION_VERSION;
        entry.attested_approver = Some(approver);
        self.persist()
    }

    /// Records the WebAuthn assertion captured by the browser-handoff bridge
    /// for a `SignWithPasskey` approval.
    ///
    /// One-shot: a second call returns [`ApprovalError::AlreadyAttested`].
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::NotFound`] if the nonce is unknown.
    /// - [`ApprovalError::Expired`] if the entry's TTL has elapsed.
    /// - [`ApprovalError::WrongKind`] if the approval is not `SignWithPasskey`
    ///   (`expected = "SignWithPasskey"`, `actual = "PaymentSimulated"`).
    /// - [`ApprovalError::AlreadyAttested`] if `passkey_assertion` is already set.
    /// - [`ApprovalError::Invalid`] if `passkey_assertion` violates
    ///   `AssertionInput` invariants.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    pub fn record_passkey_assertion(
        &mut self,
        approval_nonce: &str,
        assertion: AssertionInput,
    ) -> Result<(), ApprovalError> {
        let now_ms = approval_now_unix_ms()?;

        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == approval_nonce)
            .ok_or(ApprovalError::NotFound)?;

        if entry.is_expired(now_ms) {
            return Err(ApprovalError::Expired);
        }

        // Kind check: record_passkey_assertion is SignWithPasskey-only.
        if !matches!(entry.kind, ApprovalKind::SignWithPasskey { .. }) {
            return Err(ApprovalError::WrongKind {
                expected: "SignWithPasskey",
                actual: entry.kind.kind_name(),
            });
        }

        if entry.passkey_assertion.is_some() {
            return Err(ApprovalError::AlreadyAttested);
        }

        validate_assertion_input_invariants(&assertion)
            .map_err(|reason| ApprovalError::Invalid { reason })?;

        entry.passkey_assertion = Some(assertion);
        self.persist()
    }

    /// Records the WebAuthn registration result captured by the browser-handoff
    /// bridge for a `RegisterPasskey` approval.
    ///
    /// One-shot: a second call returns [`ApprovalError::AlreadyAttested`]. An
    /// entry that carries no registration challenge records nothing, because
    /// no page was served for it and no response can have been verified
    /// against it.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::NotFound`] if the nonce is unknown.
    /// - [`ApprovalError::Expired`] if the entry's TTL has elapsed.
    /// - [`ApprovalError::WrongKind`] if the approval is not `RegisterPasskey`
    ///   (`expected = "RegisterPasskey"`, `actual = <other-kind>`).
    /// - [`ApprovalError::Invalid`] if the entry carries no registration
    ///   challenge.
    /// - [`ApprovalError::AlreadyAttested`] if `registration_input` is already set.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    pub fn record_passkey_registration(
        &mut self,
        approval_nonce: &str,
        registration: RegistrationInput,
    ) -> Result<(), ApprovalError> {
        let now_ms = approval_now_unix_ms()?;

        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == approval_nonce)
            .ok_or(ApprovalError::NotFound)?;

        if entry.is_expired(now_ms) {
            return Err(ApprovalError::Expired);
        }

        // Single-walk kind dispatch + mutation: one `match` guarantees
        // WrongKind error OR AlreadyAttested error OR mutation —
        // exhaustively, never neither.
        match entry.kind {
            ApprovalKind::RegisterPasskey {
                ref mut registration_input,
                registration_challenge,
                ..
            } => {
                if registration_challenge.is_none() {
                    return Err(ApprovalError::Invalid {
                        reason: "the registration entry carries no challenge".to_owned(),
                    });
                }
                if registration_input.is_some() {
                    return Err(ApprovalError::AlreadyAttested);
                }
                *registration_input = Some(registration);
            }
            ref other => {
                return Err(ApprovalError::WrongKind {
                    expected: "RegisterPasskey",
                    actual: other.kind_name(),
                });
            }
        }

        self.persist()
    }

    /// Removes the entry with the given `approval_nonce` and persists the store.
    ///
    /// Returns `Ok(true)` if the entry was present and removed, `Ok(false)` if
    /// absent. Either result invalidates that nonce's session collection evidence.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    pub fn remove(&mut self, approval_nonce: &str) -> Result<bool, ApprovalError> {
        self.collection_evidence.remove(approval_nonce);
        self.close_recovery(approval_nonce, recovery::Disposition::Collected);
        let before = self.entries.len();
        self.entries.retain(|e| e.approval_nonce != approval_nonce);
        let removed = self.entries.len() < before;
        if removed {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Replaces the entry with the given `approval_nonce` with a short-TTL
    /// [`ApprovalKind::Rejected`] tombstone and persists the store.
    ///
    /// The tombstone carries only the rejected entry's `kind_name()` — none of
    /// its summary data (destination, amount, asset, and so on) survive the
    /// reject action. `created_at_unix_ms` is set to `now_unix_ms` (the
    /// rejection time) and `expires_at_unix_ms` to `now_unix_ms + ttl_ms`.
    /// Collection and insertion pruning remove it after its expiry.
    ///
    /// A `Rejected` tombstone can never be attested: it is not one of the
    /// kinds any attestation path dispatches on, so an attest attempt against
    /// it always fails closed.
    ///
    /// Returns `Ok(true)` if an entry with `approval_nonce` was present and
    /// replaced, `Ok(false)` if absent or already rejected or consumed. An
    /// already rejected or consumed row keeps every field, stored byte, and
    /// recovery disposition, with no persistence or clock update.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    pub fn reject(
        &mut self,
        approval_nonce: &str,
        now_unix_ms: u64,
        ttl_ms: u64,
    ) -> Result<bool, ApprovalError> {
        let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.approval_nonce == approval_nonce)
        else {
            return Ok(false);
        };

        if matches!(
            self.entries[idx].kind,
            ApprovalKind::Consumed { .. } | ApprovalKind::Rejected { .. }
        ) {
            return Ok(false);
        }
        let original_kind_name = self.entries[idx].kind.kind_name().to_owned();
        let process_uid = self.entries[idx].process_uid.clone();
        self.collection_evidence.remove(approval_nonce);
        self.close_recovery(approval_nonce, recovery::Disposition::Rejected);

        self.entries[idx] = PendingApproval {
            approval_nonce: approval_nonce.to_owned(),
            process_uid,
            created_at_unix_ms: now_unix_ms,
            expires_at_unix_ms: now_unix_ms.saturating_add(ttl_ms),
            reason: None,
            kind: ApprovalKind::Rejected { original_kind_name },
            attestation_blob_b64: None,
            passkey_assertion: None,
            attestation_version: super::attestation::PENDING_ATTESTATION_VERSION,
            attested_approver: None,
            mainnet_presence: None,
            consent_publication: None,
            subject_kind: SubjectKind::EnvelopeText,
        };

        self.persist()?;
        Ok(true)
    }

    /// Replaces the entry with the given `approval_nonce` with an
    /// [`ApprovalKind::Consumed`] tombstone and persists the store.
    ///
    /// Called where a commit spends the approval, on both the confirmed and
    /// the unknown-outcome arms. The tombstone carries only the consumed
    /// entry's `kind_name()`, the value it was spent on, and what is known
    /// about the outcome; the entry's summary data (destination, amount,
    /// asset, and so on) does not survive. The value is the transaction hash
    /// for a submission and a kind-specific digest otherwise: the
    /// final-envelope digest of a mainnet x402 payment, or its signed-authorization
    /// digest on testnet. Rule proposals carry their proposal digest.
    /// Those callers supply `unknown`; the store retains the first supplied outcome.
    ///
    /// The entry keeps its `attestation_blob_b64` and its original
    /// `created_at_unix_ms` / `expires_at_unix_ms`. Expired collection and
    /// insertion pruning require independent durable consumption evidence.
    /// Without session evidence from [`Self::allow_collection_with`], only a
    /// submitted, approval-consumed receipt qualifies.
    /// [`Self::gc_expired_and_consumed`] permits collection before expiry with
    /// that same evidence.
    ///
    /// A `Consumed` tombstone can never be attested: it is not one of the
    /// kinds any attestation path dispatches on, so an attest attempt against
    /// it always fails closed.
    ///
    /// Returns `Ok(true)` if an entry with `approval_nonce` was present and
    /// replaced, `Ok(false)` if absent or the digest and outcome exactly repeat
    /// the first consumption. Repeats preserve every field without a write.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    /// - [`ApprovalError::DestinationRefused`] if the entry's payment
    ///   destination fails the classic, contextual SAC, or grant checks; the entry
    ///   stays unchanged.
    /// - [`ApprovalError::InvalidEntry`] if `tx_hash` is not 64 lowercase hex
    ///   characters, the row is rejected, or a repeat changes its digest or outcome.
    pub fn consume(
        &mut self,
        approval_nonce: &str,
        tx_hash: &str,
        outcome: ConsumedOutcome,
    ) -> Result<bool, ApprovalError> {
        self.refuse_destination(approval_nonce)?;
        self.record_sent_consumption(approval_nonce, tx_hash, outcome)
    }

    /// Records that a transaction already sent spent the approval.
    ///
    /// [`Self::consume`] without the destination check: the send has
    /// happened, so the tombstone records that fact whatever the stored
    /// destination holds. The receipt consumption repair calls it.
    /// Terminal identity and return values follow [`Self::consume`], including
    /// the immutable first outcome and write-free exact replay.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    /// - [`ApprovalError::InvalidEntry`] if `tx_hash` is not 64 lowercase hex
    ///   characters, the row is rejected, or a repeat changes its digest or outcome.
    pub fn record_sent_consumption(
        &mut self,
        approval_nonce: &str,
        tx_hash: &str,
        outcome: ConsumedOutcome,
    ) -> Result<bool, ApprovalError> {
        let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.approval_nonce == approval_nonce)
        else {
            return Ok(false);
        };

        let original_kind_name = match &self.entries[idx].kind {
            ApprovalKind::Consumed {
                original_kind_name, ..
            } => original_kind_name.as_str(),
            other => other.kind_name(),
        }
        .to_owned();
        validate_consumed_invariants(&original_kind_name, tx_hash, outcome.label())
            .map_err(|detail| ApprovalError::InvalidEntry { detail })?;
        if let ApprovalKind::Consumed {
            tx_hash: retained,
            outcome: first,
            ..
        } = &self.entries[idx].kind
        {
            if retained != tx_hash {
                return Err(ApprovalError::InvalidEntry {
                    detail: "consumed approval digest cannot change".to_owned(),
                });
            }
            if *first != outcome {
                return Err(ApprovalError::InvalidEntry {
                    detail: "consumed approval outcome cannot change".to_owned(),
                });
            }
            return Ok(false);
        }
        self.collection_evidence.remove(approval_nonce);
        self.close_recovery(approval_nonce, recovery::Disposition::Consumed);

        let existing = &self.entries[idx];
        self.entries[idx] = PendingApproval {
            approval_nonce: approval_nonce.to_owned(),
            process_uid: existing.process_uid.clone(),
            created_at_unix_ms: existing.created_at_unix_ms,
            expires_at_unix_ms: existing.expires_at_unix_ms,
            reason: None,
            kind: ApprovalKind::Consumed {
                original_kind_name,
                tx_hash: tx_hash.to_owned(),
                outcome,
            },
            attestation_blob_b64: existing.attestation_blob_b64.clone(),
            passkey_assertion: None,
            attestation_version: existing.attestation_version,
            attested_approver: existing.attested_approver.clone(),
            mainnet_presence: existing.mainnet_presence.clone(),
            consent_publication: existing.consent_publication.clone(),
            subject_kind: existing.subject_kind,
        };

        self.persist()?;
        Ok(true)
    }

    /// Returns `true` when the store contains at least one non-expired,
    /// HMAC-attested `TrustlineClawbackOptIn` entry for the given `(network,
    /// code, issuer)` triple.
    ///
    /// Called by the `stellar_trustline` verb to check whether the operator has
    /// recorded a wallet-controlled per-trustline clawback opt-in before
    /// submitting a `ChangeTrust` to an issuer with `AUTH_CLAWBACK_ENABLED`.
    ///
    /// # Design rationale
    ///
    /// The opt-in MUST come from the wallet-controlled approval store.  It is
    /// NOT an agent-suppliable bool in the tool's arguments.  Requiring the
    /// store lookup here ensures the gate can only be cleared by a prior
    /// `approve --id <nonce> --profile <name>` ceremony that produced an HMAC-attested entry.
    ///
    /// An attested entry is one where `attestation_blob_b64` is `Some(_)`.
    /// An entry where the attestation is absent (issued but not yet confirmed
    /// by the operator) does NOT satisfy this check.  Expired entries are also
    /// excluded.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::approval::store::PendingApprovalStore;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// let store = PendingApprovalStore::open(std::path::PathBuf::from("/tmp/t/d.toml"))?;
    /// let opt_in = store.has_attested_trustline_clawback_opt_in(
    ///     "Test SDF Network ; September 2015",
    ///     "USDC",
    ///     "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
    ///     0, // now_unix_ms = 0 ⟹ nothing is expired
    /// );
    /// assert!(!opt_in); // empty store
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Note on use
    ///
    /// This method checks only whether an HMAC blob is present (non-`None`) but
    /// does NOT verify the blob cryptographically against the attestation key.
    /// Call sites that have access to the attestation key MUST use
    /// [`Self::verify_attested_trustline_clawback_opt_in`] instead to prevent a
    /// forged-blob attack: any writer of the profile store file could set an
    /// arbitrary blob and pass this check.
    ///
    /// This method is retained for the unit-test layer (which does not have the
    /// keyring key in scope).  All production gate checks MUST go through
    /// [`Self::verify_attested_trustline_clawback_opt_in`].
    #[must_use]
    pub fn has_attested_trustline_clawback_opt_in(
        &self,
        network: &str,
        code: &str,
        issuer: &str,
        now_unix_ms: u64,
    ) -> bool {
        self.entries.iter().any(|e| {
            // Must not be expired.
            if e.is_expired(now_unix_ms) {
                return false;
            }
            // Must be attested (HMAC blob set by `approve --id <nonce> --profile <name>`).
            if e.attestation_blob_b64.is_none() {
                return false;
            }
            // Must be a TrustlineClawbackOptIn for the exact (network, code, issuer).
            matches!(
                &e.kind,
                ApprovalKind::TrustlineClawbackOptIn {
                    network: n,
                    code: c,
                    issuer: iss,
                } if n == network && c == code && iss == issuer
            )
        })
    }

    /// Returns `true` when the store contains at least one non-expired
    /// `TrustlineClawbackOptIn` entry for `(network, code, issuer)` whose
    /// HMAC-SHA256 attestation blob cryptographically verifies against `key`.
    ///
    /// This is the **production gate check**.  Unlike
    /// [`Self::has_attested_trustline_clawback_opt_in`], this method:
    ///
    /// 1. Decodes the stored `attestation_blob_b64` from URL-safe base64 no-pad.
    /// 2. Recomputes `compute_trustline_clawback_opt_in_digest(network, code, issuer)`.
    /// 3. Calls `verify_attestation(key, binding, nonce, &digest, process_uid,
    ///    &scope, &blob)` under the layout the entry stores (constant-time
    ///    HMAC-SHA256 comparison).
    ///
    /// A missing blob, a blob with a wrong length, or a blob that does not match
    /// the HMAC all return `false` — the gate stays closed.  Callers that cannot
    /// load the attestation key MUST fail-closed (return `false`) rather than
    /// falling back to the presence-only check.
    ///
    /// A mainnet binding, a mainnet `network`, or a version 5 or 6 passkey
    /// record always returns `false`. Protected opt-in is verified only by
    /// [`Self::verify_mainnet_trustline_clawback_opt_in`], which requires the
    /// signed presence proof.
    ///
    /// # Key discipline
    ///
    /// The caller wraps the key in `zeroize::Zeroizing<[u8; 32]>` and passes
    /// `&*key` here.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::approval::store::PendingApprovalStore;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// let key = [0x42u8; 32];
    /// let store = PendingApprovalStore::open(std::path::PathBuf::from("/tmp/t/d.toml"))?;
    /// let verified = store.verify_attested_trustline_clawback_opt_in(
    ///     &key, &stellar_agent_core::approval::AttestationBinding::new("default", "stellar:testnet"),
    ///     "stellar:testnet",
    ///     "USDC",
    ///     "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
    ///     0, // now_unix_ms = 0 ⟹ nothing is expired
    /// );
    /// assert!(!verified); // empty store
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn verify_attested_trustline_clawback_opt_in(
        &self,
        key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
        network: &str,
        code: &str,
        issuer: &str,
        now_unix_ms: u64,
    ) -> bool {
        use super::attestation::{compute_trustline_clawback_opt_in_digest, verify_attestation};

        if binding.chain_id == super::presence::MAINNET_CHAIN_ID
            || network == super::presence::MAINNET_CHAIN_ID
            || network == crate::profile::caip2::MAINNET_PASSPHRASE
        {
            return false;
        }
        let digest = compute_trustline_clawback_opt_in_digest(network, code, issuer);

        self.entries.iter().any(|e| {
            // Must not be expired.
            if e.is_expired(now_unix_ms) {
                return false;
            }
            // Must be a TrustlineClawbackOptIn for the exact (network, code, issuer).
            let matches_kind = matches!(
                &e.kind,
                ApprovalKind::TrustlineClawbackOptIn {
                    network: n,
                    code: c,
                    issuer: iss,
                } if n == network && c == code && iss == issuer
            );
            if !matches_kind {
                return false;
            }
            // Must have an attestation blob.
            let blob_b64 = match &e.attestation_blob_b64 {
                Some(b) => b,
                None => return false,
            };
            // Decode base64 → 32-byte array.
            let blob_bytes = match URL_SAFE_NO_PAD.decode(blob_b64) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let blob_arr: [u8; 32] = match blob_bytes.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            // HMAC-SHA256 verify (constant-time).  A forged or wrong-key blob fails here.
            let Some(scope) = e.attestation_scope() else {
                return false;
            };
            if matches!(
                scope,
                super::AttestationScope::V5(..) | super::AttestationScope::V6(..)
            ) {
                return false;
            }
            verify_attestation(
                key,
                binding,
                &e.approval_nonce,
                &digest,
                &e.process_uid,
                &scope,
                &blob_arr,
            )
        })
    }

    /// Whether the store holds a live, passkey-consented
    /// `TrustlineClawbackOptIn` for `(binding.chain_id, code, issuer)`.
    ///
    /// The current owner-signed policy of `binding.profile_name` must be
    /// `policy`, with matching protected requirements and actual chain.
    /// A matching entry counts only with a version 5 attestation
    /// that verifies under `key` and a presence receipt that names `policy`
    /// and whose assertion verifies again under the credential key `policy`
    /// signs. The opt-in keeps its own lifetime; every trustline transaction
    /// still needs its own consent.
    ///
    /// # Errors
    ///
    /// `approval.binding_mismatch` for an unsupported binding chain.
    /// `approval.presence_policy_unavailable` when the current policy cannot
    /// be loaded or differs from `policy`; an unavailable authority is never
    /// read as an opt-in.
    pub fn verify_mainnet_trustline_clawback_opt_in(
        &self,
        key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
        code: &str,
        issuer: &str,
        policy: &crate::mainnet::verified_policy::VerifiedPolicy,
        now_ms: u64,
    ) -> Result<bool, crate::error::WalletError> {
        self.opt_in_under(key, binding, code, issuer, policy, now_ms, None)
    }

    /// [`Self::verify_mainnet_trustline_clawback_opt_in`] for a caller that
    /// holds `admission`: the current policy is read through its guard.
    ///
    /// # Errors
    ///
    /// As [`Self::verify_mainnet_trustline_clawback_opt_in`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the opt-in inputs and the admission the read runs under"
    )]
    pub fn verify_mainnet_trustline_clawback_opt_in_admitted(
        &self,
        key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
        code: &str,
        issuer: &str,
        policy: &crate::mainnet::verified_policy::VerifiedPolicy,
        now_ms: u64,
        admission: &super::presence_policy::PolicyAdmission,
    ) -> Result<bool, crate::error::WalletError> {
        self.opt_in_under(key, binding, code, issuer, policy, now_ms, Some(admission))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the opt-in inputs and the admission the read runs under"
    )]
    fn opt_in_under(
        &self,
        key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
        code: &str,
        issuer: &str,
        policy: &crate::mainnet::verified_policy::VerifiedPolicy,
        now_ms: u64,
        admission: Option<&super::presence_policy::PolicyAdmission>,
    ) -> Result<bool, crate::error::WalletError> {
        use super::attestation::{
            AttestationScope, compute_trustline_clawback_opt_in_digest, verify_attestation,
        };

        super::presence_policy::require_policy_scope(policy, binding)?;
        let authority =
            super::presence_policy::MainnetApprovalAuthority::for_profile(binding.profile_name)?;
        let current = match admission {
            Some(admission) => authority.load_admitted(admission)?,
            None => authority.load_current_compare_only()?,
        };
        if current.profile().chain_id.caip2_str() != binding.chain_id || !current.is(policy) {
            return Err(crate::error::WalletError::Approval(
                crate::error::ApprovalFailure::PresencePolicyUnavailable,
            ));
        }
        let digest = compute_trustline_clawback_opt_in_digest(binding.chain_id, code, issuer);
        Ok(self.entries.iter().any(|e| {
            if e.is_expired(now_ms) {
                return false;
            }
            let matches_kind = matches!(
                &e.kind,
                ApprovalKind::TrustlineClawbackOptIn {
                    network: n,
                    code: c,
                    issuer: iss,
                } if n == binding.chain_id && c == code && iss == issuer
            );
            if !matches_kind {
                return false;
            }
            let Some(blob) = e
                .attestation_blob_b64
                .as_deref()
                .and_then(|blob| URL_SAFE_NO_PAD.decode(blob).ok())
                .and_then(|blob| <[u8; 32]>::try_from(blob).ok())
            else {
                return false;
            };
            let Some(scope @ AttestationScope::V5(_, _, receipt)) = e.attestation_scope() else {
                return false;
            };
            verify_attestation(
                key,
                binding,
                &e.approval_nonce,
                &digest,
                &e.process_uid,
                &scope,
                &blob,
            ) && super::presence::verify_receipt(e, receipt, binding, policy, now_ms).is_ok()
        }))
    }

    /// Records a protected consent in one store replacement. It stores the
    /// blob under the version the subject kind selects, 5 or 6, with the
    /// mainnet passkey approver and the presence receipt the blob binds, and
    /// with `publication`, the sink handoff of a strict consent.
    ///
    /// Only the protected attester calls it, after verifying the assertion and
    /// rechecking the locked entry and the current policy. Expiry and an
    /// existing attestation refuse before anything changes.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] for an approver that is not a well-formed
    ///   mainnet passkey approver, a receipt that is not well formed, or a
    ///   receipt whose assertion names another credential.
    /// - [`ApprovalError::NotFound`], [`ApprovalError::Expired`],
    ///   [`ApprovalError::AlreadyAttested`].
    /// - [`ApprovalError::WrongKind`] for a kind without a protected consent
    ///   path.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    pub(crate) fn record_mainnet_attestation_at(
        &mut self,
        approval_nonce: &str,
        attestation_blob: [u8; 32],
        approver: AttestedApprover,
        receipt: MainnetPresenceReceipt,
        publication: Option<super::publication::ConsentPublicationV1>,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        self.check_payment_recovery_at(approval_nonce, now_ms)?;
        self.refuse_destination(approval_nonce)?;
        let AttestedApprover::MainnetPasskey {
            credential_id_b64url,
        } = &approver
        else {
            return Err(ApprovalError::Invalid {
                reason: "a mainnet consent is recorded only with a mainnet passkey approver"
                    .to_owned(),
            });
        };
        if !approver.is_well_formed()
            || !receipt.is_well_formed()
            || receipt.credential_id_b64url() != *credential_id_b64url
        {
            return Err(ApprovalError::Invalid {
                reason: "the presence receipt does not match its approver".to_owned(),
            });
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == approval_nonce)
            .ok_or(ApprovalError::NotFound)?;
        if entry.is_expired(now_ms) {
            return Err(ApprovalError::Expired);
        }
        if matches!(entry.kind, ApprovalKind::Consumed { .. })
            || !entry.kind.admits_mainnet_presence()
        {
            return Err(ApprovalError::WrongKind {
                expected: "PaymentSimulated, ClaimSimulated, TrustlineSimulated, X402Payment, or \
                           TrustlineClawbackOptIn",
                actual: entry.kind.kind_name(),
            });
        }
        if entry.attestation_blob_b64.is_some() {
            return Err(ApprovalError::AlreadyAttested);
        }
        entry.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode(attestation_blob));
        entry.attestation_version =
            super::attestation::mainnet_attestation_version(entry.subject_kind);
        entry.attested_approver = Some(approver);
        entry.mainnet_presence = Some(receipt);
        entry.consent_publication = publication;
        self.persist()
    }

    /// Removes expired payloads; consumed tombstones require durable evidence.
    ///
    /// Returns the count of removed entries.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Io`] if the system clock is unavailable.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    pub fn gc_expired(&mut self, now_unix_ms: u64) -> Result<usize, ApprovalError> {
        let recovery_changed = self.prune_recovery(now_unix_ms);
        let before = self.entries.len();
        self.prune_protected_payloads(now_unix_ms, false);
        let removed = before - self.entries.len();
        if removed > 0 || recovery_changed {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Removes expired payloads and consumed tombstones, persisting once when
    /// it removes one. Every consumed tombstone requires durable evidence.
    ///
    /// Returns the count of removed entries; an expired tombstone counts
    /// once. Live pending, attested and rejected entries keep their bytes.
    /// Consumed tombstones without evidence remain even after expiry.
    /// Receipts and caller-verified protected records keep replay protection
    /// outside the removable payload.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    pub fn gc_expired_and_consumed(&mut self, now_unix_ms: u64) -> Result<usize, ApprovalError> {
        let recovery_changed = self.prune_recovery(now_unix_ms);
        let before = self.entries.len();
        self.prune_protected_payloads(now_unix_ms, true);
        let removed = before - self.entries.len();
        if removed > 0 || recovery_changed {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Supplies independently verified consumption evidence for collection.
    ///
    /// The predicate must establish durable consumption outside this file,
    /// using the protected spent record or payment authorization state. A payload
    /// tombstone alone is insufficient. Only an already consumed row qualifies.
    /// Evidence binds its exact snapshot for this locked session and ends on
    /// removal, collection or replacement. The inbox trusts the caller's predicate.
    pub fn allow_collection_with(&mut self, mut evidence: impl FnMut(&PendingApproval) -> bool) {
        self.collection_evidence.extend(
            self.entries
                .iter()
                .filter(|entry| {
                    matches!(entry.kind, ApprovalKind::Consumed { .. }) && evidence(entry)
                })
                .filter_map(|entry| {
                    toml::to_string(entry)
                        .ok()
                        .map(|snapshot| (entry.approval_nonce.clone(), snapshot))
                }),
        );
    }

    fn collection_evidence(&self) -> std::collections::BTreeSet<String> {
        let mut evidence = self
            .entries
            .iter()
            .filter(|entry| {
                self.collection_evidence
                    .get(&entry.approval_nonce)
                    .is_some_and(|snapshot| toml::to_string(entry).ok().as_ref() == Some(snapshot))
            })
            .map(|entry| entry.approval_nonce.clone())
            .collect::<std::collections::BTreeSet<_>>();
        if let Some(profile) = self.path.file_stem().and_then(|name| name.to_str())
            && let Some(root) = self.path.parent().and_then(std::path::Path::parent)
            && let Ok(receipts) = crate::profile::receipt::read_map(
                &root.join("receipts").join(format!("{profile}.json")),
            )
        {
            evidence.extend(
                receipts
                    .into_values()
                    .filter(|receipt| receipt.submitted && receipt.approval_consumed)
                    .filter_map(|receipt| receipt.approval_nonce),
            );
        }
        evidence
    }

    fn prune_protected_payloads(&mut self, now: u64, include_consumed: bool) {
        let evidence = self.collection_evidence();
        self.prune_payloads_with_evidence(now, include_consumed, &evidence);
    }

    fn prune_payloads_with_evidence(
        &mut self,
        now: u64,
        include_consumed: bool,
        evidence: &std::collections::BTreeSet<String>,
    ) {
        self.entries.retain(|entry| {
            let collect = Self::collection_eligible(entry, now, include_consumed, evidence);
            if collect {
                self.collection_evidence.remove(&entry.approval_nonce);
            }
            !collect
        });
    }

    fn collection_eligible(
        entry: &PendingApproval,
        now: u64,
        include_consumed: bool,
        evidence: &std::collections::BTreeSet<String>,
    ) -> bool {
        if matches!(entry.kind, ApprovalKind::Consumed { .. }) {
            (entry.is_expired(now) || include_consumed) && evidence.contains(&entry.approval_nonce)
        } else {
            entry.is_expired(now)
        }
    }

    /// Records the HMAC-SHA256 attestation blob for a `TrustlineClawbackOptIn`
    /// entry, confirming that the wallet owner has acknowledged the clawback risk
    /// for this `(network, code, issuer)` triple.
    ///
    /// The 32-byte `attestation_blob` is encoded as URL-safe base64 no-pad and
    /// stored in `attestation_blob_b64`.  After this call the entry will be
    /// recognised by [`Self::has_attested_trustline_clawback_opt_in`].
    ///
    /// Called by `stellar-agent approve --id <nonce> --profile <name>` when the pending entry is
    /// of kind `TrustlineClawbackOptIn`.  The caller computes the attestation
    /// blob via [`super::attestation::compute_attestation_v4`] using the stored
    /// `approval_nonce`, the SHA-256 commitment of `(network, code, issuer)`,
    /// the current `process_uid` and `approver`, with the same key discipline
    /// as `record_attestation` for `PaymentSimulated` entries.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if `approver` is a remote approver whose
    ///   credential ID is not canonical base64url, or a mainnet passkey
    ///   approver, which only the protected attester records.
    /// - [`ApprovalError::NotFound`] if no entry with `approval_nonce` exists.
    /// - [`ApprovalError::Expired`] if the entry's TTL has elapsed.
    /// - [`ApprovalError::AlreadyAttested`] if `attestation_blob_b64` is already set.
    /// - [`ApprovalError::WrongKind`] if the entry is not `TrustlineClawbackOptIn`.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::approval::AttestedApprover;
    /// use stellar_agent_core::approval::store::{PendingApprovalStore, PendingApproval, DEFAULT_TTL_MS};
    /// use stellar_agent_core::approval::user_id::process_uid_for_attestation;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::error::ApprovalError> {
    /// let uid = process_uid_for_attestation()?;
    /// let now_ms = 1_700_000_000_000_u64; // caller-supplied current time
    /// let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
    ///     "stellar:testnet".to_owned(),
    ///     "USDC".to_owned(),
    ///     "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
    ///     uid,
    ///     DEFAULT_TTL_MS,
    /// )?;
    /// let nonce = entry.approval_nonce.clone();
    /// let mut store = PendingApprovalStore::open(std::path::PathBuf::from("/tmp/t/default.toml"))?;
    /// store.insert(entry, now_ms)?;
    /// store.record_trustline_clawback_opt_in_attestation(&nonce, [0x42u8; 32], AttestedApprover::Local)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn record_trustline_clawback_opt_in_attestation(
        &mut self,
        approval_nonce: &str,
        attestation_blob: [u8; 32],
        approver: AttestedApprover,
    ) -> Result<(), ApprovalError> {
        let now_ms = approval_now_unix_ms()?;
        self.record_trustline_clawback_opt_in_attestation_at(
            approval_nonce,
            attestation_blob,
            approver,
            now_ms,
        )
    }

    /// [`Self::record_trustline_clawback_opt_in_attestation`] with the expiry
    /// checked against `now_ms`.
    pub(crate) fn record_trustline_clawback_opt_in_attestation_at(
        &mut self,
        approval_nonce: &str,
        attestation_blob: [u8; 32],
        approver: AttestedApprover,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        refuse_version_4_approver(&approver)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == approval_nonce)
            .ok_or(ApprovalError::NotFound)?;

        if entry.is_expired(now_ms) {
            return Err(ApprovalError::Expired);
        }

        // Kind check: this method is TrustlineClawbackOptIn-only.
        if !matches!(entry.kind, ApprovalKind::TrustlineClawbackOptIn { .. }) {
            return Err(ApprovalError::WrongKind {
                expected: "TrustlineClawbackOptIn",
                actual: entry.kind.kind_name(),
            });
        }

        if entry.attestation_blob_b64.is_some() {
            return Err(ApprovalError::AlreadyAttested);
        }

        // The blob, its layout and the approver it authenticates are written
        // in one store replacement.
        entry.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode(attestation_blob));
        entry.attestation_version = super::attestation::PENDING_ATTESTATION_VERSION;
        entry.attested_approver = Some(approver);
        self.persist()
    }

    /// Records the HMAC-SHA256 attestation blob for a `RuleProposalSimulated`
    /// entry (Package D, GH issue #8), confirming the operator has attested
    /// the resolved rule at `proposal_sha256`.
    ///
    /// The 32-byte `attestation_blob` is encoded as URL-safe base64 no-pad
    /// and stored in `attestation_blob_b64`. Shares the `PaymentSimulated` /
    /// `ClaimSimulated` envelope-hash HMAC discipline, binding
    /// `proposal_sha256` instead of an envelope hash.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if `approver` is a remote approver whose
    ///   credential ID is not canonical base64url, or a mainnet passkey
    ///   approver, which only the protected attester records.
    /// - [`ApprovalError::NotFound`] if no entry with `approval_nonce` exists.
    /// - [`ApprovalError::Expired`] if the entry's TTL has elapsed.
    /// - [`ApprovalError::AlreadyAttested`] if `attestation_blob_b64` is already set.
    /// - [`ApprovalError::WrongKind`] if the entry is not `RuleProposalSimulated`.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    pub fn record_rule_proposal_attestation(
        &mut self,
        approval_nonce: &str,
        attestation_blob: [u8; 32],
        approver: AttestedApprover,
    ) -> Result<(), ApprovalError> {
        let now_ms = approval_now_unix_ms()?;
        self.record_rule_proposal_attestation_at(approval_nonce, attestation_blob, approver, now_ms)
    }

    /// [`Self::record_rule_proposal_attestation`] with the expiry checked
    /// against `now_ms`.
    pub(crate) fn record_rule_proposal_attestation_at(
        &mut self,
        approval_nonce: &str,
        attestation_blob: [u8; 32],
        approver: AttestedApprover,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        refuse_version_4_approver(&approver)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == approval_nonce)
            .ok_or(ApprovalError::NotFound)?;

        if entry.is_expired(now_ms) {
            return Err(ApprovalError::Expired);
        }

        // Kind check: this method is RuleProposalSimulated-only.
        if !matches!(entry.kind, ApprovalKind::RuleProposalSimulated { .. }) {
            return Err(ApprovalError::WrongKind {
                expected: "RuleProposalSimulated",
                actual: entry.kind.kind_name(),
            });
        }

        if entry.attestation_blob_b64.is_some() {
            return Err(ApprovalError::AlreadyAttested);
        }

        // The blob, its layout and the approver it authenticates are written
        // in one store replacement.
        entry.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode(attestation_blob));
        entry.attestation_version = super::attestation::PENDING_ATTESTATION_VERSION;
        entry.attested_approver = Some(approver);
        self.persist()
    }

    /// Verifies a live rule proposal against its recomputed digest and attestation.
    ///
    /// The attestation binds the approving and verifying profiles' chain ids.
    /// This gate compares the stored chain id with the binding.
    /// The commit also compares the stored chain with the presented `args.chain_id`.
    /// The caller recomputes the proposal digest from the stored definition.
    ///
    /// # Errors
    ///
    /// A live rejection returns [`RuleProposalGateError::Rejected`].
    /// Missing, expired, wrong-kind, inconsistent, digest, binding and HMAC failures return
    /// [`RuleProposalGateError::Refused`].
    pub fn verify_rule_proposal_gate(
        &self,
        approval_nonce: &str,
        recomputed_proposal_sha256: &[u8; 32],
        attestation_key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
        attestation_blob: &[u8; 32],
        now_unix_ms: u64,
    ) -> Result<(), RuleProposalGateError> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.approval_nonce == approval_nonce)
            .ok_or(RuleProposalGateError::Refused)?;

        entry.verify_rule_proposal_gate(
            recomputed_proposal_sha256,
            attestation_key,
            binding,
            attestation_blob,
            now_unix_ms,
        )
    }
}

impl PendingApproval {
    /// Verifies this rule proposal's lifetime, terms, digest, binding and proof.
    /// A snapshot can be checked without holding the pending-store lock.
    /// A consuming caller must revalidate the current entry under its locks.
    ///
    /// # Errors
    ///
    /// A live rejection returns [`RuleProposalGateError::Rejected`].
    /// Expired, wrong-kind, inconsistent, digest, binding and HMAC failures return
    /// [`RuleProposalGateError::Refused`].
    pub fn verify_rule_proposal_gate(
        &self,
        recomputed_proposal_sha256: &[u8; 32],
        attestation_key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
        attestation_blob: &[u8; 32],
        now_unix_ms: u64,
    ) -> Result<(), RuleProposalGateError> {
        let entry = self;
        let approval_nonce = &self.approval_nonce;
        if entry.is_expired(now_unix_ms) {
            return Err(RuleProposalGateError::Refused);
        }

        if matches!(entry.kind, ApprovalKind::Rejected { .. }) {
            return Err(RuleProposalGateError::Rejected);
        }

        super::verify_rule_proposal_entry_terms(&entry.kind)
            .map_err(|_| RuleProposalGateError::Refused)?;

        let ApprovalKind::RuleProposalSimulated {
            proposal_sha256,
            chain_id,
            ..
        } = &entry.kind
        else {
            return Err(RuleProposalGateError::Refused);
        };

        if chain_id != binding.chain_id || proposal_sha256 != recomputed_proposal_sha256 {
            return Err(RuleProposalGateError::Refused);
        }

        let scope = entry
            .attestation_scope()
            .ok_or(RuleProposalGateError::Refused)?;
        if !super::attestation::verify_attestation(
            attestation_key,
            binding,
            approval_nonce,
            proposal_sha256,
            &entry.process_uid,
            &scope,
            attestation_blob,
        ) {
            return Err(RuleProposalGateError::Refused);
        }

        Ok(())
    }
}

impl PendingApprovalStore {
    // ── Private helpers ──────────────────────────────────────────────────────

    /// Persists the in-memory entries to disk via atomic temp-file rename.
    ///
    /// Creates a `NamedTempFile` in the same parent directory, writes TOML,
    /// persists (renames) to the store path, then fsyncs the file and (on
    /// Unix only) the parent directory.  File mode is `0o600` on Unix.
    fn persist(&self) -> Result<(), ApprovalError> {
        #[cfg(test)]
        tests::count_persist();
        let parent = self.path.parent().ok_or_else(|| {
            ApprovalError::from_io_detail(
                io::ErrorKind::InvalidInput,
                "approval store path has no parent directory",
            )
        })?;

        let sf = StoreFile {
            pending: self.entries.clone(),
            payment_recovery: self.payment_recovery.clone(),
        };
        let content = toml::to_string_pretty(&sf).map_err(|e| ApprovalError::Toml {
            detail: e.to_string(),
        })?;

        // Create temp file in the same directory for atomic rename.
        #[cfg(any(test, feature = "test-helpers"))]
        let mut tmp = persist_test_seam::run_call(
            &self.path,
            persist_test_seam::PersistCall::CreateTemp,
            || tempfile::NamedTempFile::new_in(parent),
        )
        .map_err(ApprovalError::from_io)?;
        #[cfg(not(any(test, feature = "test-helpers")))]
        let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(ApprovalError::from_io)?;

        // Set permissions 0o600 before writing on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(ApprovalError::from_io)?;
        }

        std::io::Write::write_all(&mut tmp, content.as_bytes()).map_err(ApprovalError::from_io)?;
        tmp.as_file().sync_data().map_err(ApprovalError::from_io)?;
        #[cfg(any(test, feature = "test-helpers"))]
        persist_test_seam::run(&self.path, persist_test_seam::Step::TemporarySynced);

        // Atomic rename.
        #[cfg(any(test, feature = "test-helpers"))]
        let final_path =
            persist_test_seam::run_call(&self.path, persist_test_seam::PersistCall::Rename, || {
                tmp.persist(&self.path).map_err(|e| e.error)
            })
            .map_err(ApprovalError::from_io)?;
        #[cfg(not(any(test, feature = "test-helpers")))]
        let final_path = tmp
            .persist(&self.path)
            .map_err(|e| ApprovalError::from_io(e.error))?;
        #[cfg(any(test, feature = "test-helpers"))]
        persist_test_seam::run(&self.path, persist_test_seam::Step::Renamed);

        // fsync the final file handle.
        final_path.sync_data().map_err(ApprovalError::from_io)?;
        #[cfg(any(test, feature = "test-helpers"))]
        persist_test_seam::run(&self.path, persist_test_seam::Step::FileSynced);

        // fsync parent directory to commit the directory entry change. Opening
        // a directory path via `std::fs::File::open` requires
        // `FILE_FLAG_BACKUP_SEMANTICS` on Windows (which the stable API does
        // not set) and fails with `ERROR_ACCESS_DENIED`; POSIX has no such
        // restriction. Skip on non-Unix — NTFS journals directory-entry
        // metadata itself, so a crash immediately after `persist` above still
        // leaves the store re-openable; the pending entries this store holds
        // are re-derivable by re-running the approval flow, so losing the
        // last write to a crash is recoverable, not silently corrupting.
        #[cfg(unix)]
        {
            #[cfg(any(test, feature = "test-helpers"))]
            let parent_file = persist_test_seam::run_call(
                &self.path,
                persist_test_seam::PersistCall::OpenParentDir,
                || fs::File::open(parent),
            )
            .map_err(ApprovalError::from_io)?;
            #[cfg(not(any(test, feature = "test-helpers")))]
            let parent_file = fs::File::open(parent).map_err(ApprovalError::from_io)?;
            parent_file.sync_data().map_err(ApprovalError::from_io)?;
        }
        #[cfg(all(not(unix), any(test, feature = "test-helpers")))]
        persist_test_seam::run_call(
            &self.path,
            persist_test_seam::PersistCall::OpenParentDir,
            || Ok(()),
        )
        .map_err(ApprovalError::from_io)?;
        #[cfg(any(test, feature = "test-helpers"))]
        persist_test_seam::run(&self.path, persist_test_seam::Step::DirectorySynced);

        Ok(())
    }
}

/// File persistence boundaries for process-exit and fault-injection tests of approval and receipt callers.
#[cfg(any(test, feature = "test-helpers"))]
pub mod persist_test_seam {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    /// The completed persistence step at which a test observes a file.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Step {
        /// The temporary file is synced, before replacement of the old file.
        TemporarySynced,
        /// The new file has replaced the old file.
        Renamed,
        /// The renamed file has been synced through its final handle.
        FileSynced,
        /// The containing directory has been synced.
        DirectorySynced,
    }

    /// The filesystem call in [`PendingApprovalStore`](super::PendingApprovalStore)
    /// persistence whose result a test fault replaces.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PersistCall {
        /// Creating the temporary file in the parent directory.
        CreateTemp,
        /// Atomically renaming the temporary file over the target.
        Rename,
        /// Opening the parent directory after syncing the renamed file.
        OpenParentDir,
    }

    type Hook = Box<dyn FnOnce() + Send>;
    static HOOKS: Mutex<Vec<(PathBuf, Step, Hook)>> = Mutex::new(Vec::new());
    static CALL_FAULTS: Mutex<Vec<(PathBuf, PersistCall, io::ErrorKind)>> = Mutex::new(Vec::new());
    static REOPEN_PARENT_FAULTS: Mutex<Vec<(PathBuf, io::ErrorKind)>> = Mutex::new(Vec::new());

    /// Calls `hook` once when the named file reaches `step`, inside its writer lock.
    /// The callback must not acquire the same file's writer lock.
    pub fn on_step(path: &Path, step: Step, hook: impl FnOnce() + Send + 'static) {
        if let Ok(mut hooks) = HOOKS.lock() {
            hooks.push((path.to_path_buf(), step, Box::new(hook)));
        }
    }

    /// Fails the next `call` while persisting `path` with an [`io::Error`] of `kind`.
    pub fn fail_call(path: &Path, call: PersistCall, kind: io::ErrorKind) {
        if let Ok(mut faults) = CALL_FAULTS.lock() {
            faults.push((path.to_path_buf(), call, kind));
        }
    }

    /// Fails the next parent-directory metadata check during reopen for `path` with `kind`.
    pub fn fail_reopen_parent(path: &Path, kind: io::ErrorKind) {
        if let Ok(mut faults) = REOPEN_PARENT_FAULTS.lock() {
            faults.push((path.to_path_buf(), kind));
        }
    }

    /// Runs `metadata` for `path`'s parent directory, or returns an armed test fault.
    ///
    /// # Errors
    ///
    /// Returns the armed [`io::Error`] or the error from `metadata`.
    pub fn reopen_parent_metadata<T>(
        path: &Path,
        metadata: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let fault = REOPEN_PARENT_FAULTS.lock().ok().and_then(|mut faults| {
            let index = faults.iter().position(|(p, _)| p == path)?;
            Some(faults.swap_remove(index).1)
        });
        match fault {
            Some(kind) => Err(io::Error::new(
                kind,
                "test fault: approval parent directory unavailable",
            )),
            None => metadata(),
        }
    }

    pub(crate) fn run(path: &Path, step: Step) {
        let hook = HOOKS.lock().ok().and_then(|mut hooks| {
            let index = hooks.iter().position(|(p, s, _)| p == path && *s == step)?;
            Some(hooks.swap_remove(index).2)
        });
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(crate) fn run_call<T>(
        path: &Path,
        call: PersistCall,
        op: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let fault = CALL_FAULTS.lock().ok().and_then(|mut faults| {
            let index = faults
                .iter()
                .position(|(p, c, _)| p == path && *c == call)?;
            Some(faults.swap_remove(index).2)
        });
        match fault {
            Some(kind) => Err(io::Error::new(kind, "test fault: approval persist failed")),
            None => op(),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// LockHandle
// ─────────────────────────────────────────────────────────────────────────────

/// Holds an exclusive advisory lock on the sidecar `.lock` file.
///
/// Lock is acquired via [`std::fs::File::try_lock`] (stable Rust 1.89).
/// Explicitly unlocked when the `LockHandle` drops.
pub(super) struct LockHandle {
    /// The guard explicitly releases the lock on drop.
    _file: HeldFileLock,
}

impl LockHandle {
    /// Acquires an exclusive advisory lock on `lock_path`.
    ///
    /// Creates the file if absent (mode `0o600` on Unix).
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::WriterLocked`] if the lock is held by another OFD.
    /// - [`ApprovalError::Io`] on open or lock failure.
    pub(super) fn acquire(lock_path: &Path) -> Result<Self, ApprovalError> {
        let file = open_or_create_0600(lock_path).map_err(ApprovalError::from_io)?;
        match HeldFileLock::try_lock(file) {
            Ok(file) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(ApprovalError::WriterLocked),
            Err(std::fs::TryLockError::Error(e)) => Err(ApprovalError::from_io(e)),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Path helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Returns the sidecar `.lock` path for a store file.
///
/// `default.toml` → `default.toml.lock`.
pub(super) fn lock_path(store_path: &Path) -> PathBuf {
    let name = store_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("approval.toml");
    store_path
        .parent()
        .map(|p| p.join(format!("{name}.lock")))
        .unwrap_or_else(|| PathBuf::from(format!("{name}.lock")))
}

// ─────────────────────────────────────────────────────────────────────────────
// Platform-specific file open
// ─────────────────────────────────────────────────────────────────────────────

/// Opens (or creates) a file with mode `0o600` on Unix; default mode otherwise.
fn open_or_create_0600(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Time helper
// ─────────────────────────────────────────────────────────────────────────────

/// Returns the current Unix time in milliseconds.
fn approval_now_unix_ms() -> Result<u64, ApprovalError> {
    crate::timefmt::now_unix_ms().map_err(|e| {
        ApprovalError::from_io_detail(io::ErrorKind::Other, format!("system clock error: {e}"))
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::too_many_lines,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::approval::ApprovalSummaryView;
    use tempfile::TempDir;

    #[test]
    fn muxed_destinations_keep_their_full_terms() {
        use stellar_agent_test_support::xdr_fixtures::{
            destination_transfer, muxed_contract_address,
        };
        for destination in [
            muxed_contract_address(),
            stellar_xdr::ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                id: 7,
                ed25519: stellar_xdr::Uint256([1; 32]),
            }),
        ] {
            let terms = super::x402_transfer_terms(&destination_transfer(destination.clone()));
            assert_eq!(
                terms.map(|terms| terms.payee),
                Some(destination.to_string())
            );
        }
    }

    thread_local! {
        /// The persists the stores on this thread have performed.
        static PERSISTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Counts one persist on this thread.
    pub(super) fn count_persist() {
        PERSISTS.set(PERSISTS.get() + 1);
    }

    /// Runs `run` and returns its value with the persists it performed on
    /// this thread.
    fn persists_during<T>(run: impl FnOnce() -> T) -> (T, usize) {
        let before = PERSISTS.get();
        let value = run();
        (value, PERSISTS.get() - before)
    }

    /// A fixed "current time" used in tests that call `insert`.
    ///
    /// All test entries are constructed with `DEFAULT_TTL_MS` (24 h) or a
    /// deliberately short TTL.  Using `now = 1` ms ensures that entries built
    /// with `DEFAULT_TTL_MS` are never accidentally pruned by the insert-time
    /// expiry sweep.  Tests that intentionally verify expiry behaviour set
    /// their own `now` values.
    const TEST_NOW_MS: u64 = 1;

    // ── Helpers ──────────────────────────────────────────────────────────────

    /// Checksum-valid G-strkey of the all-zero key.
    const VALID_SUMMARY_TO: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

    /// A G-shaped strkey with an invalid checksum. MPP terms and rule signers
    /// check only the shape, and the inbox vector records this text.
    const SHAPED_G: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn make_payment_entry(ttl_ms: u64) -> PendingApproval {
        #[allow(deprecated)]
        PendingApproval::new_unattested(
            "b64xdr".to_owned(),
            b"fake-xdr",
            VALID_SUMMARY_TO.to_owned(),
            10_000_000,
            "XLM".to_owned(),
            None,
            100,
            12345,
            "1000".to_owned(),
            ttl_ms,
        )
        .unwrap()
    }

    fn make_passkey_entry(ttl_ms: u64) -> PendingApproval {
        PendingApproval::new_passkey_pending(
            [0x01u8; 32],
            vec![0xABu8; 32],
            "CAAAA...BBBBB".to_owned(),
            vec![1, 2],
            [0x02u8; 32],
            "localhost".to_owned(),
            "1000".to_owned(),
            ttl_ms,
        )
        .unwrap()
    }

    fn make_assertion() -> AssertionInput {
        AssertionInput {
            credential_id: vec![0xABu8; 32],
            authenticator_data: vec![0xCDu8; 37],
            client_data_json: vec![0xEFu8; 50],
            signature_compact: vec![0x30u8; 64],
        }
    }

    fn open_store(dir: &TempDir) -> PendingApprovalStore {
        let path = dir.path().join("default.toml");
        PendingApprovalStore::open(path).unwrap()
    }

    // ── Open / empty ─────────────────────────────────────────────────────────

    #[test]
    fn open_parse_error_names_the_position_only() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let blob = "Q".repeat(43);
        fs::write(
            &path,
            format!("[[pending]]\napproval_nonce = \"test\"\nattestation_blob_b64 = \"{blob}"),
        )
        .unwrap();
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(matches!(err, ApprovalError::Toml { .. }));
        let rendered = err.to_string();
        assert!(
            rendered.contains("TOML parse error at line 3"),
            "{rendered}"
        );
        assert!(!rendered.contains(&blob), "{rendered}");
        assert!(!rendered.contains("attestation_blob_b64"), "{rendered}");
    }

    #[test]
    fn open_empty_store_succeeds() {
        let dir = TempDir::new().unwrap();
        let store = open_store(&dir);
        assert_eq!(store.entries.len(), 0);
    }

    #[test]
    fn open_creates_parent_directory() {
        let dir = TempDir::new().unwrap();
        let nested = dir.path().join("sub").join("default.toml");
        let _store = PendingApprovalStore::open(nested.clone()).unwrap();
        assert!(nested.parent().unwrap().exists());
    }

    // ── Insert + read-back ───────────────────────────────────────────────────

    #[test]
    fn insert_and_get_roundtrip() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        let found = store.get(&nonce).unwrap();
        assert_eq!(found.approval_nonce, nonce);
        assert!(found.attestation_blob_b64.is_none());
    }

    #[test]
    fn insert_persists_to_disk_and_reloads() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = make_payment_entry(DEFAULT_TTL_MS);
            let n = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            n
        }; // store dropped — lock released

        let store2 = PendingApprovalStore::open(path).unwrap();
        assert!(store2.get(&nonce).is_some());
    }

    /// The G account of the key `[9; 32]` and its M addresses with IDs zero
    /// and `u64::MAX`.
    fn payment_destinations() -> [String; 3] {
        use stellar_strkey::ed25519::{MuxedAccount, PublicKey};
        let key = [9; 32];
        [
            PublicKey(key).to_string().to_string(),
            MuxedAccount {
                ed25519: key,
                id: 0,
            }
            .to_string()
            .to_string(),
            MuxedAccount {
                ed25519: key,
                id: u64::MAX,
            }
            .to_string()
            .to_string(),
        ]
    }

    /// Destinations a classic payment cannot pay, and spellings that are not
    /// canonical.
    fn malformed_payment_destinations() -> Vec<String> {
        let [g, _, m_max] = payment_destinations();
        vec![
            stellar_strkey::Contract([9; 32]).to_string().to_string(),
            stellar_strkey::MuxedContract {
                contract_id: [9; 32],
                id: 7,
            }
            .to_string()
            .to_string(),
            format!("{}A", &g[..55]),
            format!("{}A", &m_max[..68]),
            m_max.to_lowercase(),
            format!("{g} "),
        ]
    }

    #[test]
    fn contract_pending_roundtrip_and_lifecycle() {
        use crate::approval::{IntentAsset, fixtures, verify_entry_terms};
        use crate::profile::caip2::Caip2;
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            for asset in [
                IntentAsset::Native,
                IntentAsset::Issued {
                    code: "USD".into(),
                    issuer: "GABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQHGPC".into(),
                },
            ] {
                let sample = fixtures::sac_payment_pending(chain, asset);
                let wire = toml::to_string(&sample).unwrap();
                let reopened: PendingApproval = toml::from_str(&wire).unwrap();
                assert_eq!(
                    toml::to_string(&reopened).unwrap(),
                    wire,
                    "native and issued context bytes"
                );
                crate::approval::attest::classic_entry_summary(&reopened.kind)
                    .unwrap()
                    .unwrap();
            }
        }
        let entry = fixtures::sac_payment_pending(Caip2::Testnet, IntentAsset::Native);
        let now = entry.created_at_unix_ms;
        let nonce = entry.approval_nonce.clone();
        let text = toml::to_string(&entry).unwrap();
        let reopened: PendingApproval = toml::from_str(&text).unwrap();
        assert_eq!(
            toml::to_string(&reopened).unwrap(),
            text,
            "context roundtrip"
        );
        verify_entry_terms(&reopened.kind).unwrap();
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64,
            sac_payment_context,
            ..
        } = &entry.kind
        else {
            unreachable!()
        };
        for (ttl, code) in [
            (0, "approval.expired"),
            (u64::MAX, "approval.record_failed"),
        ] {
            assert_eq!(
                PendingApproval::new_sac_payment_pending(
                    envelope_xdr_b64.clone(),
                    sac_payment_context.clone().unwrap(),
                    "1000".into(),
                    ttl
                )
                .unwrap_err()
                .code(),
                code,
                "ttl {ttl}"
            );
        }
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("contract.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store.insert(entry.clone(), now).unwrap();
        let legacy = fixtures::payment_pending(
            "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H",
            "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H",
            "XLM",
            1,
            None,
            100,
            1,
            "1000".into(),
            DEFAULT_TTL_MS,
        );
        let legacy_nonce = legacy.approval_nonce.clone();
        let legacy_text = toml::to_string(&legacy).unwrap();
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("sac_payment_context")
                .is_none(),
            "legacy JSON context omitted"
        );
        assert!(
            !legacy_text.contains("sac_payment_context"),
            "legacy context omitted"
        );
        store.insert(legacy.clone(), now).unwrap();
        assert!(
            matches!(
                store.insert(entry.clone(), now),
                Err(ApprovalError::DuplicateNonce { .. })
            ),
            "repeat insert"
        );
        drop(store);
        let original = std::fs::read_to_string(&path).unwrap();
        for case in ["destination", "missing context", "amount"] {
            let mut bad = entry.clone();
            if let ApprovalKind::PaymentSimulated {
                summary_to,
                summary_amount_stroops,
                sac_payment_context,
                ..
            } = &mut bad.kind
            {
                match case {
                    "destination" => *summary_to = format!("{}A", &summary_to[..55]),
                    "missing context" => *sac_payment_context = None,
                    _ => *summary_amount_stroops = 2,
                }
            }
            let wire = toml::to_string(&StoreFile {
                pending: vec![bad, legacy.clone()],
                payment_recovery: Vec::new(),
            })
            .unwrap();
            std::fs::write(&path, &wire).unwrap();
            let mut opened = PendingApprovalStore::open(path.clone()).unwrap();
            assert_eq!(opened.snapshot(now).len(), 2, "list {case}");
            assert_eq!(
                crate::approval::attest::classic_entry_summary(&opened.get(&nonce).unwrap().kind)
                    .unwrap()
                    .unwrap_err()
                    .code(),
                "approval.entry_inconsistent",
                "use {case}"
            );
            verify_entry_terms(&opened.get(&legacy_nonce).unwrap().kind).unwrap();
            assert_eq!(
                toml::to_string(opened.get(&legacy_nonce).unwrap()).unwrap(),
                legacy_text,
                "legacy bytes"
            );
            opened.reject(&nonce, now, 1).unwrap();
            assert!(matches!(
                opened.get(&nonce).unwrap().kind,
                ApprovalKind::Rejected { .. }
            ));
            drop(opened);
            let mut opened = PendingApprovalStore::open(path.clone()).unwrap();
            assert!(
                matches!(
                    opened.get(&nonce).unwrap().kind,
                    ApprovalKind::Rejected { .. }
                ),
                "rejected on restart"
            );
            opened
                .insert(
                    fixtures::sac_payment_pending(Caip2::Testnet, IntentAsset::Native),
                    now + 1,
                )
                .unwrap();
            assert!(opened.get(&nonce).is_none(), "collect expired rejection");
            drop(opened);
        }
        std::fs::write(&path, original).unwrap();
        let opened = PendingApprovalStore::open(path).unwrap();
        verify_entry_terms(&opened.get(&nonce).unwrap().kind).unwrap();
        assert!(!opened.get(&nonce).unwrap().is_expired(now - 1));
        assert!(opened.get(&nonce).unwrap().is_expired(u64::MAX));

        let mut contradictory = legacy;
        if let ApprovalKind::PaymentSimulated {
            sac_payment_context: context,
            ..
        } = &mut contradictory.kind
        {
            *context = sac_payment_context.clone();
        }
        assert!(
            toml::from_str::<PendingApproval>(&toml::to_string(&contradictory).unwrap()).is_err(),
            "classic context rejected"
        );
        let mut gate = toml::Value::try_from(
            toolset_gate_to(
                "sign-rule-create",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            )
            .unwrap(),
        )
        .unwrap();
        gate.as_table_mut().unwrap().insert(
            "sac_payment_context".into(),
            toml::Value::try_from(sac_payment_context.as_ref().unwrap()).unwrap(),
        );
        assert!(
            toml::from_str::<PendingApproval>(&toml::to_string(&gate).unwrap()).is_err(),
            "context contamination"
        );
        let mut unknown: toml::Value = toml::from_str(&text).unwrap();
        unknown["sac_payment_context"]
            .as_table_mut()
            .unwrap()
            .insert("extra".into(), 1.into());
        assert!(
            toml::from_str::<PendingApproval>(&toml::to_string(&unknown).unwrap()).is_err(),
            "unknown context field"
        );
    }

    fn payment_entry_to(destination: &str) -> Result<PendingApproval, ApprovalError> {
        PendingApproval::new_payment_pending(
            "b64xdr".to_owned(),
            b"xdr",
            destination.to_owned(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            1,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
    }

    fn toolset_gate_to(
        capability: &str,
        destination: &str,
    ) -> Result<PendingApproval, ApprovalError> {
        PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            capability.to_owned(),
            destination.to_owned(),
            "XLM".to_owned(),
            0,
            10_000_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
    }

    /// The stored destination of a payment summary or a first-invoke request.
    fn stored_destination(entry: &PendingApproval) -> &str {
        match &entry.kind {
            ApprovalKind::PaymentSimulated { summary_to, .. } => summary_to,
            ApprovalKind::ToolsetFirstInvokeGate { destination, .. } => destination,
            other => panic!("unexpected kind {}", other.kind_name()),
        }
    }

    #[test]
    fn g_and_m_payment_summaries_and_gates_reopen_unchanged() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let mut expected = Vec::new();
        for destination in payment_destinations() {
            store
                .insert(payment_entry_to(&destination).unwrap(), TEST_NOW_MS)
                .unwrap();
            store
                .insert(
                    toolset_gate_to("sign-payment", &destination).unwrap(),
                    TEST_NOW_MS,
                )
                .unwrap();
            expected.extend([destination.clone(), destination]);
        }
        let written = std::fs::read_to_string(&path).unwrap();
        drop(store);
        let reopened = PendingApprovalStore::open(path.clone()).unwrap();
        let stored: Vec<&str> = reopened.entries.iter().map(stored_destination).collect();
        assert_eq!(stored, expected);
        reopened.persist().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), written);
    }

    #[test]
    fn malformed_payment_destinations_refuse_construction() {
        for destination in malformed_payment_destinations() {
            if crate::sac_payment::is_canonical_contract(&destination) {
                assert!(payment_entry_to(&destination).is_err());
                assert!(toolset_gate_to("sign-payment", &destination).is_ok());
                continue;
            }
            for err in [
                payment_entry_to(&destination).unwrap_err(),
                toolset_gate_to("sign-payment", &destination).unwrap_err(),
            ] {
                assert!(
                    !err.to_string().contains(destination.trim()),
                    "{destination}: {err}"
                );
            }
            assert!(matches!(
                payment_entry_to(&destination).unwrap_err(),
                ApprovalError::InvalidEntry { .. }
            ));
        }
    }

    /// Whether `text` has a destination shape a stored entry loads with: G,
    /// C or M for a payment summary, since a contract payment names a C, and
    /// for a `sign-payment` request.
    fn stored_shape(text: &str) -> bool {
        strkey_shaped(text, b"GC", 56) || strkey_shaped(text, b"M", 69)
    }

    /// A stored destination with a stored shape loads as an ordinary entry,
    /// and its use refuses with the typed error. Any other malformed text
    /// fails the open.
    #[test]
    fn malformed_stored_payment_destinations_refuse_reopening() {
        let [_, _, m_max] = payment_destinations();
        for malformed in malformed_payment_destinations() {
            for entry in [
                payment_entry_to(&m_max).unwrap(),
                toolset_gate_to("sign-payment", &m_max).unwrap(),
            ] {
                if crate::sac_payment::is_canonical_contract(&malformed)
                    && matches!(entry.kind, ApprovalKind::ToolsetFirstInvokeGate { .. })
                {
                    continue;
                }
                let nonce = entry.approval_nonce.clone();
                let dir = TempDir::new().unwrap();
                let path = dir.path().join("default.toml");
                let mut store = PendingApprovalStore::open(path.clone()).unwrap();
                store.insert(entry, TEST_NOW_MS).unwrap();
                drop(store);
                assert!(PendingApprovalStore::open(path.clone()).is_ok());
                let text = std::fs::read_to_string(&path).unwrap();
                assert_eq!(text.matches(m_max.as_str()).count(), 1);
                let edited = text.replace(m_max.as_str(), &malformed);
                std::fs::write(&path, &edited).unwrap();
                if stored_shape(&malformed) {
                    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
                    let entry = store.get(&nonce).unwrap();
                    assert_eq!(stored_destination(entry), malformed);
                    assert!(super::super::verify_stored_destination(&entry.kind).is_err());
                    let err = store
                        .consume(&nonce, &"a".repeat(64), ConsumedOutcome::Confirmed)
                        .unwrap_err();
                    assert!(
                        matches!(err, ApprovalError::DestinationRefused { .. }),
                        "{err}"
                    );
                    drop(store);
                    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
                } else {
                    let err = PendingApprovalStore::open(path).unwrap_err();
                    assert!(!err.to_string().contains(malformed.trim()), "{err}");
                }
            }
        }
    }

    #[test]
    fn contract_rule_create_gates_keep_their_terms() {
        let contract = stellar_strkey::Contract([9; 32]).to_string().to_string();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store
            .insert(
                toolset_gate_to("sign-rule-create", &contract).unwrap(),
                TEST_NOW_MS,
            )
            .unwrap();
        drop(store);
        let reopened = PendingApprovalStore::open(path).unwrap();
        assert_eq!(stored_destination(&reopened.entries[0]), contract);
        assert!(toolset_gate_to("sign-payment", &contract).is_ok());
    }

    /// Replaces the stored destination of a payment summary or a request.
    fn set_destination(entry: &mut PendingApproval, to: &str) {
        match &mut entry.kind {
            ApprovalKind::PaymentSimulated { summary_to, .. } => *summary_to = to.to_owned(),
            ApprovalKind::ToolsetFirstInvokeGate { destination, .. } => {
                *destination = to.to_owned();
            }
            other => panic!("unexpected kind {}", other.kind_name()),
        }
    }

    #[test]
    fn payment_insert_refuses_bad_destination() {
        let [g, ..] = payment_destinations();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        for mut entry in [
            payment_entry_to(&g).unwrap(),
            toolset_gate_to("sign-payment", &g).unwrap(),
        ] {
            set_destination(&mut entry, SHAPED_G);
            let text = toml::to_string(&entry).unwrap();
            let err = toml::from_str::<PendingApproval>(&text).unwrap_err();
            assert!(!err.message().contains(SHAPED_G), "{err}");
            let err = store.insert(entry, TEST_NOW_MS).unwrap_err();
            assert!(matches!(err, ApprovalError::InvalidEntry { .. }), "{err}");
            assert!(!err.to_string().contains(SHAPED_G), "{err}");
        }
        assert!(store.is_empty());
        assert!(!path.exists());
    }

    #[test]
    fn gate_view_refuses_bad_destination() {
        let [g, ..] = payment_destinations();
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        store
            .insert(toolset_gate_to("sign-payment", &g).unwrap(), TEST_NOW_MS)
            .unwrap();
        store
            .insert(payment_entry_to(&g).unwrap(), TEST_NOW_MS)
            .unwrap();
        for entry in &mut store.entries {
            set_destination(entry, SHAPED_G);
            let request = matches!(entry.kind, ApprovalKind::ToolsetFirstInvokeGate { .. });
            assert_eq!(
                super::super::verify_entry_terms(&entry.kind).is_err(),
                request
            );
            assert!(super::super::verify_stored_destination(&entry.kind).is_err());
        }
        for view in store.snapshot(TEST_NOW_MS) {
            assert!(
                matches!(view.summary, ApprovalSummaryView::Inconsistent { .. }),
                "{:?}",
                view.summary
            );
            let json = serde_json::to_string(&view).unwrap();
            assert!(!json.contains(SHAPED_G), "{json}");
        }
    }

    /// An entry whose stored attestation verifies under `key`.
    fn attested_payment(key: &[u8; 32], to: &str) -> PendingApproval {
        use sha2::Digest as _;
        let mut entry = payment_entry_to(&payment_destinations()[0]).unwrap();
        let subject: [u8; 32] = sha2::Sha256::digest(b"xdr").into();
        let binding = super::super::AttestationBinding::new("default", "stellar:testnet");
        let blob = super::super::attestation::compute_attestation_v4(
            key,
            &binding,
            &entry.approval_nonce,
            &subject,
            &entry.process_uid,
            &entry.attested_lifetime(),
            &AttestedApprover::Local,
        );
        entry.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode(blob));
        entry.attested_approver = Some(AttestedApprover::Local);
        set_destination(&mut entry, to);
        assert!(super::super::verify_attestation(
            key,
            &binding,
            &entry.approval_nonce,
            &subject,
            &entry.process_uid,
            &entry.attestation_scope().unwrap(),
            &blob,
        ));
        entry
    }

    /// A payment entry whose envelope pays `to`.
    fn enveloped_payment(to: &str) -> PendingApproval {
        let source = stellar_strkey::ed25519::PublicKey([3; 32]).to_string();
        let envelope = super::super::fixtures::payment_envelope(
            source.as_str(),
            to,
            "XLM",
            1_000_000,
            None,
            100,
            1,
        );
        PendingApproval::new_payment_pending(
            envelope.clone(),
            envelope.as_bytes(),
            to.to_owned(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            1,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    #[test]
    fn payment_captured_interval_survives_store_reopen() {
        let envelope = super::super::fixtures::payment_envelope(
            &stellar_strkey::ed25519::PublicKey([3; 32]).to_string(),
            &payment_destinations()[2],
            "XLM",
            1_000_000,
            Some("é"),
            177,
            101,
        );
        let mut request = crate::policy::ApprovalRequest::new("request".to_owned(), 600);
        request.reason = Some("review payment".to_owned());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("approval.toml");
        let start = TEST_NOW_MS;
        let end = start + 2_000;
        for remaining in [1, 999, 1_000, 1_001] {
            let entry = PendingApproval::new_payment_pending_until(
                envelope.clone(),
                "1000".to_owned(),
                start,
                end,
                end - remaining,
                request.reason.clone(),
            )
            .unwrap();
            assert_eq!(
                (entry.created_at_unix_ms, entry.expires_at_unix_ms),
                (start, end)
            );
            assert_eq!(entry.reason, request.reason);
            let nonce = entry.approval_nonce.clone();
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.insert(entry, end - remaining).unwrap();
            drop(store);
            let store = PendingApprovalStore::open(path.clone()).unwrap();
            let stored = store.get(&nonce).unwrap();
            assert_eq!(
                (stored.created_at_unix_ms, stored.expires_at_unix_ms),
                (start, end)
            );
            let ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                summary_simulated_seq_num,
                summary_memo,
                ..
            } = &stored.kind
            else {
                panic!("payment")
            };
            assert_eq!(envelope_xdr_b64, &envelope);
            assert_eq!(*summary_simulated_seq_num, 101);
            assert_eq!(*summary_memo, None);
        }
        let before = std::fs::read(&path).unwrap();
        for (created, expires, now) in [
            (start, end, start - 1),
            (start, end, end),
            (start, start, start),
        ] {
            assert!(matches!(
                PendingApproval::new_payment_pending_until(
                    envelope.clone(),
                    "1000".to_owned(),
                    created,
                    expires,
                    now,
                    request.reason.clone(),
                ),
                Err(ApprovalError::Expired)
            ));
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    /// Writes `entries` to `path` as the store serializes them.
    fn write_entries(path: &std::path::Path, entries: Vec<PendingApproval>) -> String {
        let text = toml::to_string_pretty(&StoreFile {
            payment_recovery: Vec::new(),
            pending: entries,
        })
        .unwrap();
        std::fs::write(path, &text).unwrap();
        text
    }

    /// Asserts that every use of `nonce` that reads its destination refuses
    /// with the typed error and leaves the file at `path` unchanged.
    fn assert_use_refused(store: &mut PendingApprovalStore, path: &std::path::Path, nonce: &str) {
        let before = std::fs::read(path).unwrap();
        let entry = store.get(nonce).unwrap();
        assert!(super::super::verify_stored_destination(&entry.kind).is_err());
        let receipt = super::super::fixtures::fixed_presence_receipt(BASE_INBOX_CREATED_MS);
        let passkey = AttestedApprover::MainnetPasskey {
            credential_id_b64url: receipt.credential_id_b64url(),
        };
        for err in [
            store
                .record_attestation(nonce, [7; 32], AttestedApprover::Local)
                .unwrap_err(),
            store
                .record_mainnet_attestation_at(nonce, [7; 32], passkey, receipt, None, TEST_NOW_MS)
                .unwrap_err(),
            store
                .consume(nonce, &"a".repeat(64), ConsumedOutcome::Confirmed)
                .unwrap_err(),
        ] {
            assert!(
                matches!(err, ApprovalError::DestinationRefused { .. }),
                "{err}"
            );
            assert!(!err.to_string().contains(SHAPED_G), "{err}");
            let wire = super::super::attest::record_error(&err);
            assert_eq!(wire.code(), "approval.entry_inconsistent");
        }
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    /// An authenticated payment and a request, both with a refused
    /// destination, sit among usable entries. Each is an ordinary entry:
    /// found, listed, counted, kept in place on rewrite, rejected, and
    /// pruned. Each use that reads its destination refuses with the typed
    /// error, and the usable entries work before and after a restart.
    #[test]
    fn an_entry_with_a_refused_destination_is_an_ordinary_entry() {
        let [g, m0, m_max] = payment_destinations();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let good_payment = enveloped_payment(&m_max);
        let bad_payment = attested_payment(&[0x42; 32], SHAPED_G);
        let mut bad_gate = toolset_gate_to("sign-payment", &g).unwrap();
        set_destination(&mut bad_gate, SHAPED_G);
        let good_gate = toolset_gate_to("sign-payment", &m0).unwrap();
        let entries = vec![
            good_payment.clone(),
            bad_payment.clone(),
            bad_gate.clone(),
            good_gate.clone(),
        ];
        let text = write_entries(&path, entries.clone());
        let bad = [&bad_payment, &bad_gate];
        let check = |store: &mut PendingApprovalStore| {
            for entry in bad {
                assert_use_refused(store, &path, &entry.approval_nonce);
            }
            let views = store.snapshot(TEST_NOW_MS);
            let inconsistent: Vec<bool> = views
                .iter()
                .map(|view| matches!(view.summary, ApprovalSummaryView::Inconsistent { .. }))
                .collect();
            assert_eq!(inconsistent[..4], [false, true, true, false]);
            assert!(inconsistent[4..].iter().all(|flag| !flag));
            let json = serde_json::to_string(&views).unwrap();
            assert!(!json.contains(SHAPED_G), "{json}");
        };
        for _restart in 0..2 {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            assert_eq!(store.len(), 4);
            check(&mut store);
            assert_eq!(
                stored_destination(store.get(&good_payment.approval_nonce).unwrap()),
                m_max
            );
            assert_eq!(
                stored_destination(store.get(&good_gate.approval_nonce).unwrap()),
                m0
            );
            drop(store);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store
            .record_attestation(
                &good_payment.approval_nonce,
                [7; 32],
                AttestedApprover::Local,
            )
            .unwrap();
        let added = enveloped_payment(&g);
        store.insert(added.clone(), TEST_NOW_MS).unwrap();
        drop(store);
        let mut expected = entries;
        expected[0] = PendingApprovalStore::open(path.clone())
            .unwrap()
            .get(&good_payment.approval_nonce)
            .unwrap()
            .clone();
        expected.push(added);
        let rewritten = toml::to_string_pretty(&StoreFile {
            payment_recovery: Vec::new(),
            pending: expected,
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), rewritten);
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        check(&mut store);
        assert_eq!(store.len(), 5);
        assert!(
            store
                .reject(&bad_payment.approval_nonce, 1, DEFAULT_TTL_MS)
                .unwrap()
        );
        assert!(matches!(
            store.get(&bad_payment.approval_nonce).unwrap().kind,
            ApprovalKind::Rejected { .. }
        ));
        drop(store);
        let mut store = PendingApprovalStore::open(path).unwrap();
        store.insert(enveloped_payment(&m0), u64::MAX).unwrap();
        assert!(store.get(&bad_gate.approval_nonce).is_none(), "pruned");
        assert_eq!(store.len(), 1);
    }

    /// Expired unconsumed payloads leave capacity for an insert.
    #[test]
    fn expired_refused_entries_do_not_block_an_insert() {
        let [g, ..] = payment_destinations();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let entries = (0..MAX_PENDING_APPROVALS)
            .map(|_| {
                let mut entry = toolset_gate_to("sign-payment", &g).unwrap();
                set_destination(&mut entry, SHAPED_G);
                entry.created_at_unix_ms = 0;
                entry.expires_at_unix_ms = 1;
                entry
            })
            .collect();
        write_entries(&path, entries);
        let mut store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(store.len(), MAX_PENDING_APPROVALS);
        store.insert(enveloped_payment(&g), 2).unwrap();
        assert_eq!(store.len(), 1);
    }

    /// A nonce stored twice selects its first entry in the lookup and in
    /// every transition, whichever of the two holds the refused destination.
    #[test]
    fn a_duplicate_nonce_selects_the_first_entry_everywhere() {
        let [g, ..] = payment_destinations();
        let good = enveloped_payment(&g);
        let mut bad = good.clone();
        set_destination(&mut bad, SHAPED_G);
        for (first, second) in [(&good, &bad), (&bad, &good)] {
            let nonce = &first.approval_nonce;
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("default.toml");
            write_entries(&path, vec![first.clone(), second.clone()]);
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            assert_eq!(
                stored_destination(store.get(nonce).unwrap()),
                stored_destination(first)
            );
            let consumed = store.consume(nonce, &"a".repeat(64), ConsumedOutcome::Confirmed);
            if std::ptr::eq(first, &good) {
                assert!(consumed.unwrap());
                assert!(matches!(
                    store.entries[0].kind,
                    ApprovalKind::Consumed { .. }
                ));
            } else {
                assert_use_refused(&mut store, &path, nonce);
                assert!(store.reject(nonce, 1, DEFAULT_TTL_MS).unwrap());
                assert!(matches!(
                    store.entries[0].kind,
                    ApprovalKind::Rejected { .. }
                ));
            }
            assert_eq!(store.entries[1].kind, second.kind);
        }
    }

    /// A stored M destination with a bad checksum has the stored shape: the
    /// file opens, the entry refuses its use, and the other entry works.
    #[test]
    fn a_muxed_destination_with_a_bad_checksum_loads_and_refuses_its_use() {
        let [g, _, m_max] = payment_destinations();
        let corrupt = format!("{}A", &m_max[..68]);
        assert!(crate::payment_accounts::PaymentAccount::parse(&corrupt).is_err());
        let mut payment = enveloped_payment(&m_max);
        set_destination(&mut payment, &corrupt);
        let mut gate = toolset_gate_to("sign-payment", &m_max).unwrap();
        set_destination(&mut gate, &corrupt);
        let good = enveloped_payment(&g);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let text = write_entries(&path, vec![payment.clone(), gate.clone(), good.clone()]);
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        assert_eq!(store.len(), 3);
        for entry in [&payment, &gate] {
            assert_eq!(
                stored_destination(store.get(&entry.approval_nonce).unwrap()),
                corrupt
            );
            assert_use_refused(&mut store, &path, &entry.approval_nonce);
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        store
            .record_attestation(&good.approval_nonce, [7; 32], AttestedApprover::Local)
            .unwrap();
    }

    /// Windows regression: `persist()` must succeed across repeated
    /// insert-triggered rename cycles. Each `persist()` call renames a fresh
    /// temp file over the store path, then (Unix-only) fsyncs the parent
    /// directory; on Windows that step is skipped entirely rather than
    /// opening the directory as a file. This test exercises the persist path
    /// multiple times in the same process, so a regression that re-enables
    /// an unconditional directory-open would fail here on `windows-storage`
    /// CI even though it passes on every POSIX runner.
    #[test]
    fn persist_succeeds_across_repeated_inserts() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        for _ in 0..5 {
            let entry = make_payment_entry(DEFAULT_TTL_MS);
            store.insert(entry, TEST_NOW_MS).unwrap();
        }
        drop(store);

        let reopened = PendingApprovalStore::open(path).unwrap();
        assert_eq!(reopened.len(), 5, "all five persisted entries must reload");
    }

    // ── Duplicate nonce ──────────────────────────────────────────────────────

    #[test]
    fn insert_duplicate_nonce_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();

        store.insert(entry, TEST_NOW_MS).unwrap();

        let mut dup = make_payment_entry(DEFAULT_TTL_MS);
        dup.approval_nonce = nonce;

        let err = store.insert(dup, TEST_NOW_MS).unwrap_err();
        assert!(
            matches!(err, ApprovalError::DuplicateNonce { .. }),
            "expected DuplicateNonce, got {err:?}"
        );
    }

    // ── record_attestation success ───────────────────────────────────────────

    #[test]
    fn record_attestation_success() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let blob = [0x42u8; 32];
        store
            .record_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap();

        let found = store.get(&nonce).unwrap();
        assert!(found.attestation_blob_b64.is_some());
        let decoded = URL_SAFE_NO_PAD
            .decode(found.attestation_blob_b64.as_ref().unwrap())
            .unwrap();
        assert_eq!(decoded, blob);
    }

    // ── record_attestation: already attested ─────────────────────────────────

    #[test]
    fn record_attestation_already_attested_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let blob = [0x42u8; 32];
        store
            .record_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap();

        let err = store
            .record_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::AlreadyAttested),
            "expected AlreadyAttested, got {err:?}"
        );
    }

    // ── record_attestation: expired ──────────────────────────────────────────

    #[test]
    fn record_attestation_expired_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(1);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(5));

        let blob = [0x42u8; 32];
        let err = store
            .record_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Expired),
            "expected Expired, got {err:?}"
        );
    }

    // ── gc_expired ───────────────────────────────────────────────────────────

    #[test]
    fn gc_expired_removes_only_expired() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);

        let live = make_payment_entry(DEFAULT_TTL_MS);
        let live_nonce = live.approval_nonce.clone();
        store.insert(live, TEST_NOW_MS).unwrap();

        let dead = make_payment_entry(1);
        let dead_nonce = dead.approval_nonce.clone();
        store.insert(dead, TEST_NOW_MS).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(5));

        let now = approval_now_unix_ms().unwrap();
        let removed = store.gc_expired(now).unwrap();
        assert_eq!(removed, 1, "only the expired entry should be removed");
        assert!(store.get(&live_nonce).is_some());
        assert!(store.get(&dead_nonce).is_none());
    }

    // ── remove ───────────────────────────────────────────────────────────────

    #[test]
    fn remove_existing_returns_true() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let removed = store.remove(&nonce).unwrap();
        assert!(removed);
        assert!(store.get(&nonce).is_none());
    }

    #[test]
    fn remove_attested_entry_after_successful_commit_persists() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = make_payment_entry(DEFAULT_TTL_MS);
            let nonce = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            store
                .record_attestation(&nonce, [0x42u8; 32], AttestedApprover::Local)
                .unwrap();
            assert!(store.get(&nonce).is_some());

            let removed = store.remove(&nonce).unwrap();
            assert!(removed);
            assert!(store.get(&nonce).is_none());
            nonce
        };

        let reopened = PendingApprovalStore::open(path).unwrap();
        assert!(reopened.get(&nonce).is_none());
    }

    #[test]
    fn remove_absent_returns_false() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let removed = store.remove("nonexistent-nonce").unwrap();
        assert!(!removed);
    }

    // ── File permissions ─────────────────────────────────────────────────────

    #[cfg(unix)]
    #[test]
    fn store_file_has_0600_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store
            .insert(make_payment_entry(DEFAULT_TTL_MS), TEST_NOW_MS)
            .unwrap();
        drop(store);

        let meta = fs::metadata(&path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "store file must have 0o600 permissions, got {mode:o}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn parent_dir_has_0700_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let base = TempDir::new().unwrap();
        let sub = base.path().join("approvals-test");
        let path = sub.join("default.toml");
        let _store = PendingApprovalStore::open(path).unwrap();

        let meta = fs::metadata(&sub).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "parent directory must have 0o700 permissions, got {mode:o}"
        );
    }

    // ── flock second opener ──────────────────────────────────────────────────

    #[cfg(unix)]
    #[test]
    fn dropping_store_unlocks_with_a_duplicate_descriptor_alive() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let store = PendingApprovalStore::open(path.clone()).unwrap();
        let duplicate = store._lock._file.try_clone_file().unwrap();
        assert!(matches!(
            PendingApprovalStore::open(path.clone()),
            Err(ApprovalError::WriterLocked)
        ));
        drop(store);
        let _next = PendingApprovalStore::open(path.clone()).unwrap();
        drop(duplicate);
        assert!(matches!(
            PendingApprovalStore::open(path),
            Err(ApprovalError::WriterLocked)
        ));
    }

    #[test]
    fn second_opener_returns_writer_locked() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let _store1 = PendingApprovalStore::open(path.clone()).unwrap();
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(err, ApprovalError::WriterLocked),
            "second opener must return WriterLocked, got {err:?}"
        );
    }

    // ── Orphaned temp file is ignored on re-open ─────────────────────────────

    #[test]
    fn orphaned_tmp_file_ignored_on_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let orphan = dir.path().join("orphan.tmp");
        fs::write(&orphan, b"garbage").unwrap();

        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(store.entries.len(), 0);
        assert!(orphan.exists());
    }

    // ── record_attestation: NotFound ─────────────────────────────────────────

    #[test]
    fn record_attestation_not_found() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let err = store
            .record_attestation("no-such-nonce", [0u8; 32], AttestedApprover::Local)
            .unwrap_err();
        assert!(matches!(err, ApprovalError::NotFound));
    }

    // ── Nonce length from new_payment_pending ─────────────────────────────────

    #[test]
    fn new_unattested_nonce_is_22_chars() {
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        assert_eq!(
            entry.approval_nonce.len(),
            EXPECTED_NONCE_LEN,
            "nonce must be {EXPECTED_NONCE_LEN} chars (16-byte base64url)"
        );
    }

    // ── Tampered nonce is rejected on re-open ────────────────────────────────

    #[test]
    fn tampered_nonce_with_direction_mark_rejected_on_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let toml_content = "[[pending]]\n\
             approval_nonce = \"\u{200f}AAAAAAAAAAAAAAAAAAAAAA\"\n\
             envelope_xdr_b64 = \"b64xdr\"\n\
             envelope_sha256_hex = \"aa\"\n\
             summary_to = \"G...\"\n\
             summary_amount_stroops = 100\n\
             summary_asset = \"XLM\"\n\
             summary_simulated_fee_stroops = 100\n\
             summary_simulated_seq_num = 1\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 0\n\
             expires_at_unix_ms = 9999999999999\n\
             ";

        std::fs::write(&path, toml_content).unwrap();

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "tampered nonce must be rejected on open: {err:?}"
        );
    }

    // ── Cyrillic homoglyph nonce rejected ────────────────────────────────────

    #[test]
    fn tampered_nonce_with_cyrillic_homoglyph_rejected_on_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let nonce_with_cyrillic = "AAAAAAAAAAAAAAAAAAAAА"; // 20 x ASCII 'A' + Cyrillic А
        assert_eq!(
            nonce_with_cyrillic.len(),
            EXPECTED_NONCE_LEN,
            "test fixture must be {EXPECTED_NONCE_LEN} bytes"
        );

        let toml_content = format!(
            "[[pending]]\n\
             approval_nonce = \"{nonce_with_cyrillic}\"\n\
             envelope_xdr_b64 = \"b64xdr\"\n\
             envelope_sha256_hex = \"aa\"\n\
             summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"\n\
             summary_amount_stroops = 100\n\
             summary_asset = \"XLM\"\n\
             summary_simulated_fee_stroops = 100\n\
             summary_simulated_seq_num = 1\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 0\n\
             expires_at_unix_ms = 9999999999999\n\
             "
        );

        std::fs::write(&path, toml_content).unwrap();

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "nonce with Cyrillic homoglyph must be rejected on open: {err:?}"
        );
    }

    // ── summary_to injection rejected ────────────────────────────────────────

    #[test]
    fn tampered_summary_to_with_direction_mark_rejected_on_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let toml_content = "[[pending]]\n\
             approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"\n\
             envelope_xdr_b64 = \"b64xdr\"\n\
             envelope_sha256_hex = \"aa\"\n\
             summary_to = \"G\u{202e}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n\
             summary_amount_stroops = 100\n\
             summary_asset = \"XLM\"\n\
             summary_simulated_fee_stroops = 100\n\
             summary_simulated_seq_num = 1\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 0\n\
             expires_at_unix_ms = 9999999999999\n\
             ";

        std::fs::write(&path, toml_content).unwrap();

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "tampered summary_to must be rejected on open: {err:?}"
        );
    }

    // ── summary_asset injection rejected ─────────────────────────────────────

    #[test]
    fn tampered_summary_asset_with_unicode_rejected_on_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let toml_content = "[[pending]]\n\
             approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"\n\
             envelope_xdr_b64 = \"b64xdr\"\n\
             envelope_sha256_hex = \"aa\"\n\
             summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"\n\
             summary_amount_stroops = 100\n\
             summary_asset = \"USD\u{202e}C\"\n\
             summary_simulated_fee_stroops = 100\n\
             summary_simulated_seq_num = 1\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 0\n\
             expires_at_unix_ms = 9999999999999\n\
             ";

        std::fs::write(&path, toml_content).unwrap();

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "tampered summary_asset must be rejected on open: {err:?}"
        );
    }

    // ── summary_memo injection rejected ──────────────────────────────────────

    #[test]
    fn tampered_summary_memo_with_direction_mark_rejected_on_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let toml_content = "[[pending]]\n\
             approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"\n\
             envelope_xdr_b64 = \"b64xdr\"\n\
             envelope_sha256_hex = \"aa\"\n\
             summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"\n\
             summary_amount_stroops = 100\n\
             summary_asset = \"XLM\"\n\
             summary_memo = \"pay\u{200f}me\"\n\
             summary_simulated_fee_stroops = 100\n\
             summary_simulated_seq_num = 1\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 0\n\
             expires_at_unix_ms = 9999999999999\n\
             ";

        std::fs::write(&path, toml_content).unwrap();

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "tampered summary_memo must be rejected on open: {err:?}"
        );
    }

    // ── process_uid with injection content rejected ───────────────────────────

    #[test]
    fn process_uid_validator_accepts_windows_sid() {
        assert!(process_uid_is_valid(
            "S-1-5-21-1234567890-123456789-123456789-1001"
        ));
    }

    #[test]
    fn process_uid_validator_rejects_malformed_windows_sid() {
        assert!(!process_uid_is_valid("S-1-5-21-abc-1001"));
        assert!(!process_uid_is_valid("S-1"));
        assert!(!process_uid_is_valid("S-1-5-21-1001 "));
    }

    #[test]
    fn tampered_process_uid_with_injection_rejected_on_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let toml_content = "[[pending]]\n\
             approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"\n\
             envelope_xdr_b64 = \"b64xdr\"\n\
             envelope_sha256_hex = \"aa\"\n\
             summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"\n\
             summary_amount_stroops = 100\n\
             summary_asset = \"XLM\"\n\
             summary_simulated_fee_stroops = 100\n\
             summary_simulated_seq_num = 1\n\
             process_uid = \" 1000\"\n\
             created_at_unix_ms = 0\n\
             expires_at_unix_ms = 9999999999999\n\
             ";

        std::fs::write(&path, toml_content).unwrap();

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "tampered process_uid must be rejected on open: {err:?}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════════
    // Multi-kind approval tests
    // ══════════════════════════════════════════════════════════════════════════

    // 1. Legacy TOML loads as PaymentSimulated ────────────────────────────────

    /// A legacy TOML file (flat payment-summary fields, no `sign_with_passkey`
    /// sub-table) must load cleanly as `ApprovalKind::PaymentSimulated`.
    #[test]
    fn legacy_toml_loads_as_payment_simulated() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        // Flat shape without any sub-tables (legacy format).
        let legacy_toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
envelope_xdr_b64 = \"dGVzdC1lbnZlbG9wZQ\"
envelope_sha256_hex = \"aabbcc\"
summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"
summary_amount_stroops = 1000000
summary_asset = \"XLM\"
summary_simulated_fee_stroops = 100
summary_simulated_seq_num = 12345
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999
";
        std::fs::write(&path, legacy_toml).unwrap();

        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(store.entries.len(), 1);
        let entry = &store.entries[0];
        assert_eq!(entry.approval_nonce, "AAAAAAAAAAAAAAAAAAAAAA");
        assert!(
            matches!(entry.kind, ApprovalKind::PaymentSimulated { .. }),
            "legacy TOML must load as PaymentSimulated, got {:?}",
            entry.kind
        );
        if let ApprovalKind::PaymentSimulated {
            ref summary_to,
            summary_amount_stroops,
            ref summary_asset,
            ..
        } = entry.kind
        {
            assert_eq!(summary_to, VALID_SUMMARY_TO);
            assert_eq!(summary_amount_stroops, 1_000_000);
            assert_eq!(summary_asset, "XLM");
        }
        assert!(entry.attestation_blob_b64.is_none());
        assert!(entry.passkey_assertion.is_none());
    }

    // 2. new_passkey_pending constructs SignWithPasskey ────────────────────────

    #[test]
    fn new_passkey_pending_constructs_signwithpasskey() {
        let entry = make_passkey_entry(DEFAULT_TTL_MS);
        assert!(
            matches!(entry.kind, ApprovalKind::SignWithPasskey { .. }),
            "new_passkey_pending must yield SignWithPasskey kind"
        );
        assert_eq!(entry.approval_nonce.len(), EXPECTED_NONCE_LEN);
        assert!(entry.passkey_assertion.is_none());
        assert!(entry.attestation_blob_b64.is_none());
    }

    // 3. record_passkey_assertion success ─────────────────────────────────────

    #[test]
    fn record_passkey_assertion_success() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_passkey_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let assertion = make_assertion();
        store
            .record_passkey_assertion(&nonce, assertion.clone())
            .unwrap();

        let found = store.get(&nonce).unwrap();
        assert!(
            found.passkey_assertion.is_some(),
            "passkey_assertion must be Some after record_passkey_assertion"
        );
        let stored = found.passkey_assertion.as_ref().unwrap();
        assert_eq!(stored.credential_id, assertion.credential_id);
        assert_eq!(stored.authenticator_data, assertion.authenticator_data);
    }

    // 4. record_passkey_assertion already-attested ────────────────────────────

    #[test]
    fn record_passkey_assertion_already_attested_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_passkey_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        store
            .record_passkey_assertion(&nonce, make_assertion())
            .unwrap();

        let err = store
            .record_passkey_assertion(&nonce, make_assertion())
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::AlreadyAttested),
            "second call must return AlreadyAttested, got {err:?}"
        );
    }

    // 5. record_passkey_assertion wrong-kind (on PaymentSimulated) ────────────

    #[test]
    fn record_passkey_assertion_wrong_kind_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let err = store
            .record_passkey_assertion(&nonce, make_assertion())
            .unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::WrongKind {
                    expected: "SignWithPasskey",
                    actual: "PaymentSimulated"
                }
            ),
            "expected WrongKind {{expected: SignWithPasskey, actual: PaymentSimulated}}, got {err:?}"
        );
    }

    // 6. record_attestation wrong-kind (on SignWithPasskey) ───────────────────

    #[test]
    fn record_attestation_wrong_kind_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_passkey_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let err = store
            .record_attestation(&nonce, [0x42u8; 32], AttestedApprover::Local)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::WrongKind {
                    expected: "PaymentSimulated, ClaimSimulated, TrustlineSimulated, MppChargeSimulated, or X402Payment",
                    actual: "SignWithPasskey"
                }
            ),
            "expected WrongKind {{expected: PaymentSimulated, ClaimSimulated, or \
             MppChargeSimulated, \
             actual: SignWithPasskey}}, got {err:?}"
        );
    }

    // 7. SignWithPasskey invalid credential_id ────────────────────────────────

    #[test]
    fn signwithpasskey_invalid_credential_id_rejected() {
        // Empty credential_id.
        let err = PendingApproval::new_passkey_pending(
            [0u8; 32],
            vec![], // empty — too short
            "CAAAA...BBBBB".to_owned(),
            vec![1],
            [0u8; 32],
            "localhost".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "empty credential_id must return Invalid, got {err:?}"
        );

        // Too long (> 64 bytes).
        let err = PendingApproval::new_passkey_pending(
            [0u8; 32],
            vec![0u8; 65], // 65 bytes — too long
            "CAAAA...BBBBB".to_owned(),
            vec![1],
            [0u8; 32],
            "localhost".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            ">64-byte credential_id must return Invalid, got {err:?}"
        );
    }

    // 8. SignWithPasskey invalid rule_ids ─────────────────────────────────────

    #[test]
    fn signwithpasskey_invalid_rule_ids_rejected() {
        // Empty rule_ids.
        let err = PendingApproval::new_passkey_pending(
            [0u8; 32],
            vec![0u8; 32],
            "CAAAA...BBBBB".to_owned(),
            vec![], // empty
            [0u8; 32],
            "localhost".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "empty rule_ids must return Invalid, got {err:?}"
        );

        // Too many (> 8).
        let err = PendingApproval::new_passkey_pending(
            [0u8; 32],
            vec![0u8; 32],
            "CAAAA...BBBBB".to_owned(),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9], // 9 entries
            [0u8; 32],
            "localhost".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            ">8 rule_ids must return Invalid, got {err:?}"
        );
    }

    // 9. SignWithPasskey invalid smart_account_redacted ───────────────────────

    #[test]
    fn signwithpasskey_invalid_redaction_shape_rejected() {
        // Full C-strkey (56 chars) — not redacted.
        let full_c_strkey = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 56 chars
        let err = PendingApproval::new_passkey_pending(
            [0u8; 32],
            vec![0u8; 32],
            full_c_strkey.to_owned(),
            vec![1],
            [0u8; 32],
            "localhost".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "full C-strkey must return Invalid (not redacted), got {err:?}"
        );

        // Truncated — too short.
        let err = PendingApproval::new_passkey_pending(
            [0u8; 32],
            vec![0u8; 32],
            "CAAAA...BB".to_owned(), // only 10 chars
            vec![1],
            [0u8; 32],
            "localhost".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "truncated redacted string must return Invalid, got {err:?}"
        );
    }

    // 10. passkey_assertion field redacted in Debug ───────────────────────────

    #[test]
    fn passkey_assertion_field_redacted_debug() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_passkey_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_passkey_assertion(&nonce, make_assertion())
            .unwrap();

        let found = store.get(&nonce).unwrap();
        let debug_str = format!("{found:?}");

        // Length fields MUST appear.
        assert!(
            debug_str.contains("credential_id_len=32"),
            "Debug must show credential_id_len: {debug_str}"
        );
        assert!(
            debug_str.contains("authenticator_data_len=37"),
            "Debug must show authenticator_data_len: {debug_str}"
        );
        assert!(
            debug_str.contains("signature_compact_len=64"),
            "Debug must show signature_compact_len: {debug_str}"
        );

        // Raw credential_id bytes (0xAB = 171) MUST NOT appear as a raw array.
        assert!(
            !debug_str.contains("credential_id: ["),
            "Debug must NOT print raw credential_id bytes: {debug_str}"
        );
        assert!(
            !debug_str.contains("signature_compact: ["),
            "Debug must NOT print raw signature_compact bytes: {debug_str}"
        );
    }

    // 11. generate_csrf_token produces 32 random bytes ────────────────────────

    #[test]
    fn generate_csrf_token_is_32_bytes_and_random() {
        let t1 = generate_csrf_token();
        let t2 = generate_csrf_token();
        assert_eq!(t1.len(), 32, "CSRF token must be 32 bytes");
        assert_eq!(t2.len(), 32, "CSRF token must be 32 bytes");
        // Two independent calls almost certainly produce distinct outputs.
        // The probability of collision is 2^{-256} ≈ 0.
        assert_ne!(
            t1, t2,
            "two generate_csrf_token calls must produce distinct outputs"
        );
    }

    // ── Round-trip: new SignWithPasskey entry persists and reloads ────────────

    #[test]
    fn signwithpasskey_entry_roundtrip_disk() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = make_passkey_entry(DEFAULT_TTL_MS);
            let n = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            n
        }; // lock released

        let store2 = PendingApprovalStore::open(path).unwrap();
        let loaded = store2.get(&nonce).unwrap();
        assert!(
            matches!(loaded.kind, ApprovalKind::SignWithPasskey { .. }),
            "reloaded entry must be SignWithPasskey"
        );
        if let ApprovalKind::SignWithPasskey {
            ref credential_id,
            ref smart_account_redacted,
            ref rule_ids,
            ..
        } = loaded.kind
        {
            assert_eq!(credential_id.len(), 32);
            assert_eq!(smart_account_redacted, "CAAAA...BBBBB");
            assert_eq!(rule_ids, &[1u32, 2u32]);
        }
    }

    // ── PaymentSimulated round-trip (wire stability) ──────────────────────────

    #[test]
    fn payment_simulated_json_has_no_kind_field() {
        // Serialise a PaymentSimulated entry to TOML and verify it does NOT
        // contain a `kind = ` key (backward-compat: consumers that pre-date the
        // multi-kind spine must not see an unexpected field).
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let sf = StoreFile {
            payment_recovery: Vec::new(),
            pending: vec![entry],
        };
        let toml_str = toml::to_string_pretty(&sf).unwrap();
        assert!(
            !toml_str.contains("\nkind"),
            "PaymentSimulated serialisation must not contain a 'kind' field: {toml_str}"
        );
        // PaymentSimulated flat fields MUST be present.
        assert!(
            toml_str.contains("envelope_xdr_b64"),
            "envelope_xdr_b64 must be present: {toml_str}"
        );
        assert!(
            toml_str.contains("summary_to"),
            "summary_to must be present: {toml_str}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════════
    // Deserialise-time tamper-defence (validators + cross-kind)
    // ══════════════════════════════════════════════════════════════════════════
    //
    // The construction-time invariants on `new_passkey_pending` (credential_id
    // length, rule_ids bounds, redaction shape) MUST also fire when a tampered
    // on-disk TOML is reloaded via `PendingApprovalStore::open`.
    //
    // Cross-kind contamination is also rejected (an entry cannot carry both
    // PaymentSimulated and SignWithPasskey fields).

    fn write_tampered(path: &std::path::Path, toml_content: &str) {
        std::fs::write(path, toml_content).unwrap();
    }

    /// SignWithPasskey entry on disk with `credential_id = []` must be rejected.
    #[test]
    fn tampered_on_disk_signwithpasskey_empty_credential_id_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.sign_with_passkey]
auth_digest = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
credential_id = []
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
";
        write_tampered(&path, toml);

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "empty credential_id on disk must be rejected: {err:?}"
        );
    }

    /// SignWithPasskey entry on disk with `credential_id > 64 bytes` must be rejected.
    #[test]
    fn tampered_on_disk_signwithpasskey_oversized_credential_id_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        // 65-byte credential_id (one above the CTAP2 max).
        let oversized = (0..65)
            .map(|_| "1".to_owned())
            .collect::<Vec<_>>()
            .join(",");
        let toml = format!(
            "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.sign_with_passkey]
auth_digest = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
credential_id = [{oversized}]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
"
        );
        write_tampered(&path, &toml);

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "oversized credential_id on disk must be rejected: {err:?}"
        );
    }

    /// SignWithPasskey assertion on disk with a non-64-byte compact signature
    /// must be rejected.
    #[test]
    fn tampered_on_disk_signwithpasskey_short_signature_compact_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let short_signature = vec!["13"; 63].join(",");
        let toml = format!(
            "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.sign_with_passkey]
auth_digest = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
credential_id = [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

[pending.passkey_assertion]
credential_id = [1,2,3,4]
authenticator_data = [5,6,7,8]
client_data_json = [9,10,11,12]
signature_compact = [{short_signature}]
"
        );
        write_tampered(&path, &toml);

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "short signature_compact on disk must be rejected: {err:?}"
        );
    }

    /// SignWithPasskey assertion on disk with a high-S compact signature must be
    /// rejected before the signer sees it.
    #[test]
    fn tampered_on_disk_signwithpasskey_high_s_signature_compact_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let high_s_signature = vec!["255"; 64].join(",");
        let toml = format!(
            "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.sign_with_passkey]
auth_digest = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
credential_id = [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

[pending.passkey_assertion]
credential_id = [1,2,3,4]
authenticator_data = [5,6,7,8]
client_data_json = [9,10,11,12]
signature_compact = [{high_s_signature}]
"
        );
        write_tampered(&path, &toml);

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "high-S signature_compact on disk must be rejected: {err:?}"
        );
    }

    /// SignWithPasskey entry on disk with `rule_ids = []` must be rejected.
    #[test]
    fn tampered_on_disk_signwithpasskey_empty_rule_ids_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.sign_with_passkey]
auth_digest = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
credential_id = [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = []
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
";
        write_tampered(&path, toml);

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "empty rule_ids on disk must be rejected: {err:?}"
        );
    }

    /// SignWithPasskey entry on disk with malformed `smart_account_redacted` must be rejected.
    /// Specifically: missing the leading `C` so the shape check fires.
    #[test]
    fn tampered_on_disk_signwithpasskey_invalid_redaction_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.sign_with_passkey]
auth_digest = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
credential_id = [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
smart_account_redacted = \"XAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
";
        write_tampered(&path, toml);

        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "malformed smart_account_redacted on disk must be rejected: {err:?}"
        );
    }

    /// Cross-kind contamination both directions:
    ///   1. SignWithPasskey entry that also carries PaymentSimulated flat fields
    ///   2. PaymentSimulated entry that also carries `passkey_assertion`
    ///
    /// Both shapes must be rejected so the bridge POST handler / commit path
    /// cannot be fed a hybrid record.
    #[test]
    fn tampered_on_disk_cross_kind_contamination_rejected_both_directions() {
        // Direction 1: SignWithPasskey + stray summary_to.
        {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("default.toml");
            let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999
summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"

[pending.sign_with_passkey]
auth_digest = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
credential_id = [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
";
            write_tampered(&path, toml);
            let err = PendingApprovalStore::open(path).unwrap_err();
            assert!(
                matches!(
                    err,
                    ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
                ),
                "SignWithPasskey + summary_to contamination must be rejected: {err:?}"
            );
        }

        // Direction 2: PaymentSimulated + stray passkey_assertion.
        {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("default.toml");
            let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999
envelope_xdr_b64 = \"dGVzdC1lbnZlbG9wZQ\"
envelope_sha256_hex = \"aabbcc\"
summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"
summary_amount_stroops = 1000000
summary_asset = \"XLM\"
summary_simulated_fee_stroops = 100
summary_simulated_seq_num = 12345

[pending.passkey_assertion]
credential_id = [1,2,3,4]
authenticator_data = [5,6,7,8]
client_data_json = [9,10,11,12]
signature_compact = [13,14,15,16]
";
            write_tampered(&path, toml);
            let err = PendingApprovalStore::open(path).unwrap_err();
            assert!(
                matches!(
                    err,
                    ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
                ),
                "PaymentSimulated + passkey_assertion contamination must be rejected: {err:?}"
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    // RegisterPasskey arm + RegistrationInput type tests
    // ══════════════════════════════════════════════════════════════════════════

    // ── Helpers ──────────────────────────────────────────────────────────────

    fn valid_pubkey() -> Vec<u8> {
        let mut k = vec![0u8; 65];
        k[0] = 0x04;
        k
    }

    fn make_registration_input() -> RegistrationInput {
        RegistrationInput::new(
            vec![0xABu8; 32],
            valid_pubkey(),
            None,
            vec!["internal".to_owned()],
        )
        .unwrap()
    }

    fn make_register_passkey_entry(ttl_ms: u64) -> PendingApproval {
        PendingApproval::new_register_passkey_pending(
            "CAAAA...BBBBB".to_owned(),
            vec![1, 2],
            [0x03u8; 32],
            "localhost".to_owned(),
            [0x04u8; 32],
            "1000".to_owned(),
            ttl_ms,
        )
        .unwrap()
    }

    // 7. new_register_passkey_pending happy path ───────────────────────────────

    #[test]
    fn new_register_passkey_pending_happy_path() {
        let entry = make_register_passkey_entry(DEFAULT_TTL_MS);
        assert!(
            matches!(entry.kind, ApprovalKind::RegisterPasskey { .. }),
            "new_register_passkey_pending must yield RegisterPasskey kind"
        );
        assert_eq!(entry.approval_nonce.len(), EXPECTED_NONCE_LEN);
        assert!(entry.attestation_blob_b64.is_none());
        assert!(entry.passkey_assertion.is_none());
        // registration_input starts as None inside the arm.
        if let ApprovalKind::RegisterPasskey {
            ref registration_input,
            ref rp_id,
            ..
        } = entry.kind
        {
            assert!(
                registration_input.is_none(),
                "registration_input must be None at issue time"
            );
            assert_eq!(rp_id, "localhost");
        }
    }

    // 8. new_register_passkey_pending rejects bad smart_account_redacted ───────

    #[test]
    fn new_register_passkey_pending_rejects_bad_redaction() {
        let err = PendingApproval::new_register_passkey_pending(
            "XAAAA...BBBBB".to_owned(), // does not start with C
            vec![1],
            [0u8; 32],
            "localhost".to_owned(),
            [0u8; 32],
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "bad smart_account_redacted must return Invalid: {err:?}"
        );
    }

    // 9. new_register_passkey_pending rejects empty / oversized rule_ids ───────

    #[test]
    fn new_register_passkey_pending_rejects_empty_rule_ids() {
        let err = PendingApproval::new_register_passkey_pending(
            "CAAAA...BBBBB".to_owned(),
            vec![], // empty
            [0u8; 32],
            "localhost".to_owned(),
            [0u8; 32],
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "empty rule_ids must return Invalid: {err:?}"
        );
    }

    #[test]
    fn new_register_passkey_pending_rejects_oversized_rule_ids() {
        let err = PendingApproval::new_register_passkey_pending(
            "CAAAA...BBBBB".to_owned(),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9], // 9 entries
            [0u8; 32],
            "localhost".to_owned(),
            [0u8; 32],
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            ">8 rule_ids must return Invalid: {err:?}"
        );
    }

    // 10. new_register_passkey_pending rejects rp_id with control char ─────────

    #[test]
    fn new_register_passkey_pending_rejects_rp_id_control_char() {
        let err = PendingApproval::new_register_passkey_pending(
            "CAAAA...BBBBB".to_owned(),
            vec![1],
            [0u8; 32],
            "local\x00host".to_owned(), // null byte in rp_id
            [0u8; 32],
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "rp_id with control char must return Invalid: {err:?}"
        );
    }

    #[test]
    fn new_register_passkey_pending_rejects_empty_rp_id() {
        let err = PendingApproval::new_register_passkey_pending(
            "CAAAA...BBBBB".to_owned(),
            vec![1],
            [0u8; 32],
            String::new(), // empty rp_id
            [0u8; 32],
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "empty rp_id must return Invalid: {err:?}"
        );
    }

    // 11. record_passkey_registration happy path ───────────────────────────────

    #[test]
    fn record_passkey_registration_success() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_register_passkey_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let reg = make_registration_input();
        store
            .record_passkey_registration(&nonce, reg.clone())
            .unwrap();

        let found = store.get(&nonce).unwrap();
        if let ApprovalKind::RegisterPasskey {
            ref registration_input,
            ..
        } = found.kind
        {
            let stored = registration_input.as_ref().unwrap();
            assert_eq!(stored.credential_id, reg.credential_id);
            assert_eq!(
                stored.public_key_uncompressed_sec1,
                reg.public_key_uncompressed_sec1
            );
        } else {
            panic!("expected RegisterPasskey kind");
        }
    }

    // 12. record_passkey_registration returns WrongKind on PaymentSimulated ─────

    #[test]
    fn record_passkey_registration_wrong_kind_payment_simulated() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let err = store
            .record_passkey_registration(&nonce, make_registration_input())
            .unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::WrongKind {
                    expected: "RegisterPasskey",
                    actual: "PaymentSimulated"
                }
            ),
            "expected WrongKind for PaymentSimulated, got {err:?}"
        );
    }

    // 13. record_passkey_registration returns WrongKind on SignWithPasskey ──────

    #[test]
    fn record_passkey_registration_wrong_kind_sign_with_passkey() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_passkey_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let err = store
            .record_passkey_registration(&nonce, make_registration_input())
            .unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::WrongKind {
                    expected: "RegisterPasskey",
                    actual: "SignWithPasskey"
                }
            ),
            "expected WrongKind for SignWithPasskey, got {err:?}"
        );
    }

    // 14. record_passkey_registration returns NotFound on unknown nonce ─────────

    #[test]
    fn record_passkey_registration_not_found() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let err = store
            .record_passkey_registration("no-such-nonce", make_registration_input())
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::NotFound),
            "expected NotFound, got {err:?}"
        );
    }

    // 15 + 16. Custom Serialize / Deserialize: RegisterPasskey roundtrip ────────

    #[test]
    fn register_passkey_entry_serialise_roundtrip() {
        // Verify that the custom Serialize/Deserialize preserves a
        // RegisterPasskey entry exactly, and that the TOML output contains
        // the `register_passkey` sub-table key and not `sign_with_passkey`.
        let entry = make_register_passkey_entry(DEFAULT_TTL_MS);
        let sf = StoreFile {
            payment_recovery: Vec::new(),
            pending: vec![entry.clone()],
        };
        let toml_str = toml::to_string_pretty(&sf).unwrap();

        // Must contain register_passkey sub-table key.
        assert!(
            toml_str.contains("register_passkey"),
            "RegisterPasskey serialisation must contain 'register_passkey' sub-table: {toml_str}"
        );
        // Must NOT contain sign_with_passkey.
        assert!(
            !toml_str.contains("sign_with_passkey"),
            "RegisterPasskey serialisation must not contain 'sign_with_passkey': {toml_str}"
        );
        // Must NOT contain payment-summary flat fields.
        assert!(
            !toml_str.contains("envelope_xdr_b64"),
            "RegisterPasskey serialisation must not contain 'envelope_xdr_b64': {toml_str}"
        );

        // Deserialise and verify field identity.
        let sf2: StoreFile = toml::from_str(&toml_str).unwrap();
        assert_eq!(sf2.pending.len(), 1);
        let loaded = &sf2.pending[0];
        assert_eq!(loaded.approval_nonce, entry.approval_nonce);
        assert!(
            matches!(loaded.kind, ApprovalKind::RegisterPasskey { .. }),
            "reloaded kind must be RegisterPasskey"
        );
        if let ApprovalKind::RegisterPasskey {
            ref smart_account_redacted,
            ref rule_ids,
            ref rp_id,
            ..
        } = loaded.kind
        {
            assert_eq!(smart_account_redacted, "CAAAA...BBBBB");
            assert_eq!(rule_ids, &[1u32, 2u32]);
            assert_eq!(rp_id, "localhost");
        }
    }

    #[test]
    fn register_passkey_entry_disk_roundtrip() {
        // Full persist-and-reload cycle via PendingApprovalStore.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = make_register_passkey_entry(DEFAULT_TTL_MS);
            let n = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            n
        }; // lock released

        let store2 = PendingApprovalStore::open(path).unwrap();
        let loaded = store2.get(&nonce).unwrap();
        assert!(
            matches!(loaded.kind, ApprovalKind::RegisterPasskey { .. }),
            "reloaded entry must be RegisterPasskey"
        );
        if let ApprovalKind::RegisterPasskey {
            ref smart_account_redacted,
            ref rp_id,
            ref rule_ids,
            ref registration_input,
            ..
        } = loaded.kind
        {
            assert_eq!(smart_account_redacted, "CAAAA...BBBBB");
            assert_eq!(rp_id, "localhost");
            assert_eq!(rule_ids, &[1u32, 2u32]);
            assert!(
                registration_input.is_none(),
                "registration_input must be None before bridge records it"
            );
        }
    }

    /// `toml` without the `key = ...` assignment, whose array value may span
    /// several lines.
    fn remove_toml_key(toml: &str, key: &str) -> String {
        let mut kept = String::new();
        let mut in_value = false;
        for line in toml.lines() {
            let trimmed = line.trim_start();
            if !in_value
                && trimmed.starts_with(key)
                && trimmed[key.len()..].trim_start().starts_with('=')
            {
                in_value = !trimmed.trim_end().ends_with(']');
                continue;
            }
            if in_value {
                in_value = !trimmed.trim_end().ends_with(']');
                continue;
            }
            kept.push_str(line);
            kept.push('\n');
        }
        kept
    }

    /// The registration challenge of a `RegisterPasskey` entry.
    fn registration_challenge_of(entry: &PendingApproval) -> Option<[u8; 32]> {
        match entry.kind {
            ApprovalKind::RegisterPasskey {
                registration_challenge,
                ..
            } => registration_challenge,
            ref other => panic!("expected RegisterPasskey, got {}", other.kind_name()),
        }
    }

    /// Every registration entry carries its own CSPRNG challenge, and the
    /// store file keeps each across a persist and a reopen.
    #[test]
    fn a_register_passkey_entry_carries_a_fresh_challenge() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let first = make_register_passkey_entry(DEFAULT_TTL_MS);
        let second = make_register_passkey_entry(DEFAULT_TTL_MS);
        let first_challenge = registration_challenge_of(&first).expect("a fresh challenge");
        let second_challenge = registration_challenge_of(&second).expect("a fresh challenge");
        assert_ne!(first_challenge, second_challenge);
        assert!(
            !format!("{:?}", first.kind).contains(&format!("{first_challenge:?}")),
            "Debug must not print the challenge"
        );
        let nonces = [first.approval_nonce.clone(), second.approval_nonce.clone()];
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.insert(first, TEST_NOW_MS).unwrap();
            store.insert(second, TEST_NOW_MS).unwrap();
        }

        let reopened = PendingApprovalStore::open(path).unwrap();
        assert_eq!(
            registration_challenge_of(reopened.get(&nonces[0]).unwrap()),
            Some(first_challenge)
        );
        assert_eq!(
            registration_challenge_of(reopened.get(&nonces[1]).unwrap()),
            Some(second_challenge)
        );
    }

    /// A store file whose registration entry has no challenge still opens,
    /// and the store records no registration into that entry.
    #[test]
    fn an_entry_without_a_challenge_loads_and_records_nothing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let entry = make_register_passkey_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.insert(entry, TEST_NOW_MS).unwrap();
        }
        let written = std::fs::read_to_string(&path).unwrap();
        let without = remove_toml_key(&written, "registration_challenge");
        assert_ne!(written, without, "the store file names the challenge");
        std::fs::write(&path, without).unwrap();

        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        assert_eq!(registration_challenge_of(store.get(&nonce).unwrap()), None);
        let err = store
            .record_passkey_registration(&nonce, make_registration_input())
            .unwrap_err();
        assert!(
            matches!(&err, ApprovalError::Invalid { reason } if reason == "the registration entry carries no challenge"),
            "{err:?}"
        );
        let ApprovalKind::RegisterPasskey {
            ref registration_input,
            ..
        } = store.get(&nonce).unwrap().kind
        else {
            panic!("expected RegisterPasskey");
        };
        assert!(registration_input.is_none(), "the entry stays pending");
        drop(store);
        let reopened = PendingApprovalStore::open(path).unwrap();
        let ApprovalKind::RegisterPasskey {
            ref registration_input,
            ..
        } = reopened.get(&nonce).unwrap().kind
        else {
            panic!("expected RegisterPasskey");
        };
        assert!(registration_input.is_none(), "nothing was persisted");
    }

    // 17. Cross-kind contamination: PaymentSimulated + registration_input ───────

    #[test]
    fn tampered_payment_simulated_with_registration_input_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        // A PaymentSimulated-shaped entry that also carries a registration_input
        // sub-table must be rejected on load.
        let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999
envelope_xdr_b64 = \"dGVzdA\"
envelope_sha256_hex = \"aabbcc\"
summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"
summary_amount_stroops = 1000000
summary_asset = \"XLM\"
summary_simulated_fee_stroops = 100
summary_simulated_seq_num = 12345

[pending.registration_input]
credential_id = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]
public_key_uncompressed_sec1 = [4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
transports = []
";
        write_tampered(&path, toml);
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "PaymentSimulated + registration_input contamination must be rejected: {err:?}"
        );
    }

    // 18. Cross-kind contamination: SignWithPasskey + registration_input ────────

    #[test]
    fn tampered_sign_with_passkey_with_registration_input_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.sign_with_passkey]
auth_digest = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
credential_id = [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

[pending.registration_input]
credential_id = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]
public_key_uncompressed_sec1 = [4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
transports = []
";
        write_tampered(&path, toml);
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "SignWithPasskey + registration_input contamination must be rejected: {err:?}"
        );
    }

    // 19. Cross-kind contamination: RegisterPasskey + passkey_assertion ─────────

    #[test]
    fn tampered_register_passkey_with_passkey_assertion_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.register_passkey]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
rp_id = \"localhost\"
user_handle = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

[pending.passkey_assertion]
credential_id = [1,2,3,4]
authenticator_data = [5,6,7,8]
client_data_json = [9,10,11,12]
signature_compact = [13,14,15,16]
";
        write_tampered(&path, toml);
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "RegisterPasskey + passkey_assertion contamination must be rejected: {err:?}"
        );
    }

    // 21. Cross-kind contamination: both passkey sub-tables present ────────────
    //
    // Regression guard for the Deserialize routing priority: `sign_with_passkey`
    // wins over `register_passkey`. The first-arm contamination check rejects a
    // TOML carrying BOTH sub-tables because the SignWithPasskey arm's
    // contamination loop refuses `register_passkey`. This test locks that
    // behaviour so a future routing refactor cannot silently allow the
    // double-sub-table case to slip through.

    #[test]
    fn deserialize_rejects_both_passkey_subtables_present() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        // Use integer arrays (the typed wire shape for [u8; 32] fields) so the
        // rejection fires at the routing-priority contamination loop in the
        // SignWithPasskey arm (the first-arm check on `register_passkey`),
        // NOT at the upstream TOML field-type-mismatch layer. The integer-array
        // form mirrors the format used by the existing contamination tests at
        // `record_passkey_assertion_*` and `tampered_on_disk_*`.
        let zero32 = "[".to_owned() + &(0..32).map(|_| "0").collect::<Vec<_>>().join(",") + "]";
        let bad_toml = format!(
            "\
[[pending]]
approval_nonce = \"CCCCCCCCCCCCCCCCCCCCCC\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.sign_with_passkey]
auth_digest = {zero32}
credential_id = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = {zero32}

[pending.register_passkey]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = {zero32}
rp_id = \"localhost\"
user_handle = {zero32}
"
        );
        let parse_error = toml::from_str::<StoreFile>(&bad_toml).unwrap_err();
        assert!(
            parse_error.message().contains("register_passkey"),
            "{parse_error}"
        );
        std::fs::write(&path, &bad_toml).unwrap();
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(matches!(err, ApprovalError::Toml { .. }));
        assert_eq!(
            err.to_string(),
            "approval TOML error: TOML parse error at line 1, column 1"
        );
    }

    // 20. Legacy TOML (flat payment shape) still loads cleanly ──────────────────

    #[test]
    fn legacy_payment_toml_loads_cleanly_after_registerpasskey_addition() {
        // Regression guard: the RegisterPasskey arm must not break legacy flat-
        // field TOML files that have no sub-tables.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let legacy_toml = "\
[[pending]]
approval_nonce = \"BBBBBBBBBBBBBBBBBBBBBB\"
envelope_xdr_b64 = \"dGVzdC1lbnZlbG9wZQ\"
envelope_sha256_hex = \"aabbcc\"
summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"
summary_amount_stroops = 500000
summary_asset = \"XLM\"
summary_simulated_fee_stroops = 200
summary_simulated_seq_num = 99
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999
";
        std::fs::write(&path, legacy_toml).unwrap();

        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(store.entries.len(), 1);
        let entry = &store.entries[0];
        assert!(
            matches!(entry.kind, ApprovalKind::PaymentSimulated { .. }),
            "legacy TOML must still load as PaymentSimulated after RegisterPasskey addition"
        );
        // Confirm the entry has no stray passkey/registration fields set.
        assert!(entry.passkey_assertion.is_none());
        assert!(entry.attestation_blob_b64.is_none());
    }

    // ── ClaimSimulated: construction, serde round-trip, contamination ─────────

    /// Valid claimable-balance strkey (`B` + 57 base32 chars, 58 total): the
    /// `stellar_strkey::ClaimableBalance::V0` rendering of the `0xAB`-repeated
    /// hash encoded by [`valid_balance_id_hex72`].
    const VALID_BALANCE_ID_STRKEY: &str =
        "BAAKXK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK6UVM";

    /// Valid 72-hex balance id: `00000000` V0 discriminant + 64-hex hash.
    fn valid_balance_id_hex72() -> String {
        format!("00000000{}", "ab".repeat(32))
    }

    fn make_claim_entry(ttl_ms: u64) -> PendingApproval {
        PendingApproval::new_claim_pending(
            "b64xdr".to_owned(),
            b"fake-claim-xdr",
            valid_balance_id_hex72(),
            VALID_BALANCE_ID_STRKEY.to_owned(),
            "XLM".to_owned(),
            50_000_000,
            VALID_SUMMARY_TO.to_owned(),
            200,
            777,
            "1000".to_owned(),
            ttl_ms,
        )
        .unwrap()
    }

    #[test]
    fn claim_simulated_kind_name() {
        let entry = make_claim_entry(DEFAULT_TTL_MS);
        assert_eq!(entry.kind.kind_name(), "ClaimSimulated");
    }

    #[test]
    fn claim_simulated_serialise_roundtrip() {
        // Serialise a ClaimSimulated entry to TOML, confirm it uses the
        // claim_simulated sub-table (not flat PaymentSimulated fields), then
        // reload and assert field-for-field identity.
        let entry = make_claim_entry(DEFAULT_TTL_MS);
        let sf = StoreFile {
            payment_recovery: Vec::new(),
            pending: vec![entry.clone()],
        };
        let toml_str = toml::to_string_pretty(&sf).unwrap();

        assert!(
            toml_str.contains("claim_simulated"),
            "ClaimSimulated serialisation must contain 'claim_simulated' sub-table: {toml_str}"
        );
        assert!(
            !toml_str.contains("summary_to"),
            "ClaimSimulated serialisation must not contain the PaymentSimulated \
             'summary_to' flat field: {toml_str}"
        );

        let sf2: StoreFile = toml::from_str(&toml_str).unwrap();
        assert_eq!(sf2.pending.len(), 1);
        let loaded = &sf2.pending[0];
        assert_eq!(loaded.approval_nonce, entry.approval_nonce);
        let ApprovalKind::ClaimSimulated {
            ref summary_balance_id_hex72,
            ref summary_balance_id_strkey,
            ref summary_asset,
            summary_amount_stroops,
            ref summary_source,
            summary_simulated_fee_stroops,
            summary_simulated_seq_num,
            ..
        } = loaded.kind
        else {
            panic!("expected ClaimSimulated kind, got {:?}", loaded.kind);
        };
        assert_eq!(summary_balance_id_hex72, &valid_balance_id_hex72());
        assert_eq!(summary_balance_id_strkey, VALID_BALANCE_ID_STRKEY);
        assert_eq!(summary_asset.as_deref(), Some("XLM"));
        assert_eq!(summary_amount_stroops, Some(50_000_000));
        assert_eq!(summary_source, VALID_SUMMARY_TO);
        assert_eq!(summary_simulated_fee_stroops, 200);
        assert_eq!(summary_simulated_seq_num, 777);
    }

    #[test]
    fn claim_simulated_disk_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = make_claim_entry(DEFAULT_TTL_MS);
            let n = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            n
        };

        let store2 = PendingApprovalStore::open(path).unwrap();
        let loaded = store2.get(&nonce).unwrap();
        assert!(
            matches!(loaded.kind, ApprovalKind::ClaimSimulated { .. }),
            "reloaded entry must be ClaimSimulated"
        );
    }

    #[test]
    fn record_attestation_succeeds_on_claim_simulated() {
        // record_attestation must accept a ClaimSimulated entry (shared
        // envelope-hash HMAC path with PaymentSimulated).
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_claim_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_attestation(&nonce, [0x11u8; 32], AttestedApprover::Local)
            .unwrap();
        let loaded = store.get(&nonce).unwrap();
        assert!(
            loaded.attestation_blob_b64.is_some(),
            "attestation blob must be recorded on the ClaimSimulated entry"
        );
    }

    #[test]
    fn tampered_claim_simulated_with_summary_to_rejected() {
        // A claim_simulated sub-table entry that also carries the stray
        // PaymentSimulated `summary_to` flat field must be rejected on open.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let balance_id_hex72 = valid_balance_id_hex72();
        let toml = format!(
            "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999
summary_to = \"{VALID_SUMMARY_TO}\"

[pending.claim_simulated]
envelope_xdr_b64 = \"dGVzdA\"
envelope_sha256_hex = \"aabbcc\"
summary_balance_id_hex72 = \"{balance_id_hex72}\"
summary_balance_id_strkey = \"{VALID_BALANCE_ID_STRKEY}\"
summary_asset = \"XLM\"
summary_amount_stroops = 1000000
summary_source = \"{VALID_SUMMARY_TO}\"
summary_simulated_fee_stroops = 200
summary_simulated_seq_num = 99
"
        );
        write_tampered(&path, &toml);
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "ClaimSimulated + summary_to contamination must be rejected: {err:?}"
        );
    }

    // record_passkey_registration: already-attested guard ──────────────────────

    #[test]
    fn record_passkey_registration_already_attested_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_register_passkey_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        store
            .record_passkey_registration(&nonce, make_registration_input())
            .unwrap();

        let err = store
            .record_passkey_registration(&nonce, make_registration_input())
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::AlreadyAttested),
            "second record_passkey_registration call must return AlreadyAttested: {err:?}"
        );
    }

    // Tamper: RegisterPasskey on disk with invalid rp_id (control char) ─────────

    #[test]
    fn tampered_on_disk_register_passkey_invalid_rp_id_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        // rp_id contains a null byte — must be rejected on reload.
        let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.register_passkey]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
rp_id = \"local\u{0000}host\"
user_handle = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
";
        write_tampered(&path, toml);
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "RegisterPasskey with control-char rp_id must be rejected: {err:?}"
        );
    }

    // kind_name returns "RegisterPasskey" ──────────────────────────────────────

    #[test]
    fn register_passkey_kind_name() {
        let entry = make_register_passkey_entry(DEFAULT_TTL_MS);
        assert_eq!(entry.kind.kind_name(), "RegisterPasskey");
    }

    // record_passkey_registration persists to disk and reloads ─────────────────

    #[test]
    fn record_passkey_registration_persists_to_disk() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = make_register_passkey_entry(DEFAULT_TTL_MS);
            let n = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            store
                .record_passkey_registration(&n, make_registration_input())
                .unwrap();
            n
        }; // lock released

        let store2 = PendingApprovalStore::open(path).unwrap();
        let loaded = store2.get(&nonce).unwrap();
        if let ApprovalKind::RegisterPasskey {
            ref registration_input,
            ..
        } = loaded.kind
        {
            assert!(
                registration_input.is_some(),
                "registration_input must be Some after persist-and-reload"
            );
            let ri = registration_input.as_ref().unwrap();
            assert_eq!(ri.credential_id, vec![0xABu8; 32]);
        } else {
            panic!("expected RegisterPasskey kind after reload");
        }
    }

    // ── IP-literal rp_id rejection ───────────────────────────────────────────

    /// `validate_sign_with_passkey_invariants` rejects IPv4 rp_id literals.
    #[test]
    fn sign_with_passkey_rejects_ipv4_rp_id() {
        let cred_id = vec![0u8; 16];
        let rule_ids = vec![0u32];
        let redacted = "CAAAA...AAAAA".to_owned();
        let err =
            validate_sign_with_passkey_invariants(&cred_id, &rule_ids, &redacted, "127.0.0.1")
                .unwrap_err();
        assert_eq!(err, RP_ID_IP_LITERAL_REASON);
    }

    /// `validate_sign_with_passkey_invariants` rejects IPv6 rp_id literals.
    #[test]
    fn sign_with_passkey_rejects_ipv6_rp_id() {
        let cred_id = vec![0u8; 16];
        let rule_ids = vec![0u32];
        let redacted = "CAAAA...AAAAA".to_owned();
        let err = validate_sign_with_passkey_invariants(&cred_id, &rule_ids, &redacted, "::1")
            .unwrap_err();
        assert_eq!(err, RP_ID_IP_LITERAL_REASON);
    }

    /// `validate_sign_with_passkey_invariants` rejects non-loopback IPv4.
    #[test]
    fn sign_with_passkey_rejects_nonloopback_ipv4_rp_id() {
        let cred_id = vec![0u8; 16];
        let rule_ids = vec![0u32];
        let redacted = "CAAAA...AAAAA".to_owned();
        let err =
            validate_sign_with_passkey_invariants(&cred_id, &rule_ids, &redacted, "192.168.1.1")
                .unwrap_err();
        assert_eq!(err, RP_ID_IP_LITERAL_REASON);
    }

    /// `validate_sign_with_passkey_invariants` accepts `"localhost"`.
    #[test]
    fn sign_with_passkey_accepts_localhost_rp_id() {
        let cred_id = vec![0u8; 16];
        let rule_ids = vec![0u32];
        let redacted = "CAAAA...AAAAA".to_owned();
        validate_sign_with_passkey_invariants(&cred_id, &rule_ids, &redacted, "localhost")
            .expect("localhost must be accepted as rp_id");
    }

    /// `validate_sign_with_passkey_invariants` accepts a production hostname.
    #[test]
    fn sign_with_passkey_accepts_domain_rp_id() {
        let cred_id = vec![0u8; 16];
        let rule_ids = vec![0u32];
        let redacted = "CAAAA...AAAAA".to_owned();
        validate_sign_with_passkey_invariants(&cred_id, &rule_ids, &redacted, "wallet.example.com")
            .expect("production hostname must be accepted as rp_id");
    }

    /// `validate_register_passkey_invariants` rejects IPv4 rp_id literals.
    #[test]
    fn register_passkey_rejects_ipv4_rp_id() {
        let redacted = "CAAAA...AAAAA".to_owned();
        let rule_ids = vec![0u32];
        let err =
            validate_register_passkey_invariants(&redacted, &rule_ids, "127.0.0.1").unwrap_err();
        assert_eq!(err, RP_ID_IP_LITERAL_REASON);
    }

    /// `validate_register_passkey_invariants` rejects IPv6 rp_id literals.
    #[test]
    fn register_passkey_rejects_ipv6_rp_id() {
        let redacted = "CAAAA...AAAAA".to_owned();
        let rule_ids = vec![0u32];
        let err = validate_register_passkey_invariants(&redacted, &rule_ids, "::1").unwrap_err();
        assert_eq!(err, RP_ID_IP_LITERAL_REASON);
    }

    /// `validate_register_passkey_invariants` accepts `"localhost"`.
    #[test]
    fn register_passkey_accepts_localhost_rp_id() {
        let redacted = "CAAAA...AAAAA".to_owned();
        let rule_ids = vec![0u32];
        validate_register_passkey_invariants(&redacted, &rule_ids, "localhost")
            .expect("localhost must be accepted as rp_id");
    }

    /// `validate_register_passkey_invariants` accepts a LDH-label hostname.
    #[test]
    fn register_passkey_accepts_ldh_domain_rp_id() {
        let redacted = "CAAAA...AAAAA".to_owned();
        let rule_ids = vec![0u32];
        validate_register_passkey_invariants(&redacted, &rule_ids, "a-b.c")
            .expect("LDH-label hostname must be accepted as rp_id");
    }

    // ── TrustlineClawbackOptIn: serde round-trip + store record/lookup ────────

    const TESTNET_USDC_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
    const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

    /// Happy-path: `new_trustline_clawback_opt_in_pending` constructs a valid
    /// entry and the serde round-trip (via TOML persist + reload) yields the
    /// same `network`, `code`, and `issuer`.
    #[test]
    fn trustline_clawback_opt_in_serde_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
                TESTNET_PASSPHRASE.to_owned(),
                "USDC".to_owned(),
                TESTNET_USDC_ISSUER.to_owned(),
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            )
            .unwrap();
            let n = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            n
        }; // store dropped — lock released

        let store2 = PendingApprovalStore::open(path).unwrap();
        let found = store2.get(&nonce).unwrap();
        if let ApprovalKind::TrustlineClawbackOptIn {
            network,
            code,
            issuer,
        } = &found.kind
        {
            assert_eq!(network, TESTNET_PASSPHRASE);
            assert_eq!(code, "USDC");
            assert_eq!(issuer, TESTNET_USDC_ISSUER);
        } else {
            panic!("expected TrustlineClawbackOptIn kind, got {:?}", found.kind);
        }
    }

    /// The clawback opt-in gate MUST HMAC-VERIFY the attestation blob against the
    /// keyring key, not merely check presence. A blob attested with the correct
    /// key verifies; a forged blob, a wrong-key blob, and a wrong
    /// `(network, code, issuer)` all fail. A presence-only check would clear
    /// the gate on any `Some(_)` blob, letting any writer of the profile store
    /// file forge consent.
    #[test]
    fn verify_attested_trustline_clawback_opt_in_rejects_forged_and_wrong_key() {
        use crate::approval::attestation::{
            compute_attestation_v4, compute_trustline_clawback_opt_in_digest,
        };

        let real_key: [u8; 32] = [0x11; 32];
        let wrong_key: [u8; 32] = [0x22; 32];
        let network = "stellar:testnet";
        let code = "USDC";
        let issuer = TESTNET_USDC_ISSUER;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path).unwrap();
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            network.to_owned(),
            code.to_owned(),
            issuer.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let process_uid = entry.process_uid.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let now = 1u64; // not expired (TTL is in the future)

        // Pre-attestation: no blob → gate stays closed.
        assert!(
            !store.verify_attested_trustline_clawback_opt_in(
                &real_key,
                &crate::approval::AttestationBinding::new("clawback-profile", "stellar:testnet"),
                network,
                code,
                issuer,
                now
            ),
            "unattested opt-in must NOT clear the gate"
        );

        // Attest with the REAL key over the canonical digest.
        let digest = compute_trustline_clawback_opt_in_digest(network, code, issuer);
        let real_blob = compute_attestation_v4(
            &real_key,
            &crate::approval::AttestationBinding::new("clawback-profile", "stellar:testnet"),
            &nonce,
            &digest,
            &process_uid,
            &store.get(&nonce).unwrap().attested_lifetime(),
            &AttestedApprover::Local,
        );
        store
            .record_trustline_clawback_opt_in_attestation(
                &nonce,
                real_blob,
                AttestedApprover::Local,
            )
            .unwrap();

        // Correct key → verifies.
        assert!(
            store.verify_attested_trustline_clawback_opt_in(
                &real_key,
                &crate::approval::AttestationBinding::new("clawback-profile", "stellar:testnet"),
                network,
                code,
                issuer,
                now
            ),
            "opt-in attested with the real key MUST verify"
        );

        assert!(!store.verify_attested_trustline_clawback_opt_in(
            &real_key,
            &crate::approval::AttestationBinding::new("other", "stellar:testnet"),
            network,
            code,
            issuer,
            now
        ));
        // Wrong key → rejected (the core forged-consent defence).
        assert!(
            !store.verify_attested_trustline_clawback_opt_in(
                &wrong_key,
                &crate::approval::AttestationBinding::new("clawback-profile", "stellar:testnet"),
                network,
                code,
                issuer,
                now
            ),
            "a blob verified under the WRONG key must be rejected"
        );

        // Wrong (network, code, issuer) → digest differs → rejected.
        assert!(
            !store.verify_attested_trustline_clawback_opt_in(
                &real_key,
                &crate::approval::AttestationBinding::new("clawback-profile", "stellar:testnet"),
                network,
                "EURC",
                issuer,
                now
            ),
            "a different asset code must not match the attested digest"
        );

        // A blob forged with an attacker-held key (not the wallet keyring key)
        // fails verification — the core forged-consent defence. (The record API
        // refuses re-attestation, so an attacker's only avenue is a hand-written
        // store file with a self-keyed blob; this models that with a fresh entry
        // whose blob is computed over its OWN nonce/uid under the wrong key.)
        let dir2 = TempDir::new().unwrap();
        let mut forged_store =
            PendingApprovalStore::open(dir2.path().join("default.toml")).unwrap();
        let forged_entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            network.to_owned(),
            code.to_owned(),
            issuer.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let forged_nonce = forged_entry.approval_nonce.clone();
        let forged_uid = forged_entry.process_uid.clone();
        let attacker_blob = compute_attestation_v4(
            &wrong_key,
            &crate::approval::AttestationBinding::new("clawback-profile", "stellar:testnet"),
            &forged_nonce,
            &digest,
            &forged_uid,
            &forged_entry.attested_lifetime(),
            &AttestedApprover::Local,
        );
        forged_store.insert(forged_entry, TEST_NOW_MS).unwrap();
        forged_store
            .record_trustline_clawback_opt_in_attestation(
                &forged_nonce,
                attacker_blob,
                AttestedApprover::Local,
            )
            .unwrap();
        assert!(
            !forged_store.verify_attested_trustline_clawback_opt_in(
                &real_key,
                &crate::approval::AttestationBinding::new("clawback-profile", "stellar:testnet"),
                network,
                code,
                issuer,
                now
            ),
            "a blob forged with a non-keyring key must be rejected under the real key"
        );
    }

    // ── ToolsetFirstInvokeGate construction + validation ────────────────────────

    fn make_toolset_gate_entry(ttl_ms: u64) -> PendingApproval {
        PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            "XLM".to_owned(),
            0_i64,
            10_000_000_i64,
            "1000".to_owned(),
            ttl_ms,
        )
        .unwrap()
    }

    #[test]
    fn new_toolset_first_invoke_gate_pending_happy_path() {
        let entry = make_toolset_gate_entry(DEFAULT_TTL_MS);
        assert!(
            matches!(entry.kind, ApprovalKind::ToolsetFirstInvokeGate { .. }),
            "new_toolset_first_invoke_gate_pending must yield ToolsetFirstInvokeGate kind"
        );
        assert_eq!(entry.approval_nonce.len(), EXPECTED_NONCE_LEN);
        assert!(entry.attestation_blob_b64.is_none());
        assert!(entry.passkey_assertion.is_none());
        if let ApprovalKind::ToolsetFirstInvokeGate {
            ref toolset_name,
            ref install_id,
            ref package_version,
            ref package_shasum,
            ref capability,
            ref destination,
            ref asset,
            amount_min_stroops,
            amount_max_stroops,
        } = entry.kind
        {
            assert_eq!(toolset_name, "my-toolset");
            assert_eq!(install_id, &"a".repeat(32));
            assert_eq!(package_version, "1.0.0");
            assert_eq!(package_shasum, &"d".repeat(64));
            assert_eq!(capability, "sign-payment");
            assert_eq!(destination, VALID_SUMMARY_TO);
            assert_eq!(asset, "XLM");
            assert_eq!(amount_min_stroops, 0);
            assert_eq!(amount_max_stroops, 10_000_000);
        }
    }

    #[test]
    fn toolset_gate_kind_name_is_correct() {
        let entry = make_toolset_gate_entry(DEFAULT_TTL_MS);
        assert_eq!(entry.kind.kind_name(), "ToolsetFirstInvokeGate");
    }

    #[test]
    fn toolset_gate_rejects_empty_toolset_name() {
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            String::new(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            "XLM".to_owned(),
            0,
            1_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "empty toolset_name must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_rejects_toolset_name_with_uppercase() {
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            "My-Toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            "XLM".to_owned(),
            0,
            1_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "uppercase toolset_name must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_rejects_overlong_toolset_name() {
        let long_name = "a".repeat(65);
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            long_name,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            "XLM".to_owned(),
            0,
            1_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "overlong toolset_name must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_rejects_empty_capability() {
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            String::new(),
            VALID_SUMMARY_TO.to_owned(),
            "XLM".to_owned(),
            0,
            1_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "empty capability must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_rejects_capability_with_space() {
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            "XLM".to_owned(),
            0,
            1_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "space in capability must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_rejects_invalid_destination() {
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            "not-a-strkey".to_owned(),
            "XLM".to_owned(),
            0,
            1_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "invalid destination must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_rejects_invalid_asset() {
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            "not-valid-asset".to_owned(),
            0,
            1_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "invalid asset must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_rejects_negative_min_stroops() {
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            "XLM".to_owned(),
            -1_i64,
            1_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "negative amount_min_stroops must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_rejects_zero_max_stroops() {
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            "XLM".to_owned(),
            0_i64,
            0_i64,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "zero amount_max_stroops must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_rejects_min_greater_than_max() {
        let err = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            "XLM".to_owned(),
            10_000_i64,
            5_000_i64,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "min > max stroops must return Invalid: {err:?}"
        );
    }

    #[test]
    fn toolset_gate_accepts_non_xlm_asset() {
        let result = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            VALID_SUMMARY_TO.to_owned(),
            format!("USDC:{VALID_SUMMARY_TO}"),
            0_i64,
            1_000_000_i64,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        );
        assert!(
            result.is_ok(),
            "valid code:issuer asset must be accepted: {:?}",
            result
        );
        if let ApprovalKind::ToolsetFirstInvokeGate { ref asset, .. } = result.unwrap().kind {
            assert_eq!(asset, &format!("USDC:{VALID_SUMMARY_TO}"));
        }
    }

    /// `destination` also accepts a C-strkey (Package D, GH issue #8):
    /// `sign-rule-create`'s gated resolver repurposes this field to carry
    /// the smart-account contract being proposed against. `asset` uses the
    /// same code:issuer-shaped sentinel as
    /// `stellar_agent_toolsets_runtime::matrix::SIGN_RULE_CREATE_ASSET_SENTINEL`.
    #[test]
    fn toolset_gate_accepts_c_strkey_destination() {
        let smart_account = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let result = PendingApproval::new_toolset_first_invoke_gate_pending(
            "rule-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-rule-create".to_owned(),
            smart_account.to_owned(),
            format!("RULECREATE:{VALID_SUMMARY_TO}"),
            0_i64,
            1_i64,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        );
        assert!(
            result.is_ok(),
            "C-strkey destination must be accepted: {result:?}"
        );
        if let ApprovalKind::ToolsetFirstInvokeGate {
            ref destination, ..
        } = result.unwrap().kind
        {
            assert_eq!(destination, smart_account);
        }
    }

    #[test]
    fn toolset_gate_serde_roundtrip_through_store() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = make_toolset_gate_entry(DEFAULT_TTL_MS);
            let n = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            n
        };

        let store2 = PendingApprovalStore::open(path).unwrap();
        let loaded = store2.get(&nonce).unwrap();
        assert!(
            matches!(loaded.kind, ApprovalKind::ToolsetFirstInvokeGate { .. }),
            "reloaded entry must be ToolsetFirstInvokeGate"
        );
        if let ApprovalKind::ToolsetFirstInvokeGate {
            ref toolset_name,
            ref install_id,
            ref package_version,
            ref package_shasum,
            ref capability,
            ref destination,
            ref asset,
            amount_min_stroops,
            amount_max_stroops,
        } = loaded.kind
        {
            assert_eq!(toolset_name, "my-toolset");
            assert_eq!(install_id, &"a".repeat(32));
            assert_eq!(package_version, "1.0.0");
            assert_eq!(package_shasum, &"d".repeat(64));
            assert_eq!(capability, "sign-payment");
            assert_eq!(destination, VALID_SUMMARY_TO);
            assert_eq!(asset, "XLM");
            assert_eq!(amount_min_stroops, 0);
            assert_eq!(amount_max_stroops, 10_000_000);
        }
    }

    #[test]
    fn toolset_gate_toml_contains_sub_table_key() {
        let entry = make_toolset_gate_entry(DEFAULT_TTL_MS);
        let sf = StoreFile {
            payment_recovery: Vec::new(),
            pending: vec![entry],
        };
        let toml_str = toml::to_string_pretty(&sf).unwrap();
        assert!(
            toml_str.contains("toolset_first_invoke_gate"),
            "ToolsetFirstInvokeGate serialisation must contain 'toolset_first_invoke_gate' key: {toml_str}"
        );
        assert!(
            !toml_str.contains("envelope_xdr_b64"),
            "ToolsetFirstInvokeGate serialisation must not contain PaymentSimulated fields: {toml_str}"
        );
        assert!(
            !toml_str.contains("sign_with_passkey"),
            "ToolsetFirstInvokeGate serialisation must not contain SignWithPasskey sub-table: {toml_str}"
        );
    }

    #[test]
    fn toolset_gate_debug_redacts_destination() {
        let entry = make_toolset_gate_entry(DEFAULT_TTL_MS);
        let debug = format!("{:?}", entry.kind);
        assert!(
            !debug.contains(VALID_SUMMARY_TO),
            "full destination G-strkey must not appear in ToolsetFirstInvokeGate Debug: {debug}"
        );
        assert!(
            debug.contains("destination_redacted"),
            "ToolsetFirstInvokeGate Debug must include 'destination_redacted' field: {debug}"
        );
    }

    #[test]
    fn tampered_on_disk_toolset_gate_cross_kind_contamination_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let toml = format!(
            "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999
summary_to = \"{VALID_SUMMARY_TO}\"

[pending.toolset_first_invoke_gate]
toolset_name = \"my-toolset\"
capability = \"sign-payment\"
destination = \"{VALID_SUMMARY_TO}\"
asset = \"XLM\"
amount_min_stroops = 0
amount_max_stroops = 1000000
"
        );
        write_tampered(&path, &toml);
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
            ),
            "ToolsetFirstInvokeGate + summary_to contamination must be rejected: {err:?}"
        );
    }

    // ── is_expired boundary conditions ───────────────────────────────────────

    #[test]
    fn is_expired_at_exact_expiry_time_returns_true() {
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let expiry = entry.expires_at_unix_ms;
        // The contract: expires_at_unix_ms <= now means expired.
        // At now == expiry, the entry is expired.
        assert!(
            entry.is_expired(expiry),
            "entry must be expired when now == expires_at_unix_ms"
        );
    }

    #[test]
    fn is_expired_one_ms_before_expiry_returns_false() {
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let expiry = entry.expires_at_unix_ms;
        // One millisecond before expiry, not yet expired.
        if expiry > 0 {
            assert!(
                !entry.is_expired(expiry - 1),
                "entry must NOT be expired when now == expires_at_unix_ms - 1"
            );
        }
    }

    // ── len / is_empty contract ───────────────────────────────────────────────

    #[test]
    fn store_len_and_is_empty_track_insertions_and_removals() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        assert!(store.is_empty(), "new store must be empty");
        assert_eq!(store.len(), 0);

        let e1 = make_payment_entry(DEFAULT_TTL_MS);
        let n1 = e1.approval_nonce.clone();
        store.insert(e1, TEST_NOW_MS).unwrap();
        assert!(!store.is_empty());
        assert_eq!(store.len(), 1);

        let e2 = make_passkey_entry(DEFAULT_TTL_MS);
        store.insert(e2, TEST_NOW_MS).unwrap();
        assert_eq!(store.len(), 2);

        store.remove(&n1).unwrap();
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());
    }

    // ── gc_expired with zero expired entries does not persist ─────────────────

    #[test]
    fn gc_expired_with_no_expired_entries_returns_zero() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        store
            .insert(make_payment_entry(DEFAULT_TTL_MS), TEST_NOW_MS)
            .unwrap();
        store
            .insert(make_passkey_entry(DEFAULT_TTL_MS), TEST_NOW_MS)
            .unwrap();

        // now = 1 → nothing expired (all entries have large expiry timestamps).
        let removed = store.gc_expired(1).unwrap();
        assert_eq!(
            removed, 0,
            "gc_expired must return 0 when nothing is expired"
        );
        assert_eq!(
            store.len(),
            2,
            "no entries must be removed when nothing expired"
        );
    }

    // ── record_attestation: WrongKind on TrustlineClawbackOptIn ──────────────

    #[test]
    fn record_attestation_wrong_kind_on_trustline() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let err = store
            .record_attestation(&nonce, [0x42u8; 32], AttestedApprover::Local)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::WrongKind {
                    expected: "PaymentSimulated, ClaimSimulated, TrustlineSimulated, MppChargeSimulated, or X402Payment",
                    actual: "TrustlineClawbackOptIn"
                }
            ),
            "record_attestation on TrustlineClawbackOptIn must return WrongKind: {err:?}"
        );
    }

    // ── record_trustline_clawback_opt_in_attestation: error paths ────────────

    #[test]
    fn record_trustline_clawback_opt_in_attestation_not_found() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let err = store
            .record_trustline_clawback_opt_in_attestation(
                "no-such-nonce",
                [0u8; 32],
                AttestedApprover::Local,
            )
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::NotFound),
            "expected NotFound, got {err:?}"
        );
    }

    #[test]
    fn record_trustline_clawback_opt_in_attestation_expired_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            1, // 1 ms TTL
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(5));

        let err = store
            .record_trustline_clawback_opt_in_attestation(
                &nonce,
                [0u8; 32],
                AttestedApprover::Local,
            )
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Expired),
            "expected Expired, got {err:?}"
        );
    }

    #[test]
    fn record_trustline_clawback_opt_in_attestation_wrong_kind_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let err = store
            .record_trustline_clawback_opt_in_attestation(
                &nonce,
                [0x42u8; 32],
                AttestedApprover::Local,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::WrongKind {
                    expected: "TrustlineClawbackOptIn",
                    actual: "PaymentSimulated"
                }
            ),
            "expected WrongKind, got {err:?}"
        );
    }

    #[test]
    fn record_trustline_clawback_opt_in_attestation_already_attested_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        store
            .record_trustline_clawback_opt_in_attestation(
                &nonce,
                [0x42u8; 32],
                AttestedApprover::Local,
            )
            .unwrap();

        let err = store
            .record_trustline_clawback_opt_in_attestation(
                &nonce,
                [0x43u8; 32],
                AttestedApprover::Local,
            )
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::AlreadyAttested),
            "second attestation call must return AlreadyAttested: {err:?}"
        );
    }

    // ── has_attested_trustline_clawback_opt_in: detailed gating checks ────────

    #[test]
    fn has_attested_opt_in_returns_false_for_unattested_entry() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, TEST_NOW_MS).unwrap();

        // No attestation blob set yet.
        assert!(
            !store.has_attested_trustline_clawback_opt_in(
                TESTNET_PASSPHRASE,
                "USDC",
                TESTNET_USDC_ISSUER,
                1,
            ),
            "unattested entry must not satisfy has_attested check"
        );
    }

    #[test]
    fn has_attested_opt_in_returns_false_for_wrong_triple() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_trustline_clawback_opt_in_attestation(
                &nonce,
                [0x42u8; 32],
                AttestedApprover::Local,
            )
            .unwrap();

        // Different code → no match.
        assert!(
            !store.has_attested_trustline_clawback_opt_in(
                TESTNET_PASSPHRASE,
                "EURC",
                TESTNET_USDC_ISSUER,
                1,
            ),
            "different code must not match the attested entry"
        );

        // Different network → no match.
        assert!(
            !store.has_attested_trustline_clawback_opt_in(
                "Public Global Stellar Network ; September 2015",
                "USDC",
                TESTNET_USDC_ISSUER,
                1,
            ),
            "different network must not match the attested entry"
        );
    }

    #[test]
    fn has_attested_opt_in_returns_false_for_expired_entry() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let expiry = entry.expires_at_unix_ms;
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_trustline_clawback_opt_in_attestation(
                &nonce,
                [0x42u8; 32],
                AttestedApprover::Local,
            )
            .unwrap();

        // now >= expiry → entry is expired, gate must stay closed.
        assert!(
            !store.has_attested_trustline_clawback_opt_in(
                TESTNET_PASSPHRASE,
                "USDC",
                TESTNET_USDC_ISSUER,
                expiry, // exactly at expiry
            ),
            "expired attested entry must not satisfy has_attested check"
        );
    }

    #[test]
    fn has_attested_opt_in_returns_true_for_valid_attested_entry() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_trustline_clawback_opt_in_attestation(
                &nonce,
                [0x42u8; 32],
                AttestedApprover::Local,
            )
            .unwrap();

        assert!(
            store.has_attested_trustline_clawback_opt_in(
                TESTNET_PASSPHRASE,
                "USDC",
                TESTNET_USDC_ISSUER,
                1, // well before expiry
            ),
            "valid attested non-expired entry must satisfy has_attested check"
        );
    }

    // ── record_passkey_assertion: NotFound path ───────────────────────────────

    #[test]
    fn record_passkey_assertion_not_found() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let err = store
            .record_passkey_assertion("no-such-nonce", make_assertion())
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::NotFound),
            "expected NotFound, got {err:?}"
        );
    }

    // ── record_passkey_registration: Expired path ─────────────────────────────

    #[test]
    fn record_passkey_registration_expired_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_register_passkey_entry(1); // 1 ms TTL
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(5));

        let err = store
            .record_passkey_registration(&nonce, make_registration_input())
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Expired),
            "expected Expired, got {err:?}"
        );
    }

    // ── record_passkey_assertion: Expired path ────────────────────────────────

    #[test]
    fn record_passkey_assertion_expired_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_passkey_entry(1); // 1 ms TTL
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(5));

        let err = store
            .record_passkey_assertion(&nonce, make_assertion())
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Expired),
            "expected Expired, got {err:?}"
        );
    }

    // ── Refused values stay out of every reason ───────────────────────────────

    const MARKER: &str = "credmarker7";

    /// Runs the toolset gate validator with one field replaced.
    fn toolset_gate_reason(
        name: &str,
        capability: &str,
        destination: &str,
        asset: &str,
        min: i64,
        max: i64,
    ) -> String {
        validate_toolset_first_invoke_gate_invariants(
            name,
            capability,
            destination,
            asset,
            min,
            max,
            DestinationCheck::Strict,
        )
        .unwrap_err()
    }

    fn assert_reason_exact(reason: &str, expected: &str, refused: &[&str]) {
        assert_eq!(reason, expected);
        for value in refused {
            assert!(!reason.contains(value), "{reason} repeats {value}");
        }
    }

    #[test]
    fn ip_literal_rp_ids_stay_out_of_the_reason() {
        let rule_ids = vec![0_u32];
        let redacted = "CAAAA...AAAAA";
        for address in ["192.0.2.77", "2001:db8::77"] {
            for reason in [
                validate_sign_with_passkey_invariants(&[0_u8; 16], &rule_ids, redacted, address)
                    .unwrap_err(),
                validate_register_passkey_invariants(redacted, &rule_ids, address).unwrap_err(),
            ] {
                assert_reason_exact(
                    &reason,
                    "rp_id must be a DNS name, not an IP address literal; use localhost for \
                     loopback.",
                    &[address],
                );
            }
        }
    }

    #[test]
    fn stored_field_deserializers_state_the_form_without_the_value() {
        type Plain = serde::de::value::StringDeserializer<serde::de::value::Error>;
        use serde::de::IntoDeserializer as _;
        let plain: Plain = format!("{MARKER}!").into_deserializer();
        assert_reason_exact(
            &deserialize_process_uid(plain).unwrap_err().to_string(),
            "process_uid must be numeric ASCII, a Windows SID, or non-unix-stub; repair the \
             pending approval record.",
            &[MARKER],
        );
        assert_reason_exact(
            &ConsumedOutcome::parse(MARKER).unwrap_err(),
            "Consumed.outcome must be confirmed or unknown; repair the pending approval record.",
            &[MARKER],
        );
        let value = || serde_json::Value::String(format!("{MARKER}!"));
        assert_reason_exact(
            &deserialize_opt_summary_to(value()).unwrap_err().to_string(),
            "summary_to must have the shape of a G account, M address or C contract; repair the \
             pending approval record.",
            &[MARKER],
        );
        assert_reason_exact(
            &deserialize_opt_summary_asset(value())
                .unwrap_err()
                .to_string(),
            "summary_asset must be XLM or a 1-12 character ASCII alphanumeric code followed by \
             a colon and a G-strkey; repair the pending approval record.",
            &[MARKER],
        );
    }

    #[test]
    fn toolset_gate_reasons_hold_no_refused_value() {
        let bad = format!("{MARKER}!");
        let (name, capability) = ("toolset", "sign-payment");
        assert_reason_exact(
            &toolset_gate_reason(&bad, capability, VALID_SUMMARY_TO, "XLM", 0, 1),
            "toolset_name must contain 1-64 characters from [a-z0-9-]; repair the pending \
             approval record.",
            &[MARKER],
        );
        assert_reason_exact(
            &toolset_gate_reason(name, &bad, VALID_SUMMARY_TO, "XLM", 0, 1),
            "capability must contain 1-64 characters from [a-z0-9-]; repair the pending \
             approval record.",
            &[MARKER],
        );
        assert_reason_exact(
            &toolset_gate_reason(name, capability, "creda_bad_value_mark7", "XLM", 0, 1),
            "a sign-payment destination must be a canonical G, M, or C address; repair \
             the pending approval record.",
            &["creda_bad_value_mark7", "creda", "mark7"],
        );
        assert_reason_exact(
            &toolset_gate_reason(
                name,
                "sign-rule-create",
                "creda_bad_value_mark7",
                "XLM",
                0,
                1,
            ),
            "destination must match ^[GC][A-Z2-7]{55}$; repair the pending approval record.",
            &["creda_bad_value_mark7", "creda", "mark7"],
        );
        for asset in [
            bad.clone(),
            format!("CODE:{MARKER}"),
            format!("CODETHIRTEENX:{VALID_SUMMARY_TO}"),
        ] {
            assert_reason_exact(
                &toolset_gate_reason(name, capability, VALID_SUMMARY_TO, &asset, 0, 1),
                APPROVAL_ASSET_REASON,
                &[MARKER, "CODETHIRTEENX"],
            );
        }
        assert_reason_exact(
            &toolset_gate_reason(name, capability, VALID_SUMMARY_TO, "XLM", -424_242, 1),
            "amount_min_stroops must be nonnegative; repair the pending approval record.",
            &["424242"],
        );
        assert_reason_exact(
            &toolset_gate_reason(name, capability, VALID_SUMMARY_TO, "XLM", 0, -424_242),
            "amount_max_stroops must be positive; repair the pending approval record.",
            &["424242"],
        );
        assert_reason_exact(
            &toolset_gate_reason(name, capability, VALID_SUMMARY_TO, "XLM", 424_243, 424_242),
            "amount_min_stroops must be no greater than amount_max_stroops; repair the pending \
             approval record.",
            &["424242", "424243"],
        );
    }

    #[test]
    fn clawback_reasons_hold_no_refused_value() {
        let network = "stellar:testnet";
        for code in ["CREDMARKER7CODE", "credmarker7"] {
            assert_reason_exact(
                &validate_trustline_clawback_opt_in_invariants(network, code, VALID_SUMMARY_TO)
                    .unwrap_err(),
                CLAWBACK_CODE_REASON,
                &[code],
            );
        }
        let issuer = format!("mark1{}mark2", "x".repeat(46));
        assert_reason_exact(
            &validate_trustline_clawback_opt_in_invariants(network, "USDC", &issuer).unwrap_err(),
            "issuer must match ^G[A-Z2-7]{55}$; repair the pending approval record.",
            &["mark1", "mark2"],
        );
    }

    #[test]
    fn claim_reasons_hold_no_refused_value() {
        let hex72 = "ab".repeat(36);
        let claim = |asset, amount, source| {
            validate_claim_simulated_invariants(
                &hex72,
                VALID_BALANCE_ID_STRKEY,
                Some(asset),
                Some(amount),
                source,
            )
            .unwrap_err()
        };
        assert_reason_exact(
            &claim("credmarker7!", 1, VALID_SUMMARY_TO),
            APPROVAL_ASSET_REASON,
            &[MARKER],
        );
        assert_reason_exact(
            &claim("XLM", -424_242, VALID_SUMMARY_TO),
            "amount_stroops must be strictly positive; repair the pending approval record.",
            &["424242"],
        );
        let source = format!("mark1{}mark2", "x".repeat(46));
        assert_reason_exact(
            &claim("XLM", 1, &source),
            "source must match ^G[A-Z2-7]{55}$; repair the pending approval record.",
            &["mark1", "mark2"],
        );
    }

    #[test]
    fn smart_account_shape_reasons_hold_no_refused_value() {
        for value in [
            "CAAAA...BBBB",
            "GAAAA...BBBBB",
            "C1AAA...BBBBB",
            "CAAAA---BBBBB",
            "CAAAA...BB!BB",
        ] {
            assert_reason_exact(
                &validate_smart_account_redacted(value).unwrap_err(),
                "smart_account_redacted must match ^C[A-Z2-7]{4}\\.\\.\\.[A-Z2-7]{5}$; repair \
                 the pending approval record.",
                &[value],
            );
        }
        let full = format!("mark1{}mark2", "x".repeat(46));
        assert_reason_exact(
            &validate_smart_account_full(&full).unwrap_err(),
            "smart_account must match ^C[A-Z2-7]{55}$; repair the pending approval record.",
            &["mark1", "mark2"],
        );
    }

    // ── redact_g_strkey: short string uses fallback ───────────────────────────

    #[test]
    fn redact_g_strkey_short_string_uses_redacted_placeholder() {
        assert_eq!(redact_g_strkey("tooshort"), "<redacted>");
    }

    // ── process_uid_is_valid: non-unix-stub path ──────────────────────────────

    #[test]
    fn process_uid_is_valid_accepts_non_unix_stub() {
        assert!(
            process_uid_is_valid("non-unix-stub"),
            "'non-unix-stub' must be accepted by process_uid_is_valid"
        );
    }

    #[test]
    fn process_uid_is_valid_accepts_numeric_uid() {
        assert!(process_uid_is_valid("0"), "uid '0' (root) must be accepted");
        assert!(process_uid_is_valid("1000"), "uid '1000' must be accepted");
        assert!(
            process_uid_is_valid("65534"),
            "uid '65534' (nobody) must be accepted"
        );
    }

    #[test]
    fn process_uid_is_valid_rejects_alpha_string() {
        assert!(
            !process_uid_is_valid("alice"),
            "'alice' must be rejected by process_uid_is_valid"
        );
    }

    #[test]
    fn process_uid_is_valid_rejects_empty_string() {
        assert!(
            !process_uid_is_valid(""),
            "empty string must be rejected by process_uid_is_valid"
        );
    }

    // ── windows_sid_is_valid: structural paths ────────────────────────────────

    #[test]
    fn windows_sid_is_valid_rejects_non_s_prefix() {
        assert!(
            !windows_sid_is_valid("X-1-5-21-100-200-300"),
            "SID must start with 'S-'"
        );
    }

    #[test]
    fn windows_sid_is_valid_rejects_too_few_numeric_parts() {
        // Needs >= 3 numeric parts after "S-".
        assert!(
            !windows_sid_is_valid("S-1-5"),
            "SID with fewer than 3 numeric parts must be rejected"
        );
    }

    #[test]
    fn windows_sid_is_valid_rejects_empty_part() {
        assert!(
            !windows_sid_is_valid("S-1-5--21-100-200-300"),
            "SID with empty part must be rejected"
        );
    }

    #[test]
    fn windows_sid_is_valid_rejects_alpha_in_numeric_part() {
        assert!(
            !windows_sid_is_valid("S-1-5-21-abc-200-300"),
            "SID with alpha in numeric part must be rejected"
        );
    }

    #[test]
    fn windows_sid_is_valid_accepts_valid_sid() {
        assert!(
            windows_sid_is_valid("S-1-5-21-1234567890-123456789-123456789-1001"),
            "canonical Windows SID must be accepted"
        );
    }

    // ── new_passkey_pending: IP-literal rp_id rejection ──────────────────────

    #[test]
    fn new_passkey_pending_rejects_ip_literal_rp_id() {
        let err = PendingApproval::new_passkey_pending(
            [0u8; 32],
            vec![0u8; 16],
            "CAAAA...BBBBB".to_owned(),
            vec![1],
            [0u8; 32],
            "127.0.0.1".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "IP-literal rp_id must return Invalid: {err:?}"
        );
        if let ApprovalError::Invalid { reason } = err {
            assert_eq!(reason, RP_ID_IP_LITERAL_REASON);
        }
    }

    // ── Multiple entries: get returns correct one ─────────────────────────────

    #[test]
    fn get_returns_correct_entry_when_multiple_present() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let e1 = make_payment_entry(DEFAULT_TTL_MS);
        let e2 = make_passkey_entry(DEFAULT_TTL_MS);
        let e3 = make_toolset_gate_entry(DEFAULT_TTL_MS);
        let n1 = e1.approval_nonce.clone();
        let n2 = e2.approval_nonce.clone();
        let n3 = e3.approval_nonce.clone();
        store.insert(e1, TEST_NOW_MS).unwrap();
        store.insert(e2, TEST_NOW_MS).unwrap();
        store.insert(e3, TEST_NOW_MS).unwrap();

        assert!(matches!(
            store.get(&n1).unwrap().kind,
            ApprovalKind::PaymentSimulated { .. }
        ));
        assert!(matches!(
            store.get(&n2).unwrap().kind,
            ApprovalKind::SignWithPasskey { .. }
        ));
        assert!(matches!(
            store.get(&n3).unwrap().kind,
            ApprovalKind::ToolsetFirstInvokeGate { .. }
        ));
        assert!(store.get("bogus-nonce").is_none());
    }

    // ── PendingApproval debug output for PaymentSimulated + attestation ───────

    #[test]
    fn pending_approval_debug_redacts_attestation_blob() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_attestation(&nonce, [0x42u8; 32], AttestedApprover::Local)
            .unwrap();

        let found = store.get(&nonce).unwrap();
        let debug = format!("{found:?}");
        assert!(
            debug.contains("Some(<set>)"),
            "attestation_blob_b64 must appear as 'Some(<set>)' in Debug: {debug}"
        );
        // The stored value is the URL_SAFE_NO_PAD encoding of the attestation
        // bytes; the FULL encoded string must be absent from Debug output. An
        // exact 43-character match cannot collide with the entry's other
        // base64url fields (nonce, envelope) in the same Debug string.
        let encoded = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
        assert!(
            !debug.contains(&encoded),
            "raw base64 attestation bytes must not appear in Debug: {debug}"
        );
    }

    // ── Trustline summary_memo TOML serialisation round-trip ─────────────────

    #[test]
    fn payment_simulated_with_memo_serialises_and_reloads() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"fake-xdr",
                VALID_SUMMARY_TO.to_owned(),
                5_000_000,
                "XLM".to_owned(),
                Some("invoice-001".to_owned()),
                200,
                99,
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            )
            .unwrap();
            let n = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            n
        };

        let store2 = PendingApprovalStore::open(path).unwrap();
        let loaded = store2.get(&nonce).unwrap();
        if let ApprovalKind::PaymentSimulated {
            ref summary_memo,
            summary_amount_stroops,
            ref summary_to,
            ..
        } = loaded.kind
        {
            assert_eq!(summary_memo.as_deref(), Some("invoice-001"));
            assert_eq!(summary_amount_stroops, 5_000_000);
            assert_eq!(summary_to.as_str(), VALID_SUMMARY_TO);
        } else {
            panic!("expected PaymentSimulated kind after reload");
        }
    }

    // ── TrustlineClawbackOptIn: construction rejects overlong network ─────────

    #[test]
    fn trustline_clawback_opt_in_rejects_overlong_network() {
        let long_network = "A".repeat(65);
        let err = PendingApproval::new_trustline_clawback_opt_in_pending(
            long_network,
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "expected Invalid for overlong network, got {err:?}"
        );
    }

    #[test]
    fn trustline_clawback_opt_in_rejects_empty_code() {
        let err = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            String::new(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "expected Invalid for empty code, got {err:?}"
        );
    }

    #[test]
    fn trustline_clawback_opt_in_rejects_overlong_code() {
        let err = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "TOOLONGCODE1234".to_owned(), // 15 chars, > 12
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "expected Invalid for overlong code, got {err:?}"
        );
    }

    // ── RegisterPasskey Debug output: redacts byte fields ────────────────────

    #[test]
    fn register_passkey_debug_redacts_byte_fields() {
        let entry = make_register_passkey_entry(DEFAULT_TTL_MS);
        let debug = format!("{:?}", entry.kind);
        // Byte lengths must appear, not raw bytes.
        assert!(
            debug.contains("csrf_token_len"),
            "Debug must show csrf_token_len: {debug}"
        );
        assert!(
            debug.contains("user_handle_len"),
            "Debug must show user_handle_len: {debug}"
        );
        // Raw byte values of [0x03u8; 32] (decimal 3) must not appear as an array.
        assert!(
            !debug.contains("csrf_token: ["),
            "Debug must NOT print raw csrf_token bytes: {debug}"
        );
        assert!(
            !debug.contains("user_handle: ["),
            "Debug must NOT print raw user_handle bytes: {debug}"
        );
        // registration_input starts None.
        assert!(
            debug.contains("registration_input: \"None\""),
            "Debug must show registration_input as None string: {debug}"
        );
    }

    // ── SignWithPasskey entry rp_id defaults to localhost on reload (legacy) ──

    #[test]
    fn sign_with_passkey_legacy_on_disk_rp_id_defaults_to_localhost() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        // An old on-disk entry without an explicit rp_id field.
        let toml = "\
[[pending]]
approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"
process_uid = \"1000\"
created_at_unix_ms = 1746000000000
expires_at_unix_ms = 9999999999999

[pending.sign_with_passkey]
auth_digest = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
credential_id = [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
smart_account_redacted = \"CAAAA...BBBBB\"
rule_ids = [1]
csrf_token = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
";
        std::fs::write(&path, toml).unwrap();

        let store = PendingApprovalStore::open(path).unwrap();
        let entry = store.get("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
        if let ApprovalKind::SignWithPasskey { ref rp_id, .. } = entry.kind {
            assert_eq!(
                rp_id, "localhost",
                "missing rp_id on legacy disk entry must default to 'localhost'"
            );
        } else {
            panic!("expected SignWithPasskey kind");
        }
    }

    /// Validates that `kind_name()` returns `"TrustlineClawbackOptIn"`.
    #[test]
    fn trustline_clawback_opt_in_kind_name() {
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        assert_eq!(entry.kind.kind_name(), "TrustlineClawbackOptIn");
    }

    /// Construction rejects an empty network passphrase.
    #[test]
    fn trustline_clawback_opt_in_rejects_empty_network() {
        let err = PendingApproval::new_trustline_clawback_opt_in_pending(
            String::new(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "expected Invalid, got {err:?}"
        );
    }

    /// Construction rejects a lowercase asset code (must be uppercase).
    #[test]
    fn trustline_clawback_opt_in_rejects_lowercase_code() {
        let err = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "usdc".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "expected Invalid for lowercase code, got {err:?}"
        );
    }

    /// Construction rejects an invalid issuer (not a valid G-strkey).
    #[test]
    fn trustline_clawback_opt_in_rejects_invalid_issuer() {
        let err = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            "not-a-strkey".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "expected Invalid for bad issuer, got {err:?}"
        );
    }

    /// An attested opt-in persists, and the store reopens with it: the gate's
    /// HMAC check reads the stored blob, so the reloaded entry must carry it.
    /// A pending entry beside it reloads too, since one unloadable entry
    /// fails the whole file.
    #[test]
    fn an_attested_trustline_clawback_opt_in_survives_a_reopen() {
        use crate::approval::attestation::{
            compute_attestation_v4, compute_trustline_clawback_opt_in_digest,
        };

        let key: [u8; 32] = [0x11; 32];
        let binding = crate::approval::AttestationBinding::new("clawback", "stellar:testnet");
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let (opt_in_nonce, other_nonce) = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let opt_in = PendingApproval::new_trustline_clawback_opt_in_pending(
                "stellar:testnet".to_owned(),
                "USDC".to_owned(),
                TESTNET_USDC_ISSUER.to_owned(),
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            )
            .unwrap();
            let other = make_payment_entry(DEFAULT_TTL_MS);
            let opt_in_nonce = opt_in.approval_nonce.clone();
            let other_nonce = other.approval_nonce.clone();
            let digest = compute_trustline_clawback_opt_in_digest(
                "stellar:testnet",
                "USDC",
                TESTNET_USDC_ISSUER,
            );
            let blob = compute_attestation_v4(
                &key,
                &binding,
                &opt_in_nonce,
                &digest,
                "1000",
                &opt_in.attested_lifetime(),
                &AttestedApprover::Local,
            );
            store.insert(opt_in, TEST_NOW_MS).unwrap();
            store.insert(other, TEST_NOW_MS).unwrap();
            store
                .record_trustline_clawback_opt_in_attestation(
                    &opt_in_nonce,
                    blob,
                    AttestedApprover::Local,
                )
                .unwrap();
            (opt_in_nonce, other_nonce)
        };

        let reopened = PendingApprovalStore::open(path).unwrap();
        assert!(
            reopened
                .get(&opt_in_nonce)
                .is_some_and(|e| e.attestation_blob_b64.is_some()),
            "the reloaded opt-in keeps its attestation"
        );
        assert!(reopened.get(&other_nonce).is_some());
        assert!(
            reopened.verify_attested_trustline_clawback_opt_in(
                &key,
                &binding,
                "stellar:testnet",
                "USDC",
                TESTNET_USDC_ISSUER,
                TEST_NOW_MS,
            ),
            "the gate clears on the reloaded opt-in"
        );
    }

    /// Cross-kind contamination: a TOML entry with both `trustline_clawback_opt_in`
    /// and `summary_to` must be rejected on deserialisation.
    #[test]
    fn trustline_clawback_opt_in_cross_kind_contamination_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bad.toml");

        // Craft a TOML entry that sets both trustline_clawback_opt_in AND
        // a PaymentSimulated flat field (summary_to).
        let bad_toml = format!(
            r#"
[[pending]]
approval_nonce = "AAAAAAAAAAAAAAAAAAAAAA"
process_uid = "1000"
created_at_unix_ms = 0
expires_at_unix_ms = 9999999999999

summary_to = "{VALID_SUMMARY_TO}"

[pending.trustline_clawback_opt_in]
network = "Test SDF Network ; September 2015"
code = "USDC"
issuer = "{TESTNET_USDC_ISSUER}"
"#
        );
        let parse_error = toml::from_str::<StoreFile>(&bad_toml).unwrap_err();
        assert!(
            parse_error.message().contains("summary_to"),
            "{parse_error}"
        );
        std::fs::write(&path, &bad_toml).unwrap();
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(matches!(err, ApprovalError::Toml { .. }));
        assert_eq!(
            err.to_string(),
            "approval TOML error: TOML parse error at line 2, column 1"
        );
    }

    /// Debug output of TrustlineClawbackOptIn redacts the issuer to first-5-last-5.
    #[test]
    fn trustline_clawback_opt_in_debug_redacts_issuer() {
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let debug = format!("{entry:?}");
        // Full issuer must not appear; only first-5-last-5 form.
        assert!(
            !debug.contains(TESTNET_USDC_ISSUER),
            "full issuer G-strkey must not appear in Debug output; got: {debug}"
        );
        // Should see "GBBD4...LLA5" or similar first-5-last-5.
        assert!(
            debug.contains("GBBD4"),
            "first-5 of issuer should appear; got: {debug}"
        );
    }

    // ── insert: prune-on-insert behaviour ────────────────────────────────────

    /// An expired unconsumed entry is pruned when a later insert
    /// advances past its expiry. After the insert, the store
    /// contains only the new entry.
    #[test]
    fn insert_prunes_expired_entries() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);

        // Insert entry A with a 50 ms TTL at time TEST_NOW_MS.
        let entry_a = make_payment_entry(50);
        let nonce_a = entry_a.approval_nonce.clone();
        // A is alive at TEST_NOW_MS (expires_at = real_clock + 50, which is > 1).
        store.insert(entry_a, TEST_NOW_MS).unwrap();
        assert_eq!(store.len(), 1);

        // Obtain A's actual expiry from the store so we can set now > expiry.
        let a_expires_at = store.get(&nonce_a).unwrap().expires_at_unix_ms;

        // Insert entry B with now = a_expires_at + 1 (past A's expiry).
        // The insert-time prune must evict A before adding B.
        let entry_b = make_passkey_entry(DEFAULT_TTL_MS);
        let nonce_b = entry_b.approval_nonce.clone();
        store.insert(entry_b, a_expires_at + 1).unwrap();

        assert_eq!(store.len(), 1, "A must have been pruned; only B remains");
        assert!(
            store.get(&nonce_a).is_none(),
            "A must be absent after prune"
        );
        assert!(
            store.get(&nonce_b).is_some(),
            "B must be findable after insert"
        );
    }

    // ── insert: hard-cap rejection ────────────────────────────────────────────

    /// Once the store holds `MAX_PENDING_APPROVALS` non-expired entries a
    /// further insert returns `PendingStoreFull` and the count stays at the cap.
    #[test]
    fn insert_rejects_when_at_cap() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);

        // Fill the store to the cap by populating `entries` directly (this test
        // module can access the private field), avoiding MAX_PENDING_APPROVALS
        // full-file persists. Each entry is non-expired at TEST_NOW_MS.
        for _ in 0..MAX_PENDING_APPROVALS {
            store.entries.push(make_payment_entry(DEFAULT_TTL_MS));
        }
        assert_eq!(store.len(), MAX_PENDING_APPROVALS);

        // One more insert must be rejected with PendingStoreFull.
        let overflow = make_payment_entry(DEFAULT_TTL_MS);
        let err = store.insert(overflow, TEST_NOW_MS).unwrap_err();
        assert!(
            matches!(
                err,
                ApprovalError::PendingStoreFull {
                    max: MAX_PENDING_APPROVALS
                }
            ),
            "expected PendingStoreFull {{ max: {MAX_PENDING_APPROVALS} }}, got {err:?}"
        );

        // The store must still hold exactly MAX_PENDING_APPROVALS entries.
        assert_eq!(
            store.len(),
            MAX_PENDING_APPROVALS,
            "store len must remain at cap after rejected insert"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // RuleProposalSimulated (Package D, GH issue #8)
    // ─────────────────────────────────────────────────────────────────────────

    use super::super::rule_proposal::{RuleProposalContextType, RuleProposalSigner};

    const RULE_PROPOSAL_SMART_ACCOUNT: &str =
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn valid_rule_proposal_snapshot() -> ContextRuleProposalSnapshot {
        ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(SHAPED_G.to_owned(), true)],
            vec![],
            vec![0],
            false,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_rule_proposal_entry_with(
        smart_account: &str,
        definition: ContextRuleProposalSnapshot,
        ttl_ms: u64,
    ) -> PendingApproval {
        PendingApproval::new_rule_proposal_pending(
            smart_account.to_owned(),
            TESTNET_PASSPHRASE.to_owned(),
            "stellar:testnet".to_owned(),
            definition,
            "CallContract rule \"spend-daily\"".to_owned(),
            "1000".to_owned(),
            ttl_ms,
        )
        .unwrap()
    }

    fn make_rule_proposal_entry(ttl_ms: u64) -> PendingApproval {
        make_rule_proposal_entry_with(
            RULE_PROPOSAL_SMART_ACCOUNT,
            valid_rule_proposal_snapshot(),
            ttl_ms,
        )
    }

    #[test]
    fn new_rule_proposal_pending_constructs_kind() {
        let entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        assert!(matches!(
            entry.kind,
            ApprovalKind::RuleProposalSimulated { .. }
        ));
        assert_eq!(entry.kind.kind_name(), "RuleProposalSimulated");
        assert!(entry.attestation_blob_b64.is_none());
    }

    #[test]
    fn new_rule_proposal_pending_computes_consistent_redaction() {
        let entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        match &entry.kind {
            ApprovalKind::RuleProposalSimulated {
                smart_account,
                smart_account_redacted,
                ..
            } => {
                assert_eq!(redact_g_strkey(smart_account), *smart_account_redacted);
            }
            other => panic!("expected RuleProposalSimulated, got {other:?}"),
        }
    }

    #[test]
    fn new_rule_proposal_pending_rejects_invalid_smart_account() {
        let err = PendingApproval::new_rule_proposal_pending(
            "not-a-strkey".to_owned(),
            TESTNET_PASSPHRASE.to_owned(),
            "stellar:testnet".to_owned(),
            valid_rule_proposal_snapshot(),
            "summary".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    /// A snapshot version this build does not accept stays out of the refusal
    /// of the public constructor.
    #[test]
    fn new_rule_proposal_pending_refusal_holds_no_snapshot_version() {
        let mut snapshot = valid_rule_proposal_snapshot();
        snapshot.snapshot_version = 3_141_592_653;
        let err = PendingApproval::new_rule_proposal_pending(
            RULE_PROPOSAL_SMART_ACCOUNT.to_owned(),
            TESTNET_PASSPHRASE.to_owned(),
            "stellar:testnet".to_owned(),
            snapshot,
            "summary".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(
            matches!(&err, ApprovalError::Invalid { reason } if reason == "snapshot_version must be 1"),
            "{err:?}"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&err, "3141592653");
    }

    #[test]
    fn new_rule_proposal_pending_rejects_invalid_definition() {
        let mut snapshot = valid_rule_proposal_snapshot();
        snapshot.signers = vec![];
        let err = PendingApproval::new_rule_proposal_pending(
            RULE_PROPOSAL_SMART_ACCOUNT.to_owned(),
            TESTNET_PASSPHRASE.to_owned(),
            "stellar:testnet".to_owned(),
            snapshot,
            "summary".to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap_err();
        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn rule_proposal_json_round_trip() {
        let entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let json = serde_json::to_string(&entry).unwrap();
        let back: PendingApproval = serde_json::from_str(&json).unwrap();
        assert_eq!(back.kind.kind_name(), "RuleProposalSimulated");
        match (&entry.kind, &back.kind) {
            (
                ApprovalKind::RuleProposalSimulated {
                    proposal_sha256: a,
                    definition: def_a,
                    ..
                },
                ApprovalKind::RuleProposalSimulated {
                    proposal_sha256: b,
                    definition: def_b,
                    ..
                },
            ) => {
                assert_eq!(a, b);
                assert_eq!(def_a, def_b);
            }
            _ => panic!("kind mismatch after JSON round trip"),
        }
    }

    #[test]
    fn rule_proposal_toml_round_trip() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = crate::approval::fixtures::rule_proposal_pending();
        let expected_kind = entry.kind.clone();
        if let ApprovalKind::RuleProposalSimulated { definition, .. } = &entry.kind {
            assert!(definition.signers[0].address.is_some());
            assert!(definition.signers[1].verifier.is_some());
            assert!(definition.signers[1].pubkey_data.is_some());
        }
        let nonce = entry.approval_nonce.clone();
        let expected_sha256 = if let ApprovalKind::RuleProposalSimulated {
            proposal_sha256, ..
        } = entry.kind
        {
            proposal_sha256
        } else {
            unreachable!()
        };
        store.insert(entry, TEST_NOW_MS).unwrap();
        drop(store);

        let reopened = open_store(&dir);
        let loaded = reopened.get(&nonce).unwrap();
        assert_eq!(loaded.kind.kind_name(), "RuleProposalSimulated");
        assert_eq!(loaded.kind, expected_kind);
        crate::approval::verify_rule_proposal_entry_terms(&loaded.kind).unwrap();
        match &loaded.kind {
            ApprovalKind::RuleProposalSimulated {
                proposal_sha256, ..
            } => assert_eq!(*proposal_sha256, expected_sha256),
            other => panic!("expected RuleProposalSimulated, got {other:?}"),
        }
    }

    // ── Attested-state round trips ────────────────────────────────────────────
    //
    // Regression class: `rule_proposal_toml_round_trip` (and the payment/claim
    // equivalents below) only ever persisted-and-reloaded an UNATTESTED entry;
    // `record_attestation_success` / `record_rule_proposal_attestation_success`
    // only ever checked the IN-MEMORY entry immediately after attesting,
    // never through a real file close + reopen + deserialise. Neither
    // combination caught the cross-kind-contamination arms incorrectly
    // forbidding `attestation_blob_b64` for `ClaimSimulated` /
    // `RuleProposalSimulated` (both share the generic HMAC-blob attestation
    // path with `PaymentSimulated`) — a genuinely-attested entry of either
    // kind failed to reparse from disk. These three tests close that gap for
    // every kind that can carry `attestation_blob_b64`.

    #[test]
    fn payment_attested_toml_round_trip() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_attestation(&nonce, [0x11u8; 32], AttestedApprover::Local)
            .unwrap();
        drop(store);

        let reopened = open_store(&dir);
        let loaded = reopened
            .get(&nonce)
            .expect("attested PaymentSimulated entry must reparse from disk");
        assert_eq!(loaded.kind.kind_name(), "PaymentSimulated");
        assert!(
            loaded.attestation_blob_b64.is_some(),
            "attestation_blob_b64 must survive the reload"
        );
    }

    #[test]
    fn claim_attested_toml_round_trip() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_claim_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_attestation(&nonce, [0x22u8; 32], AttestedApprover::Local)
            .unwrap();
        drop(store);

        let reopened = open_store(&dir);
        let loaded = reopened
            .get(&nonce)
            .expect("attested ClaimSimulated entry must reparse from disk");
        assert_eq!(loaded.kind.kind_name(), "ClaimSimulated");
        assert!(
            loaded.attestation_blob_b64.is_some(),
            "attestation_blob_b64 must survive the reload"
        );
    }

    #[test]
    fn rule_proposal_attested_toml_round_trip() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_rule_proposal_attestation(&nonce, [0x33u8; 32], AttestedApprover::Local)
            .unwrap();
        drop(store);

        let reopened = open_store(&dir);
        let loaded = reopened
            .get(&nonce)
            .expect("attested RuleProposalSimulated entry must reparse from disk");
        assert_eq!(loaded.kind.kind_name(), "RuleProposalSimulated");
        assert!(
            loaded.attestation_blob_b64.is_some(),
            "attestation_blob_b64 must survive the reload"
        );
    }

    /// Blast-radius characterisation: the store persists every pending entry
    /// as one `Vec<PendingApproval>` under a single `[[pending]]` TOML array,
    /// so ONE structurally-invalid entry fails the WHOLE array's
    /// deserialisation — `PendingApprovalStore::open` cannot load only the
    /// good entries and skip the bad one. This is documented, known behaviour
    /// (see the module doc above), not something this fix changes: the fix
    /// removes the trigger (a legitimately-attested entry no longer LOOKS
    /// invalid), it does not add partial-file recovery.
    #[test]
    fn one_contaminated_entry_fails_whole_multi_entry_store_load() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("multi.toml");

        // Entry 1: a well-formed PaymentSimulated entry.
        // Entry 2: a RuleProposalSimulated entry ALSO carrying a genuinely
        // cross-kind field (`summary_to`, a PaymentSimulated-only field) —
        // this is a real contamination case, not the fixed false positive.
        let bad_toml = format!(
            r#"
[[pending]]
approval_nonce = "BBBBBBBBBBBBBBBBBBBBBB"
process_uid = "1000"
created_at_unix_ms = 0
expires_at_unix_ms = 9999999999999

envelope_xdr_b64 = "AAAA"
envelope_sha256_hex = "{}"
summary_to = "{VALID_SUMMARY_TO}"
summary_amount_stroops = 100
summary_asset = "XLM"
summary_simulated_fee_stroops = 100
summary_simulated_seq_num = 1

[[pending]]
approval_nonce = "AAAAAAAAAAAAAAAAAAAAAA"
process_uid = "1000"
created_at_unix_ms = 0
expires_at_unix_ms = 9999999999999

summary_to = "{VALID_SUMMARY_TO}"

[pending.rule_proposal_simulated]
smart_account = "{RULE_PROPOSAL_SMART_ACCOUNT}"
smart_account_redacted = "CAAAA...AAAAA"
network_passphrase = "Test SDF Network ; September 2015"
chain_id = "stellar:testnet"
proposal_sha256 = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32]
summary_line = "test"

[pending.rule_proposal_simulated.definition]
snapshot_version = 1
name = "spend-daily"
auth_rule_ids = [0]
accept_mutable_verifier = false
accept_unknown_verifier = false

[pending.rule_proposal_simulated.definition.context_type]
type = "default"

[[pending.rule_proposal_simulated.definition.signers]]
kind = "delegated"
address = "{VALID_SUMMARY_TO}"
is_proposer = true
"#,
            "a".repeat(64),
        );
        let parse_error = toml::from_str::<StoreFile>(&bad_toml).unwrap_err();
        assert!(
            parse_error.message().contains("summary_to"),
            "{parse_error}"
        );
        std::fs::write(&path, &bad_toml).unwrap();
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(matches!(err, ApprovalError::Toml { .. }));
        assert_eq!(
            err.to_string(),
            "approval TOML error: TOML parse error at line 2, column 1"
        );
    }

    /// Cross-kind contamination: a TOML entry with both
    /// `rule_proposal_simulated` and a PaymentSimulated flat field
    /// (`summary_to`) must be rejected on deserialisation.
    #[test]
    fn rule_proposal_simulated_cross_kind_contamination_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bad.toml");

        let bad_toml = format!(
            r#"
[[pending]]
approval_nonce = "AAAAAAAAAAAAAAAAAAAAAA"
process_uid = "1000"
created_at_unix_ms = 0
expires_at_unix_ms = 9999999999999

summary_to = "{VALID_SUMMARY_TO}"

[pending.rule_proposal_simulated]
smart_account = "{RULE_PROPOSAL_SMART_ACCOUNT}"
smart_account_redacted = "CAAAA...AAAAA"
network_passphrase = "Test SDF Network ; September 2015"
chain_id = "stellar:testnet"
proposal_sha256 = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32]
summary_line = "test"

[pending.rule_proposal_simulated.definition]
snapshot_version = 1
name = "spend-daily"
auth_rule_ids = [0]
accept_mutable_verifier = false
accept_unknown_verifier = false

[pending.rule_proposal_simulated.definition.context_type]
type = "default"

[[pending.rule_proposal_simulated.definition.signers]]
kind = "delegated"
address = "{VALID_SUMMARY_TO}"
is_proposer = true
"#
        );
        let parse_error = toml::from_str::<StoreFile>(&bad_toml).unwrap_err();
        assert!(
            parse_error.message().contains("summary_to"),
            "{parse_error}"
        );
        std::fs::write(&path, &bad_toml).unwrap();
        let err = PendingApprovalStore::open(path).unwrap_err();
        assert!(matches!(err, ApprovalError::Toml { .. }));
        assert_eq!(
            err.to_string(),
            "approval TOML error: TOML parse error at line 2, column 1"
        );
    }

    #[test]
    fn rule_proposal_with_a_planted_reason_fails_store_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("reason.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store
            .insert(
                crate::approval::fixtures::rule_proposal_pending(),
                TEST_NOW_MS,
            )
            .unwrap();
        drop(store);
        let text = std::fs::read_to_string(&path).unwrap();
        let contaminated = text.replacen(
            "[[pending]]",
            "[[pending]]\nreason = \"planted explanation\"",
            1,
        );
        let parse_error = toml::from_str::<StoreFile>(&contaminated).unwrap_err();
        assert!(parse_error.message().contains("carry field `reason`"));
        std::fs::write(&path, contaminated).unwrap();
        let error = PendingApprovalStore::open(path).unwrap_err();
        assert!(matches!(error, ApprovalError::Toml { .. }));
        assert_eq!(
            error.to_string(),
            "approval TOML error: TOML parse error at line 1, column 1"
        );
    }

    #[test]
    fn record_rule_proposal_attestation_success() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        store
            .record_rule_proposal_attestation(&nonce, [0x22u8; 32], AttestedApprover::Local)
            .unwrap();

        let loaded = store.get(&nonce).unwrap();
        assert!(loaded.attestation_blob_b64.is_some());
    }

    #[test]
    fn record_rule_proposal_attestation_wrong_kind_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let err = store
            .record_rule_proposal_attestation(&nonce, [0x22u8; 32], AttestedApprover::Local)
            .unwrap_err();
        assert!(matches!(err, ApprovalError::WrongKind { .. }));
    }

    #[test]
    fn record_rule_proposal_attestation_already_attested_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_rule_proposal_attestation(&nonce, [0x22u8; 32], AttestedApprover::Local)
            .unwrap();

        let err = store
            .record_rule_proposal_attestation(&nonce, [0x33u8; 32], AttestedApprover::Local)
            .unwrap_err();
        assert!(matches!(err, ApprovalError::AlreadyAttested));
    }

    #[test]
    fn record_rule_proposal_attestation_expired_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_rule_proposal_entry(1);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(5));

        let err = store
            .record_rule_proposal_attestation(&nonce, [0x22u8; 32], AttestedApprover::Local)
            .unwrap_err();
        assert!(matches!(err, ApprovalError::Expired));
    }

    #[test]
    fn record_rule_proposal_attestation_not_found() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let err = store
            .record_rule_proposal_attestation(
                "unknown-nonce-AAAAAAAA",
                [0x22u8; 32],
                AttestedApprover::Local,
            )
            .unwrap_err();
        assert!(matches!(err, ApprovalError::NotFound));
    }

    fn bind_rule_entry(entry: &mut PendingApproval) -> [u8; 32] {
        let ApprovalKind::RuleProposalSimulated {
            smart_account,
            network_passphrase,
            chain_id,
            definition,
            summary_line,
            proposal_sha256,
            ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        *proposal_sha256 = super::super::rule_proposal_digest(
            smart_account,
            network_passphrase,
            chain_id,
            definition,
            summary_line,
        );
        *proposal_sha256
    }

    #[test]
    fn the_gate_refuses_an_inconsistent_entry() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let digest = bind_rule_entry(&mut entry);
        let nonce = entry.approval_nonce.clone();
        let binding = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        let key = [0x55; 32];
        let blob = super::super::compute_attestation_v4(
            &key,
            &binding,
            &nonce,
            &digest,
            &entry.process_uid,
            &entry.attested_lifetime(),
            &AttestedApprover::Local,
        );
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_rule_proposal_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap();
        assert!(
            store
                .verify_rule_proposal_gate(&nonce, &digest, &key, &binding, &blob, TEST_NOW_MS)
                .is_ok()
        );
        let entry = store
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == nonce)
            .unwrap();
        if let ApprovalKind::RuleProposalSimulated { definition, .. } = &mut entry.kind {
            definition.name = "replacement-rule".to_owned();
        }
        assert_eq!(
            store.verify_rule_proposal_gate(&nonce, &digest, &key, &binding, &blob, TEST_NOW_MS),
            Err(RuleProposalGateError::Refused)
        );
        store.persist().unwrap();
        drop(store);
        let reopened = open_store(&dir);
        assert!(matches!(
            reopened.snapshot(TEST_NOW_MS)[0].summary,
            crate::approval::ApprovalSummaryView::Inconsistent { .. }
        ));
    }

    #[test]
    fn verify_rule_proposal_gate_success() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut entry = make_rule_proposal_entry_with(
            RULE_PROPOSAL_SMART_ACCOUNT,
            valid_rule_proposal_snapshot(),
            DEFAULT_TTL_MS,
        );
        if let ApprovalKind::RuleProposalSimulated {
            chain_id,
            network_passphrase,
            ..
        } = &mut entry.kind
        {
            *chain_id = "stellar:mainnet".to_owned();
            *network_passphrase = "Public Global Stellar Network ; September 2015".to_owned();
        }
        let digest = bind_rule_entry(&mut entry);
        let nonce = entry.approval_nonce.clone();
        let process_uid = entry.process_uid.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let key = [0x55u8; 32];
        let blob = super::super::attestation::compute_attestation_v4(
            &key,
            &crate::approval::AttestationBinding::new("rule-profile", "stellar:mainnet"),
            &nonce,
            &digest,
            &process_uid,
            &store.get(&nonce).unwrap().attested_lifetime(),
            &AttestedApprover::Local,
        );
        store
            .record_rule_proposal_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap();

        let result = store.verify_rule_proposal_gate(
            &nonce,
            &digest,
            &key,
            &crate::approval::AttestationBinding::new("rule-profile", "stellar:mainnet"),
            &blob,
            TEST_NOW_MS,
        );
        assert!(result.is_ok(), "expected Ok, got {result:?}");
        assert!(
            store
                .verify_rule_proposal_gate(
                    &nonce,
                    &digest,
                    &key,
                    &crate::approval::AttestationBinding::new("other", "stellar:mainnet"),
                    &blob,
                    TEST_NOW_MS
                )
                .is_err()
        );
    }

    #[test]
    fn rule_proposal_snapshot_requires_recorded_consent() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let digest = bind_rule_entry(&mut entry);
        let nonce = entry.approval_nonce.clone();
        let binding = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        let key = [0x55; 32];
        let blob = super::super::compute_attestation_v4(
            &key,
            &binding,
            &nonce,
            &digest,
            &entry.process_uid,
            &entry.attested_lifetime(),
            &AttestedApprover::Local,
        );
        assert_eq!(
            entry.verify_rule_proposal_gate(&digest, &key, &binding, &blob, TEST_NOW_MS),
            Err(RuleProposalGateError::Refused)
        );
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_rule_proposal_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap();
        let snapshot = store.get(&nonce).unwrap().clone();
        drop(store);
        let mut writer = open_store(&dir);
        assert!(writer.remove(&nonce).unwrap());
        assert!(
            snapshot
                .verify_rule_proposal_gate(&digest, &key, &binding, &blob, TEST_NOW_MS)
                .is_ok(),
            "a snapshot check is independent of the current store; consume must revalidate"
        );
    }

    /// The gate refuses a caller digest that differs from the stored terms.
    #[test]
    fn verify_rule_proposal_gate_digest_mismatch_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut entry = make_rule_proposal_entry_with(
            RULE_PROPOSAL_SMART_ACCOUNT,
            valid_rule_proposal_snapshot(),
            DEFAULT_TTL_MS,
        );
        let stored_digest = bind_rule_entry(&mut entry);
        let nonce = entry.approval_nonce.clone();
        let process_uid = entry.process_uid.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let key = [0x55u8; 32];
        let blob = super::super::attestation::compute_attestation_v4(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            &nonce,
            &stored_digest,
            &process_uid,
            &store.get(&nonce).unwrap().attested_lifetime(),
            &AttestedApprover::Local,
        );
        store
            .record_rule_proposal_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap();

        let mut recomputed_digest = stored_digest;
        recomputed_digest[0] ^= 0xff; // simulate a tampered snapshot re-encoding to a different digest

        let result = store.verify_rule_proposal_gate(
            &nonce,
            &recomputed_digest,
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            &blob,
            TEST_NOW_MS,
        );
        assert_eq!(result, Err(RuleProposalGateError::Refused));
    }

    #[test]
    fn verify_rule_proposal_gate_wrong_hmac_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut entry = make_rule_proposal_entry_with(
            RULE_PROPOSAL_SMART_ACCOUNT,
            valid_rule_proposal_snapshot(),
            DEFAULT_TTL_MS,
        );
        let digest = bind_rule_entry(&mut entry);
        let nonce = entry.approval_nonce.clone();
        let process_uid = entry.process_uid.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let key = [0x55u8; 32];
        let blob = super::super::attestation::compute_attestation_v4(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            &nonce,
            &digest,
            &process_uid,
            &store.get(&nonce).unwrap().attested_lifetime(),
            &AttestedApprover::Local,
        );
        store
            .record_rule_proposal_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap();

        let wrong_key = [0x66u8; 32];
        let result = store.verify_rule_proposal_gate(
            &nonce,
            &digest,
            &wrong_key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            &blob,
            TEST_NOW_MS,
        );
        assert_eq!(result, Err(RuleProposalGateError::Refused));
    }

    #[test]
    fn verify_rule_proposal_gate_rejected_tombstone_is_distinguishable() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut entry = make_rule_proposal_entry_with(
            RULE_PROPOSAL_SMART_ACCOUNT,
            valid_rule_proposal_snapshot(),
            DEFAULT_TTL_MS,
        );
        let digest = bind_rule_entry(&mut entry);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store.reject(&nonce, TEST_NOW_MS, 60_000).unwrap();

        let key = [0x55u8; 32];
        let blob = [0u8; 32]; // never attested; any bytes exercise the Rejected short-circuit
        let result = store.verify_rule_proposal_gate(
            &nonce,
            &digest,
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            &blob,
            TEST_NOW_MS,
        );
        assert_eq!(result, Err(RuleProposalGateError::Rejected));
    }

    #[test]
    fn verify_rule_proposal_gate_unknown_nonce_fails() {
        let dir = TempDir::new().unwrap();
        let store = open_store(&dir);
        let result = store.verify_rule_proposal_gate(
            "unknown-nonce-AAAAAAAA",
            &[0u8; 32],
            &[0u8; 32],
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            &[0u8; 32],
            TEST_NOW_MS,
        );
        assert_eq!(result, Err(RuleProposalGateError::Refused));
    }

    #[test]
    fn verify_rule_proposal_gate_wrong_kind_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let result = store.verify_rule_proposal_gate(
            &nonce,
            &[0u8; 32],
            &[0u8; 32],
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            &[0u8; 32],
            TEST_NOW_MS,
        );
        assert_eq!(result, Err(RuleProposalGateError::Refused));
    }

    #[test]
    fn verify_rule_proposal_gate_expired_fails() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut entry = make_rule_proposal_entry_with(
            RULE_PROPOSAL_SMART_ACCOUNT,
            valid_rule_proposal_snapshot(),
            60_000,
        );
        let digest = bind_rule_entry(&mut entry);
        let nonce = entry.approval_nonce.clone();
        let expiry = entry.expires_at_unix_ms;
        store.insert(entry, TEST_NOW_MS).unwrap();

        let result = store.verify_rule_proposal_gate(
            &nonce,
            &digest,
            &[0u8; 32],
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            &[0u8; 32],
            expiry, // now == expiry ⟹ expired (is_expired uses <=)
        );
        assert_eq!(result, Err(RuleProposalGateError::Refused));
    }

    #[test]
    fn rule_proposal_debug_omits_full_smart_account() {
        let entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let debug_str = format!("{:?}", entry.kind);
        assert!(!debug_str.contains(RULE_PROPOSAL_SMART_ACCOUNT));
        assert!(debug_str.contains("smart_account_redacted"));
    }

    struct AttestedMppStore {
        reopened: PendingApprovalStore,
        now: u64,
        fingerprint: [u8; 32],
        artifact: [u8; 32],
        nonce: String,
        process_uid: String,
        key: [u8; 32],
        blob: [u8; 32],
    }

    /// Builds, attests and reopens one MPP entry under `mpp-profile`, asserting the
    /// positive, the cross-binding refusal, both digest substitutions and the wrong key;
    /// the stored-field tests mutate one field on the returned store.
    fn attested_mpp_store(dir: &TempDir) -> AttestedMppStore {
        let mut store = open_store(dir);
        let now = crate::timefmt::now_unix_ms().unwrap();
        let fingerprint = [0x11; 32];
        let artifact = [0x22; 32];
        let entry = crate::approval::fixtures::bind_mpp_entry(
            PendingApproval::new_mpp_charge_pending(
                fingerprint,
                artifact,
                "mpp-profile".to_owned(),
                "stellar:testnet".to_owned(),
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                "mcp".to_owned(),
                "merchant-server".to_owned(),
                "tools/charge".to_owned(),
                "1000000".to_owned(),
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                now / 1_000 + 3_600,
                1_100,
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            )
            .unwrap(),
        );
        let ApprovalKind::MppChargeSimulated {
            authorization_fingerprint: fingerprint,
            ..
        } = entry.kind
        else {
            unreachable!()
        };
        let nonce = entry.approval_nonce.clone();
        let process_uid = entry.process_uid.clone();
        store.insert(entry, now).unwrap();
        let key = [0x33; 32];
        let blob = super::super::attestation::compute_attestation_v4(
            &key,
            &crate::approval::AttestationBinding::new("mpp-profile", "stellar:testnet"),
            &nonce,
            &super::super::mpp::approval_subject(&fingerprint, &artifact),
            &process_uid,
            &store.get(&nonce).unwrap().attested_lifetime(),
            &AttestedApprover::Local,
        );
        store
            .record_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap();
        drop(store);

        let reopened = open_store(dir);
        assert!(reopened.verify_mpp_charge_attestation(
            &key,
            &crate::approval::AttestationBinding::new("mpp-profile", "stellar:testnet"),
            &nonce,
            &fingerprint,
            &artifact,
            now,
        ));
        assert!(!reopened.verify_mpp_charge_attestation(
            &key,
            &crate::approval::AttestationBinding::new("other", "stellar:testnet"),
            &nonce,
            &fingerprint,
            &artifact,
            now
        ));
        assert!(!reopened.verify_mpp_charge_attestation(
            &key,
            &crate::approval::AttestationBinding::new("mpp-profile", "stellar:testnet"),
            &nonce,
            &[0x44; 32],
            &artifact,
            now,
        ));
        assert!(!reopened.verify_mpp_charge_attestation(
            &key,
            &crate::approval::AttestationBinding::new("mpp-profile", "stellar:testnet"),
            &nonce,
            &fingerprint,
            &[0x55; 32],
            now,
        ));
        assert!(!reopened.verify_mpp_charge_attestation(
            &[0x66; 32],
            &crate::approval::AttestationBinding::new("mpp-profile", "stellar:testnet"),
            &nonce,
            &fingerprint,
            &artifact,
            now,
        ));
        AttestedMppStore {
            reopened,
            now,
            fingerprint,
            artifact,
            nonce,
            process_uid,
            key,
            blob,
        }
    }

    #[test]
    fn mpp_attestation_round_trip_rejects_digest_substitution() {
        let dir = TempDir::new().unwrap();
        let _fixture = attested_mpp_store(&dir);
    }

    // ── Consumed tombstone ───────────────────────────────────────────────────

    fn terminal_snapshot(store: &PendingApprovalStore) -> String {
        toml::to_string_pretty(&StoreFile {
            pending: store.entries.clone(),
            payment_recovery: store.payment_recovery.clone(),
        })
        .unwrap()
    }

    fn terminal_fixture() -> (TempDir, PendingApprovalStore, String) {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut entry = make_payment_entry(DEFAULT_TTL_MS);
        entry.created_at_unix_ms = 100;
        entry.expires_at_unix_ms = 200;
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, 100).unwrap();
        (dir, store, nonce)
    }

    /// Terminal transitions exercise every admissible base kind and signed
    /// layout, plus a consented intent with its publication handoff.
    fn terminal_inbox_entries() -> Vec<PendingApproval> {
        let mut entries: Vec<_> = base_inbox_entries()
            .into_iter()
            .filter(|entry| {
                !matches!(
                    entry.kind,
                    ApprovalKind::Consumed { .. } | ApprovalKind::Rejected { .. }
                ) && !holds_refused_destination(&entry.kind)
            })
            .collect();
        entries.extend(canonical_inbox_entries());
        let fixture = super::super::mainnet_fixtures::MainnetConsentFixture::new("terminal-fields");
        let (entry, intent) = fixture.intent_payment(DEFAULT_TTL_MS);
        let (store, _) = fixture.intent_consent(&entry, &intent);
        let mut signed = store.get(&entry.approval_nonce).unwrap().clone();
        assert!(signed.attestation_blob_b64.is_some());
        assert!(signed.mainnet_presence.is_some());
        use super::super::publication::{ConsentPublicationV1, PublicationFacts, PublicationSink};
        signed.consent_publication = Some(ConsentPublicationV1::seal(
            &super::super::mainnet_fixtures::ATTESTATION_KEY,
            &PublicationFacts {
                binding: &fixture.binding(),
                entry: &signed,
                subject: *intent.digest().as_bytes(),
                attestation: URL_SAFE_NO_PAD
                    .decode(signed.attestation_blob_b64.as_ref().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                receipt: signed.mainnet_presence.as_ref().unwrap().digest().unwrap(),
            },
            PublicationSink::DirectAnchored,
            None,
        ));
        assert!(signed.consent_publication.is_some());
        assert_eq!(signed.subject_kind, SubjectKind::IntentDigest);
        entries.push(signed);
        assert!(
            entries
                .iter()
                .any(|entry| matches!(entry.kind, ApprovalKind::RuleProposalSimulated { .. }))
        );
        assert!(
            entries
                .iter()
                .any(|entry| matches!(entry.kind, ApprovalKind::X402Payment { .. }))
        );
        entries
    }

    #[test]
    #[serial_test::serial]
    fn rejecting_consumed_keeps_collection_protection() {
        for entry in terminal_inbox_entries() {
            let dir = TempDir::new().unwrap();
            let mut store = open_store(&dir);
            let nonce = entry.approval_nonce.clone();
            let end = entry.expires_at_unix_ms;
            store.insert(entry.clone(), 0).unwrap();
            assert!(store.reject(&nonce, end - 1, DEFAULT_TTL_MS).unwrap());
            assert!(matches!(
                store.get(&nonce).unwrap().kind,
                ApprovalKind::Rejected { .. }
            ));
            store.remove(&nonce).unwrap();
            store.insert(entry, 0).unwrap();
            store
                .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
                .unwrap();
            let before = terminal_snapshot(&store);
            let bytes = std::fs::read(&store.path).unwrap();
            for now in [end - 1, end, end + 1] {
                let (result, writes) =
                    persists_during(|| store.reject(&nonce, now, DEFAULT_TTL_MS).unwrap());
                assert!(!result, "consumed rejection is inert");
                assert_eq!(writes, 0);
                assert_eq!(terminal_snapshot(&store), before);
                assert_eq!(std::fs::read(&store.path).unwrap(), bytes);
            }
            drop(store);
            let mut store = open_store(&dir);
            assert_eq!(store.gc_expired(end + 1).unwrap(), 0);
            assert_eq!(store.gc_expired_and_consumed(end + 1).unwrap(), 0);
            store
                .insert(make_payment_entry(DEFAULT_TTL_MS), end + 1)
                .unwrap();
            assert!(matches!(
                store.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed { .. }
            ));
            assert!(!store.reject("absent", end, 1).unwrap());
        }
    }

    #[test]
    #[serial_test::serial]
    fn repeated_consumption_preserves_spent_identity() {
        for sent in [false, true] {
            for entry in terminal_inbox_entries() {
                let dir = TempDir::new().unwrap();
                let mut store = open_store(&dir);
                let nonce = entry.approval_nonce.clone();
                let mut expected = entry.clone();
                expected.kind = ApprovalKind::Consumed {
                    original_kind_name: entry.kind.kind_name().to_owned(),
                    tx_hash: "ab".repeat(32),
                    outcome: ConsumedOutcome::Unknown,
                };
                expected.reason = None;
                expected.passkey_assertion = None;
                store.insert(entry, 0).unwrap();
                let call = if sent {
                    PendingApprovalStore::record_sent_consumption
                } else {
                    PendingApprovalStore::consume
                };
                assert!(
                    call(
                        &mut store,
                        &nonce,
                        &"ab".repeat(32),
                        ConsumedOutcome::Unknown
                    )
                    .unwrap()
                );
                assert_eq!(
                    toml::to_string(store.get(&nonce).unwrap()).unwrap(),
                    toml::to_string(&expected).unwrap(),
                    "first consumption retains the signed fields and original kind",
                );
                let before = terminal_snapshot(&store);
                let bytes = std::fs::read(&store.path).unwrap();
                let (result, writes) = persists_during(|| {
                    call(
                        &mut store,
                        &nonce,
                        &"ab".repeat(32),
                        ConsumedOutcome::Unknown,
                    )
                    .unwrap()
                });
                assert!(!result, "exact replay keeps the first snapshot");
                assert_eq!(writes, 0);
                for digest in ["cd".repeat(32), "malformed".to_owned(), "AB".repeat(32)] {
                    let (result, writes) = persists_during(|| {
                        call(&mut store, &nonce, &digest, ConsumedOutcome::Unknown)
                    });
                    assert!(matches!(result, Err(ApprovalError::InvalidEntry { .. })));
                    if digest == "cd".repeat(32) {
                        assert!(
                            result
                                .unwrap_err()
                                .to_string()
                                .contains("consumed approval digest cannot change")
                        );
                    }
                    assert_eq!(writes, 0);
                }
                assert!(
                    !call(&mut store, "absent", "malformed", ConsumedOutcome::Unknown).unwrap()
                );
                assert_eq!(terminal_snapshot(&store), before);
                assert_eq!(std::fs::read(&store.path).unwrap(), bytes);
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn consumed_outcome_is_immutable() {
        for entry in terminal_inbox_entries() {
            for sent in [false, true] {
                for (first, next) in [
                    (ConsumedOutcome::Unknown, ConsumedOutcome::Confirmed),
                    (ConsumedOutcome::Confirmed, ConsumedOutcome::Unknown),
                ] {
                    let dir = TempDir::new().unwrap();
                    let mut store = open_store(&dir);
                    let nonce = entry.approval_nonce.clone();
                    store.insert(entry.clone(), 0).unwrap();
                    let call = if sent {
                        PendingApprovalStore::record_sent_consumption
                    } else {
                        PendingApprovalStore::consume
                    };
                    call(&mut store, &nonce, &"ab".repeat(32), first).unwrap();
                    let before = terminal_snapshot(&store);
                    let bytes = std::fs::read(&store.path).unwrap();
                    let (result, writes) =
                        persists_during(|| call(&mut store, &nonce, &"ab".repeat(32), next));
                    assert!(matches!(result, Err(ApprovalError::InvalidEntry { .. })));
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("consumed approval outcome cannot change")
                    );
                    assert_eq!(writes, 0);
                    assert_eq!(terminal_snapshot(&store), before);
                    assert_eq!(std::fs::read(&store.path).unwrap(), bytes);
                }
            }
        }
    }

    #[test]
    fn rejected_consumption_and_terminal_original_kinds_refuse() {
        let (_dir, mut store, nonce) = terminal_fixture();
        assert!(store.reject(&nonce, 110, 100).unwrap());
        let before = terminal_snapshot(&store);
        let bytes = std::fs::read(&store.path).unwrap();
        for call in [
            PendingApprovalStore::consume,
            PendingApprovalStore::record_sent_consumption,
        ] {
            let (result, writes) = persists_during(|| {
                call(
                    &mut store,
                    &nonce,
                    &"ab".repeat(32),
                    ConsumedOutcome::Unknown,
                )
            });
            assert!(matches!(result, Err(ApprovalError::InvalidEntry { .. })));
            assert_eq!(writes, 0);
            assert_eq!(terminal_snapshot(&store), before);
            assert_eq!(std::fs::read(&store.path).unwrap(), bytes);
        }
        for original in [
            "Consumed",
            "Rejected",
            "PaymentSimulated",
            "RuleProposalSimulated",
        ] {
            let mut entry = store.get(&nonce).unwrap().clone();
            entry.kind = ApprovalKind::Consumed {
                original_kind_name: original.to_owned(),
                tx_hash: "ab".repeat(32),
                outcome: ConsumedOutcome::Unknown,
            };
            let encoded = toml::to_string(&entry).unwrap();
            assert_eq!(
                toml::from_str::<PendingApproval>(&encoded).is_ok(),
                !matches!(original, "Consumed" | "Rejected"),
                "original {original}"
            );
        }
    }

    #[test]
    fn collection_grant_requires_consumption_before_the_callback() {
        for path in [0, 1, 2] {
            let (_dir, mut store, nonce) = terminal_fixture();
            let mut calls = 0;
            store.allow_collection_with(|_| {
                calls += 1;
                true
            });
            assert_eq!(calls, 0, "pending rows cannot acquire evidence");
            store
                .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
                .unwrap();
            store.allow_collection_with(|_| false);
            match path {
                0 => {
                    assert_eq!(store.gc_expired(200).unwrap(), 0);
                }
                1 => {
                    assert_eq!(store.gc_expired_and_consumed(100).unwrap(), 0);
                }
                _ => {
                    store
                        .insert(make_payment_entry(DEFAULT_TTL_MS), 200)
                        .unwrap();
                }
            }
            assert!(store.get(&nonce).is_some());
            store.allow_collection_with(|_| true);
            assert_eq!(store.gc_expired_and_consumed(200).unwrap(), 1);
            assert!(store.get(&nonce).is_none());
        }
    }

    #[test]
    fn collection_grant_cannot_follow_a_replaced_payload() {
        for removal in [0, 1, 2] {
            let (dir, mut store, nonce) = terminal_fixture();
            let pending = store.get(&nonce).unwrap().clone();
            store
                .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
                .unwrap();
            store.allow_collection_with(|_| true);
            match removal {
                0 => {
                    assert!(store.remove(&nonce).unwrap());
                }
                1 => {
                    assert_eq!(store.gc_expired_and_consumed(100).unwrap(), 1);
                }
                _ => {
                    store.entries.clear();
                    assert!(!store.remove(&nonce).unwrap());
                }
            }
            assert!(
                !store.collection_evidence.contains_key(&nonce),
                "removal invalidates even absent payloads"
            );
            store.insert(pending, 100).unwrap();
            store
                .consume(&nonce, &"cd".repeat(32), ConsumedOutcome::Unknown)
                .unwrap();
            assert_eq!(store.gc_expired(200).unwrap(), 0);
            assert_eq!(store.gc_expired_and_consumed(200).unwrap(), 0);
            store.allow_collection_with(|_| true);
            drop(store);
            let mut store = open_store(&dir);
            assert_eq!(
                store.gc_expired_and_consumed(200).unwrap(),
                0,
                "reopen drops session grants"
            );
            store.allow_collection_with(|_| true);
            assert_eq!(store.gc_expired_and_consumed(200).unwrap(), 1);
        }
    }

    #[test]
    fn collection_snapshot_checks_every_retained_field() {
        let (_dir, mut store, nonce) = terminal_fixture();
        store
            .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
            .unwrap();
        store.allow_collection_with(|_| true);
        let retained = store.entries[0].clone();
        for field in 0..9 {
            store.entries[0] = retained.clone();
            let entry = &mut store.entries[0];
            match field {
                0 => entry.process_uid = "2000".to_owned(),
                1 => entry.created_at_unix_ms += 1,
                2 => entry.expires_at_unix_ms += 1,
                3 => entry.attestation_version += 1,
                4 => entry.attestation_blob_b64 = Some("changed".to_owned()),
                5 => entry.subject_kind = SubjectKind::IntentDigest,
                6 => {
                    if let ApprovalKind::Consumed {
                        original_kind_name, ..
                    } = &mut entry.kind
                    {
                        *original_kind_name = "ClaimSimulated".to_owned();
                    }
                }
                7 => {
                    if let ApprovalKind::Consumed { tx_hash, .. } = &mut entry.kind {
                        *tx_hash = "cd".repeat(32);
                    }
                }
                _ => {
                    if let ApprovalKind::Consumed { outcome, .. } = &mut entry.kind {
                        *outcome = ConsumedOutcome::Confirmed;
                    }
                }
            }
            assert_eq!(
                store.gc_expired_and_consumed(300).unwrap(),
                0,
                "field {field} cannot transfer evidence"
            );
        }
        store.entries[0] = retained;
        assert_eq!(store.gc_expired_and_consumed(300).unwrap(), 1);
    }

    #[test]
    fn competing_store_reopens_the_winners_immutable_consumption() {
        let (_dir, mut winner, nonce) = terminal_fixture();
        let path = winner.path.clone();
        let competing = path.clone();
        std::thread::spawn(move || {
            assert!(matches!(
                PendingApprovalStore::open(competing),
                Err(ApprovalError::WriterLocked)
            ));
        })
        .join()
        .unwrap();
        winner
            .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
            .unwrap();
        let before = terminal_snapshot(&winner);
        drop(winner);
        std::thread::spawn(move || {
            let mut second = PendingApprovalStore::open(path).unwrap();
            assert!(!second.reject(&nonce, 300, 100).unwrap());
            assert!(
                !second
                    .record_sent_consumption(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
                    .unwrap()
            );
            assert!(matches!(
                second.consume(&nonce, &"cd".repeat(32), ConsumedOutcome::Unknown),
                Err(ApprovalError::InvalidEntry { .. })
            ));
            assert_eq!(terminal_snapshot(&second), before);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn replay_validates_the_retained_original_kind() {
        let (_dir, mut store, nonce) = terminal_fixture();
        store
            .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
            .unwrap();
        if let ApprovalKind::Consumed {
            original_kind_name, ..
        } = &mut store.entries[0].kind
        {
            *original_kind_name = "Rejected".to_owned();
        }
        let before = terminal_snapshot(&store);
        assert!(matches!(
            store.consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown),
            Err(ApprovalError::InvalidEntry { .. })
        ));
        assert_eq!(terminal_snapshot(&store), before);
    }

    #[test]
    fn consumed_terminal_original_kind_fails_on_load() {
        for original in ["Consumed", "Rejected"] {
            let (_dir, mut store, nonce) = terminal_fixture();
            store
                .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
                .unwrap();
            if let ApprovalKind::Consumed {
                original_kind_name, ..
            } = &mut store.entries[0].kind
            {
                *original_kind_name = original.to_owned();
            }
            let path = store.path.clone();
            std::fs::write(&path, terminal_snapshot(&store)).unwrap();
            drop(store);
            assert!(
                matches!(
                    PendingApprovalStore::open(path),
                    Err(ApprovalError::Toml { .. })
                ),
                "terminal original kind {original} loads"
            );
        }
    }

    #[test]
    fn insertion_invalidates_an_absent_payloads_grant() {
        let (_dir, mut store, nonce) = terminal_fixture();
        store
            .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
            .unwrap();
        store.allow_collection_with(|_| true);
        // Isolate insertion's invalidation from the public remove's invalidation.
        let consumed = store.entries.pop().unwrap();
        store.insert(consumed, 100).unwrap();
        assert!(!store.collection_evidence.contains_key(&nonce));
        assert_eq!(store.gc_expired_and_consumed(300).unwrap(), 0);
    }

    #[test]
    fn interrupted_consumption_preserves_independent_receipt_evidence() {
        use super::persist_test_seam::{self, Step};
        for step in [Step::TemporarySynced, Step::Renamed] {
            let (dir, mut store, nonce) = terminal_fixture();
            let receipts = crate::profile::receipt::ReceiptStore::open_at(
                &dir.path().join("receipts"),
                "default",
            )
            .unwrap();
            let hash = "ab".repeat(32);
            receipts
                .begin_submission_with_approval(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    "hash",
                    &hash,
                    "source",
                    1,
                    0,
                    100,
                    Some(&nonce),
                )
                .unwrap();
            receipts.mark_submitted("hash").unwrap();
            receipts.mark_approval_consumed("hash").unwrap();
            persist_test_seam::on_step(&store.path, step, || panic!("persistence interruption"));
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    store
                        .consume(&nonce, &hash, ConsumedOutcome::Unknown)
                        .unwrap();
                }))
                .is_err()
            );
            assert!(matches!(
                store.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed { .. }
            ));
            assert!(!store.reject(&nonce, 300, 100).unwrap());
            assert!(
                !store
                    .consume(&nonce, &hash, ConsumedOutcome::Unknown)
                    .unwrap()
            );
            drop(store);
            let mut reopened = open_store(&dir);
            let holder = receipts.find_by_approval_nonce(&nonce).unwrap().unwrap();
            assert!(holder.submitted && holder.approval_consumed);
            if step == Step::Renamed {
                assert!(!reopened.reject(&nonce, 300, 100).unwrap());
                assert!(matches!(
                    reopened.record_sent_consumption(
                        &nonce,
                        &"cd".repeat(32),
                        ConsumedOutcome::Unknown
                    ),
                    Err(ApprovalError::InvalidEntry { .. })
                ));
            } else {
                assert!(matches!(
                    reopened.get(&nonce).unwrap().kind,
                    ApprovalKind::PaymentSimulated { .. }
                ));
                assert!(
                    reopened
                        .record_sent_consumption(&nonce, &hash, ConsumedOutcome::Unknown)
                        .unwrap()
                );
            }
        }
    }

    #[test]
    fn rejection_invalidates_a_stale_session_grant() {
        let (_dir, mut store, nonce) = terminal_fixture();
        // Isolate defensive invalidation from consumed-only grant acquisition.
        store
            .collection_evidence
            .insert(nonce.clone(), String::new());
        assert!(store.reject(&nonce, 110, 100).unwrap());
        assert!(!store.collection_evidence.contains_key(&nonce));
    }

    #[test]
    fn first_consumption_invalidates_a_stale_session_grant() {
        for call in [
            PendingApprovalStore::consume,
            PendingApprovalStore::record_sent_consumption,
        ] {
            let (_dir, mut store, nonce) = terminal_fixture();
            store
                .collection_evidence
                .insert(nonce.clone(), String::new());
            assert!(
                call(
                    &mut store,
                    &nonce,
                    &"ab".repeat(32),
                    ConsumedOutcome::Unknown
                )
                .unwrap()
            );
            assert!(!store.collection_evidence.contains_key(&nonce));
        }
    }

    /// A commit spends an approval by replacing it with a tombstone, not by
    /// removing it: the entry keeps its attestation and its expiry, and states
    /// which transaction it was spent on.
    #[test]
    fn consume_replaces_the_entry_and_keeps_its_attestation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let tx_hash = "ab".repeat(32);

        let toml_content = "[[pending]]\n\
             approval_nonce = \"AAAAAAAAAAAAAAAAAAAAAA\"\n\
             envelope_xdr_b64 = \"b64xdr\"\n\
             envelope_sha256_hex = \"aa\"\n\
             summary_to = \"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY\"\n\
             summary_amount_stroops = 100\n\
             summary_asset = \"XLM\"\n\
             summary_simulated_fee_stroops = 100\n\
             summary_simulated_seq_num = 1\n\
             attestation_blob_b64 = \"YXR0ZXN0YXRpb24\"\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 1000\n\
             expires_at_unix_ms = 9999999999999\n\
             ";
        std::fs::write(&path, toml_content).unwrap();

        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let replaced = store
                .consume("AAAAAAAAAAAAAAAAAAAAAA", &tx_hash, ConsumedOutcome::Unknown)
                .unwrap();
            assert!(replaced, "the entry must have been present");
        }

        // Reopened from disk: the tombstone round-trips, keeps the blob and
        // the original expiry, and names the transaction it was spent on.
        let store = PendingApprovalStore::open(path).unwrap();
        let entry = store
            .get("AAAAAAAAAAAAAAAAAAAAAA")
            .expect("the tombstone must still be in the store");
        match &entry.kind {
            ApprovalKind::Consumed {
                original_kind_name,
                tx_hash: recorded,
                outcome,
            } => {
                assert_eq!(original_kind_name, "PaymentSimulated");
                assert_eq!(recorded, &tx_hash);
                assert_eq!(*outcome, ConsumedOutcome::Unknown);
            }
            other => panic!("the entry must be a Consumed tombstone; got {other:?}"),
        }
        assert_eq!(
            entry.attestation_blob_b64.as_deref(),
            Some("YXR0ZXN0YXRpb24"),
            "the attestation the submission was made under is retained, unchanged"
        );
        assert_eq!(
            entry.expires_at_unix_ms, 9_999_999_999_999,
            "the tombstone expires on the original entry's schedule"
        );
        assert_eq!(entry.created_at_unix_ms, 1_000);
    }

    /// A confirmed commit records a confirmed outcome.
    #[test]
    fn a_confirmed_commit_records_a_confirmed_outcome() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let tx_hash = "cd".repeat(32);

        let toml_content = "[[pending]]\n\
             approval_nonce = \"BBBBBBBBBBBBBBBBBBBBBB\"\n\
             envelope_xdr_b64 = \"b64xdr\"\n\
             envelope_sha256_hex = \"aa\"\n\
             summary_to = \"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY\"\n\
             summary_amount_stroops = 100\n\
             summary_asset = \"XLM\"\n\
             summary_simulated_fee_stroops = 100\n\
             summary_simulated_seq_num = 1\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 1000\n\
             expires_at_unix_ms = 9999999999999\n\
             ";
        std::fs::write(&path, toml_content).unwrap();

        let mut store = PendingApprovalStore::open(path).unwrap();
        store
            .consume(
                "BBBBBBBBBBBBBBBBBBBBBB",
                &tx_hash,
                ConsumedOutcome::Confirmed,
            )
            .unwrap();
        let entry = store.get("BBBBBBBBBBBBBBBBBBBBBB").unwrap();
        assert!(matches!(
            entry.kind,
            ApprovalKind::Consumed {
                outcome: ConsumedOutcome::Confirmed,
                ..
            }
        ));
    }

    /// Consuming an unknown nonce is not an error: the commit path cannot tell
    /// an already-swept entry from one that was never there, and neither
    /// changes what it should do.
    #[test]
    fn consuming_an_unknown_nonce_is_not_an_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path).unwrap();
        let replaced = store
            .consume(
                "CCCCCCCCCCCCCCCCCCCCCC",
                &"ef".repeat(32),
                ConsumedOutcome::Unknown,
            )
            .unwrap();
        assert!(!replaced);
    }

    /// The tombstone refuses a transaction hash that is not a 64-character
    /// lowercase hex string: the value is what an operator reconciles with.
    #[test]
    fn consume_refuses_a_malformed_transaction_hash() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let toml_content = "[[pending]]\n\
             approval_nonce = \"DDDDDDDDDDDDDDDDDDDDDD\"\n\
             envelope_xdr_b64 = \"b64xdr\"\n\
             envelope_sha256_hex = \"aa\"\n\
             summary_to = \"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY\"\n\
             summary_amount_stroops = 100\n\
             summary_asset = \"XLM\"\n\
             summary_simulated_fee_stroops = 100\n\
             summary_simulated_seq_num = 1\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 1000\n\
             expires_at_unix_ms = 9999999999999\n\
             ";
        std::fs::write(&path, toml_content).unwrap();

        let mut store = PendingApprovalStore::open(path).unwrap();
        let err = store
            .consume("DDDDDDDDDDDDDDDDDDDDDD", "AB", ConsumedOutcome::Unknown)
            .expect_err("a malformed transaction hash must be refused");
        assert!(matches!(err, ApprovalError::InvalidEntry { .. }));
    }

    /// A tombstone carrying a cross-kind field is refused on open: the wire
    /// shape is one kind's, not several.
    #[test]
    fn a_consumed_entry_carrying_payment_fields_is_refused_on_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let toml_content = format!(
            "[[pending]]\n\
             approval_nonce = \"EEEEEEEEEEEEEEEEEEEEEE\"\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 1000\n\
             expires_at_unix_ms = 9999999999999\n\
             summary_to = \"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY\"\n\
             [pending.consumed]\n\
             original_kind_name = \"PaymentSimulated\"\n\
             tx_hash = \"{}\"\n\
             outcome = \"unknown\"\n",
            "ab".repeat(32)
        );
        std::fs::write(&path, toml_content).unwrap();

        let err = PendingApprovalStore::open(path)
            .expect_err("a contaminated tombstone must be refused on open");
        assert!(matches!(
            err,
            ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
        ));
    }

    /// An outcome label the wallet does not write is refused on open.
    #[test]
    fn a_consumed_entry_with_an_unknown_outcome_is_refused_on_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        let toml_content = format!(
            "[[pending]]\n\
             approval_nonce = \"FFFFFFFFFFFFFFFFFFFFFF\"\n\
             process_uid = \"1000\"\n\
             created_at_unix_ms = 1000\n\
             expires_at_unix_ms = 9999999999999\n\
             [pending.consumed]\n\
             original_kind_name = \"PaymentSimulated\"\n\
             tx_hash = \"{}\"\n\
             outcome = \"maybe\"\n",
            "ab".repeat(32)
        );
        std::fs::write(&path, toml_content).unwrap();

        let err = PendingApprovalStore::open(path)
            .expect_err("an unrecognised outcome must be refused on open");
        assert!(matches!(
            err,
            ApprovalError::Toml { .. } | ApprovalError::InvalidEntry { .. }
        ));
    }
    #[test]
    fn verify_rule_proposal_gate_refuses_stored_chain_mismatch() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut entry = make_rule_proposal_entry_with(
            RULE_PROPOSAL_SMART_ACCOUNT,
            valid_rule_proposal_snapshot(),
            DEFAULT_TTL_MS,
        );
        if let ApprovalKind::RuleProposalSimulated {
            chain_id,
            network_passphrase,
            ..
        } = &mut entry.kind
        {
            *chain_id = "stellar:mainnet".to_owned();
            *network_passphrase = "Public Global Stellar Network ; September 2015".to_owned();
        }
        let digest = bind_rule_entry(&mut entry);
        let nonce = entry.approval_nonce.clone();
        let process_uid = entry.process_uid.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let key = [0x55u8; 32];
        let blob = super::super::attestation::compute_attestation_v4(
            &key,
            &crate::approval::AttestationBinding::new("rule-profile", "stellar:mainnet"),
            &nonce,
            &digest,
            &process_uid,
            &store.get(&nonce).unwrap().attested_lifetime(),
            &AttestedApprover::Local,
        );
        store
            .record_rule_proposal_attestation(&nonce, blob, AttestedApprover::Local)
            .unwrap();

        let result = store.verify_rule_proposal_gate(
            &nonce,
            &digest,
            &key,
            &crate::approval::AttestationBinding::new("rule-profile", "stellar:mainnet"),
            &blob,
            TEST_NOW_MS,
        );
        assert!(result.is_ok(), "expected Ok, got {result:?}");
        assert!(
            store
                .verify_rule_proposal_gate(
                    &nonce,
                    &digest,
                    &key,
                    &crate::approval::AttestationBinding::new("other", "stellar:mainnet"),
                    &blob,
                    TEST_NOW_MS
                )
                .is_err()
        );
        if let ApprovalKind::RuleProposalSimulated { chain_id, .. } = &mut store
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == nonce)
            .unwrap()
            .kind
        {
            *chain_id = "stellar:testnet".to_owned();
        }
        let binding = crate::approval::AttestationBinding::new("rule-profile", "stellar:mainnet");
        assert!(crate::approval::verify_attestation(
            &key,
            &binding,
            &nonce,
            &digest,
            &process_uid,
            &store.get(&nonce).unwrap().attestation_scope().unwrap(),
            &blob
        ));
        assert!(
            store
                .verify_rule_proposal_gate(&nonce, &digest, &key, &binding, &blob, TEST_NOW_MS)
                .is_err()
        );
    }
    #[test]
    fn verify_mpp_charge_attestation_refuses_stored_profile_mismatch() {
        let dir = TempDir::new().unwrap();
        let AttestedMppStore {
            mut reopened,
            now,
            fingerprint,
            artifact,
            nonce,
            process_uid,
            key,
            blob,
        } = attested_mpp_store(&dir);
        if let ApprovalKind::MppChargeSimulated { profile, .. } = &mut reopened
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == nonce)
            .unwrap()
            .kind
        {
            *profile = "other".to_owned();
        }
        let binding = crate::approval::AttestationBinding::new("mpp-profile", "stellar:testnet");
        assert!(crate::approval::verify_attestation(
            &key,
            &binding,
            &nonce,
            &super::super::mpp::approval_subject(&fingerprint, &artifact),
            &process_uid,
            &reopened.get(&nonce).unwrap().attestation_scope().unwrap(),
            &blob
        ));
        assert!(!reopened.verify_mpp_charge_attestation(
            &key,
            &binding,
            &nonce,
            &fingerprint,
            &artifact,
            now
        ));
    }
    #[test]
    fn verify_mpp_charge_attestation_refuses_stored_chain_id_mismatch() {
        let dir = TempDir::new().unwrap();
        let AttestedMppStore {
            mut reopened,
            now,
            fingerprint,
            artifact,
            nonce,
            process_uid,
            key,
            blob,
        } = attested_mpp_store(&dir);
        if let ApprovalKind::MppChargeSimulated { chain_id, .. } = &mut reopened
            .entries
            .iter_mut()
            .find(|e| e.approval_nonce == nonce)
            .unwrap()
            .kind
        {
            *chain_id = "stellar:mainnet".to_owned();
        }
        let binding = crate::approval::AttestationBinding::new("mpp-profile", "stellar:testnet");
        assert!(crate::approval::verify_attestation(
            &key,
            &binding,
            &nonce,
            &super::super::mpp::approval_subject(&fingerprint, &artifact),
            &process_uid,
            &reopened.get(&nonce).unwrap().attestation_scope().unwrap(),
            &blob
        ));
        assert!(!reopened.verify_mpp_charge_attestation(
            &key,
            &binding,
            &nonce,
            &fingerprint,
            &artifact,
            now
        ));
    }

    fn make_trustline_entry(limit: Option<i64>) -> PendingApproval {
        PendingApproval::new_trustline_pending(
            "trustline-xdr".to_owned(),
            b"trustline-xdr",
            VALID_SUMMARY_TO.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            limit,
            123,
            456,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    #[test]
    fn trustline_simulated_roundtrips_all_limits() {
        for limit in [None, Some(0), Some(9_007_199_254_740_993)] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("trustline.toml");
            let entry = make_trustline_entry(limit);
            let nonce = entry.approval_nonce.clone();
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.insert(entry.clone(), TEST_NOW_MS).unwrap();
            drop(store);
            let text = std::fs::read_to_string(&path).unwrap();
            let wire: toml::Value = toml::from_str(&text).unwrap();
            let row = &wire["pending"][0];
            assert!(row.get("summary_to").is_none());
            assert!(row.get("envelope_xdr_b64").is_none());
            let sub = &row["trustline_simulated"];
            let mut expected = toml::Table::from_iter([
                (
                    "envelope_xdr_b64".to_owned(),
                    toml::Value::String("trustline-xdr".to_owned()),
                ),
                (
                    "envelope_sha256_hex".to_owned(),
                    toml::Value::String(hex_encode(&super::super::envelope_sha256(
                        b"trustline-xdr",
                    ))),
                ),
                (
                    "holder".to_owned(),
                    toml::Value::String(VALID_SUMMARY_TO.to_owned()),
                ),
                (
                    "asset_code".to_owned(),
                    toml::Value::String("USDC".to_owned()),
                ),
                (
                    "asset_issuer".to_owned(),
                    toml::Value::String(TESTNET_USDC_ISSUER.to_owned()),
                ),
                (
                    "simulated_fee_stroops".to_owned(),
                    toml::Value::Integer(123),
                ),
                ("simulated_seq_num".to_owned(), toml::Value::Integer(456)),
            ]);
            if let Some(limit) = limit {
                expected.insert("limit_stroops".to_owned(), toml::Value::Integer(limit));
            } else {
                assert!(sub.get("limit_stroops").is_none());
            }
            assert_eq!(sub.as_table().unwrap(), &expected);
            let store = PendingApprovalStore::open(path).unwrap();
            let loaded = store.get(&nonce).unwrap();
            assert_eq!(loaded.approval_nonce, entry.approval_nonce);
            assert_eq!(loaded.process_uid, entry.process_uid);
            assert_eq!(loaded.created_at_unix_ms, entry.created_at_unix_ms);
            assert_eq!(loaded.expires_at_unix_ms, entry.expires_at_unix_ms);
            let ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                summary_holder,
                summary_asset_code,
                summary_asset_issuer,
                summary_limit_stroops,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
            } = &loaded.kind
            else {
                panic!("expected trustline")
            };
            assert_eq!(envelope_xdr_b64, "trustline-xdr");
            assert_eq!(
                envelope_sha256_hex,
                &hex_encode(&super::super::envelope_sha256(b"trustline-xdr"))
            );
            assert_eq!(summary_holder, VALID_SUMMARY_TO);
            assert_eq!(summary_asset_code, "USDC");
            assert_eq!(summary_asset_issuer, TESTNET_USDC_ISSUER);
            assert_eq!(*summary_limit_stroops, limit);
            assert_eq!(*summary_simulated_fee_stroops, 123);
            assert_eq!(*summary_simulated_seq_num, 456);
        }
    }

    #[test]
    fn trustline_rejects_flat_payment_contamination() {
        let mut payment = make_payment_entry(DEFAULT_TTL_MS);
        if let ApprovalKind::PaymentSimulated { summary_memo, .. } = &mut payment.kind {
            *summary_memo = Some("memo".to_owned());
        }
        let payment = toml::Value::try_from(&payment).unwrap();
        for field in [
            "envelope_xdr_b64",
            "envelope_sha256_hex",
            "summary_to",
            "summary_amount_stroops",
            "summary_asset",
            "summary_memo",
            "summary_simulated_fee_stroops",
            "summary_simulated_seq_num",
        ] {
            let mut wire = toml::Value::try_from(make_trustline_entry(None)).unwrap();
            wire.as_table_mut()
                .unwrap()
                .insert(field.to_owned(), payment[field].clone());
            let error =
                toml::from_str::<PendingApproval>(&toml::to_string(&wire).unwrap()).unwrap_err();
            assert!(
                error.to_string().contains("contamination"),
                "{field}: {error}"
            );
        }
    }

    #[test]
    fn trustline_rejects_competing_subtables() {
        let mut rejected = make_payment_entry(DEFAULT_TTL_MS);
        rejected.kind = ApprovalKind::Rejected {
            original_kind_name: "PaymentSimulated".to_owned(),
        };
        let mut consumed = rejected.clone();
        consumed.kind = ApprovalKind::Consumed {
            original_kind_name: "PaymentSimulated".to_owned(),
            tx_hash: "ab".repeat(32),
            outcome: ConsumedOutcome::Unknown,
        };
        let claim = PendingApproval::new_claim_pending(
            "xdr".to_owned(),
            b"xdr",
            "ab".repeat(36),
            format!("B{}", "A".repeat(57)),
            "XLM".to_owned(),
            1,
            VALID_SUMMARY_TO.to_owned(),
            100,
            1,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let opt_in = PendingApproval::new_trustline_clawback_opt_in_pending(
            "stellar:testnet".to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let mpp = crate::approval::fixtures::bind_mpp_entry(
            PendingApproval::new_mpp_charge_pending(
                [1; 32],
                [2; 32],
                "default".to_owned(),
                "stellar:testnet".to_owned(),
                VALID_SUMMARY_TO.to_owned(),
                "mcp".to_owned(),
                "merchant".to_owned(),
                "tools/charge".to_owned(),
                "100".to_owned(),
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
                VALID_SUMMARY_TO.to_owned(),
                approval_now_unix_ms().unwrap() / 1000 + 3600,
                100,
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            )
            .unwrap(),
        );
        for (field, entry) in [
            ("sign_with_passkey", make_passkey_entry(DEFAULT_TTL_MS)),
            (
                "register_passkey",
                make_register_passkey_entry(DEFAULT_TTL_MS),
            ),
            (
                "toolset_first_invoke_gate",
                make_toolset_gate_entry(DEFAULT_TTL_MS),
            ),
            ("trustline_clawback_opt_in", opt_in),
            ("claim_simulated", claim),
            (
                "rule_proposal_simulated",
                make_rule_proposal_entry(DEFAULT_TTL_MS),
            ),
            ("mpp_charge_simulated", mpp),
            ("rejected", rejected),
            ("consumed", consumed),
        ] {
            let mut wire = toml::Value::try_from(make_trustline_entry(None)).unwrap();
            wire.as_table_mut().unwrap().insert(
                field.to_owned(),
                toml::Value::try_from(entry).unwrap()[field].clone(),
            );
            let error =
                toml::from_str::<PendingApproval>(&toml::to_string(&wire).unwrap()).unwrap_err();
            assert!(
                error.to_string().contains("multiple kind sub-tables"),
                "{field}: {error}"
            );
        }
    }

    #[test]
    fn trustline_attested_roundtrip_rejects_passkey_contamination() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("trustline.toml");
        let entry = make_trustline_entry(None);
        let nonce = entry.approval_nonce.clone();
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_attestation_at(&nonce, [42; 32], AttestedApprover::Local, TEST_NOW_MS)
            .unwrap();
        drop(store);
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let entry = store.get(&nonce).unwrap();
        assert_eq!(
            entry.attestation_blob_b64,
            Some(URL_SAFE_NO_PAD.encode([42; 32]))
        );
        for (field, value) in [
            (
                "passkey_assertion",
                toml::Value::try_from(make_assertion()).unwrap(),
            ),
            (
                "registration_input",
                toml::Value::try_from(make_registration_input()).unwrap(),
            ),
        ] {
            let mut wire = toml::Value::try_from(entry).unwrap();
            wire.as_table_mut().unwrap().insert(field.to_owned(), value);
            let error =
                toml::from_str::<PendingApproval>(&toml::to_string(&wire).unwrap()).unwrap_err();
            assert!(
                error.to_string().contains("contamination"),
                "{field}: {error}"
            );
        }
        store
            .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Confirmed)
            .unwrap();
        drop(store);
        let store = PendingApprovalStore::open(path).unwrap();
        assert!(matches!(&store.get(&nonce).unwrap().kind,
            ApprovalKind::Consumed { original_kind_name, .. } if original_kind_name == "TrustlineSimulated"));
    }

    #[test]
    fn trustline_constructor_and_loader_reject_unsafe_fields() {
        for (field, value) in [
            ("holder", toml::Value::String("bad-holder".to_owned())),
            ("asset_issuer", toml::Value::String("bad-issuer".to_owned())),
            ("limit_stroops", toml::Value::Integer(-1)),
            ("asset_code", toml::Value::String("US\u{1b}DC".to_owned())),
            ("asset_code", toml::Value::String("US\nDC".to_owned())),
            ("asset_code", toml::Value::String("US\u{202e}DC".to_owned())),
            ("asset_code", toml::Value::String("ÜSDC".to_owned())),
            ("asset_code", toml::Value::String(String::new())),
            (
                "asset_code",
                toml::Value::String("ABCDEFGHIJKLM".to_owned()),
            ),
        ] {
            let mut wire = toml::Value::try_from(make_trustline_entry(Some(100))).unwrap();
            wire["trustline_simulated"][field] = value;
            let ts = &wire["trustline_simulated"];
            let expected_error = match field {
                "holder" => "trustline holder",
                "asset_issuer" => "trustline issuer",
                "limit_stroops" => "trustline limit",
                "asset_code" => "trustline asset code",
                _ => unreachable!(),
            };
            let error = PendingApproval::new_trustline_pending(
                "xdr".to_owned(),
                b"xdr",
                ts["holder"].as_str().unwrap().to_owned(),
                ts["asset_code"].as_str().unwrap().to_owned(),
                ts["asset_issuer"].as_str().unwrap().to_owned(),
                ts.get("limit_stroops").and_then(toml::Value::as_integer),
                100,
                1,
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            )
            .unwrap_err();
            assert!(
                error.to_string().contains(expected_error),
                "constructor {field}: {error}"
            );
            let error =
                toml::from_str::<PendingApproval>(&toml::to_string(&wire).unwrap()).unwrap_err();
            assert!(
                error.to_string().contains(expected_error),
                "loader {field}: {error}"
            );
        }
    }

    #[test]
    fn unknown_sub_table_fails_the_whole_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("unknown.toml");
        let payment = make_payment_entry(DEFAULT_TTL_MS);
        let mut unknown = toml::Value::try_from(make_trustline_entry(None)).unwrap();
        let future = unknown
            .as_table_mut()
            .unwrap()
            .remove("trustline_simulated")
            .unwrap();
        unknown
            .as_table_mut()
            .unwrap()
            .insert("future_approval_kind".to_owned(), future);
        let wire = toml::Value::Table(toml::Table::from_iter([(
            "pending".to_owned(),
            toml::Value::Array(vec![toml::Value::try_from(payment).unwrap(), unknown]),
        )]));
        std::fs::write(&path, toml::to_string(&wire).unwrap()).unwrap();
        assert!(PendingApprovalStore::open(path).is_err());
    }

    #[test]
    fn redact_g_strkey_handles_multibyte_boundaries() {
        for input in ["abcdé123456", "abcdefé1234"] {
            assert_eq!(redact_g_strkey(input), "<redacted>");
        }
    }

    #[test]
    fn trustline_debug_redacts_identifiers() {
        let entry = make_trustline_entry(Some(500));
        let debug = format!("{entry:?}");
        for secret in ["trustline-xdr", VALID_SUMMARY_TO, TESTNET_USDC_ISSUER] {
            assert!(!debug.contains(secret), "{debug}");
        }
        assert!(debug.contains(&format!(
            "holder_redacted: {:?}",
            redact_g_strkey(VALID_SUMMARY_TO)
        )));
        assert!(debug.contains(&format!(
            "asset_issuer_redacted: {:?}",
            redact_g_strkey(TESTNET_USDC_ISSUER)
        )));
        for shown in [
            "TrustlineSimulated",
            "summary_asset_code: \"USDC\"",
            "summary_limit_stroops: Some(500)",
            "summary_simulated_fee_stroops: 123",
            "summary_simulated_seq_num: 456",
        ] {
            assert!(debug.contains(shown), "{debug}");
        }
        assert!(debug.contains(&hex_encode(&super::super::envelope_sha256(
            b"trustline-xdr"
        ))));
    }

    #[test]
    fn governing_ttl_follows_decision() {
        use crate::policy::{ApprovalRequest, Decision, DenyReason, Evaluation};
        for (decision, expected) in [
            (Decision::Allow, 600_000),
            (
                Decision::RequireApproval(ApprovalRequest::new("approval".into(), 300)),
                300_000,
            ),
            (Decision::Deny(DenyReason::AssetNotAllowlisted), 0),
        ] {
            assert_eq!(
                governing_ttl_ms(&Evaluation {
                    decision,
                    value_effects: None,
                    provisional: false,
                    rule_ordinal: None,
                }),
                expected
            );
        }
    }

    #[test]
    fn claim_unknown_value_round_trip() {
        let entry = PendingApproval::new_claim_pending_unvalued(
            "claim".into(),
            b"claim",
            valid_balance_id_hex72(),
            VALID_BALANCE_ID_STRKEY.into(),
            VALID_SUMMARY_TO.into(),
            200,
            777,
            "1000".into(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let encoded = toml::to_string(&entry).unwrap();
        assert!(!encoded.contains("summary_asset"));
        assert!(!encoded.contains("summary_amount_stroops"));
        let decoded: PendingApproval = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded.kind, entry.kind);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pending.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        drop(store);
        assert_eq!(
            PendingApprovalStore::open(path)
                .unwrap()
                .get(&entry.approval_nonce)
                .unwrap()
                .kind,
            entry.kind
        );
        for field in ["summary_asset = \"XLM\"", "summary_amount_stroops = 5"] {
            let bad = encoded.replace("[claim_simulated]", &format!("[claim_simulated]\n{field}"));
            assert!(toml::from_str::<PendingApproval>(&bad).is_err());
        }
        let known = make_claim_entry(DEFAULT_TTL_MS);
        let known_bytes = toml::to_string(&known).unwrap();
        assert!(known_bytes.contains("summary_asset = \"XLM\""));
        assert!(known_bytes.contains("summary_amount_stroops = 50000000"));
        assert_eq!(
            &known_bytes[known_bytes.find("[claim_simulated]").unwrap()..],
            r#"[claim_simulated]
envelope_xdr_b64 = "b64xdr"
envelope_sha256_hex = "bda67bc63ee56caf138ff361ac0fcf6ab71b8a90c52610652a1605f81041a17c"
summary_balance_id_hex72 = "00000000abababababababababababababababababababababababababababababababab"
summary_balance_id_strkey = "BAAKXK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK6UVM"
summary_asset = "XLM"
summary_amount_stroops = 50000000
summary_source = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
summary_simulated_fee_stroops = 200
summary_simulated_seq_num = 777
"#
        );
        assert_eq!(
            toml::to_string(&toml::from_str::<PendingApproval>(&known_bytes).unwrap()).unwrap(),
            known_bytes
        );
    }

    fn x402_root(amount: i128) -> stellar_xdr::SorobanAuthorizedInvocation {
        use stellar_xdr::{
            AccountId, ContractId, Hash, InvokeContractArgs, PublicKey, ScAddress, ScVal,
            SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Uint256,
        };
        let account = |byte| {
            ScVal::Address(ScAddress::Account(AccountId(
                PublicKey::PublicKeyTypeEd25519(Uint256([byte; 32])),
            )))
        };
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([7; 32]))),
                function_name: "transfer".try_into().unwrap(),
                args: vec![account(4), account(5), ScVal::from(amount)]
                    .try_into()
                    .unwrap(),
            }),
            sub_invocations: vec![].try_into().unwrap(),
        }
    }

    fn x402_entry(home_domain: Option<String>) -> PendingApproval {
        PendingApproval::new_x402_pending(
            &[1; 32],
            &x402_root(12),
            home_domain,
            "1000".into(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    #[test]
    fn x402_pending_derives_terms_from_the_invocation() {
        let entry = x402_entry(None);
        let ApprovalKind::X402Payment {
            payee,
            amount,
            asset,
            ..
        } = &entry.kind
        else {
            panic!("x402 kind required")
        };
        assert_eq!(
            payee,
            &stellar_strkey::ed25519::PublicKey([5; 32])
                .to_string()
                .to_string()
        );
        assert_eq!(amount, "12");
        assert_eq!(
            asset,
            &stellar_strkey::Contract([7; 32]).to_string().to_string()
        );
        for amount in [0, -1] {
            assert!(matches!(
                PendingApproval::new_x402_pending(
                    &[1; 32],
                    &x402_root(amount),
                    None,
                    "1000".into(),
                    DEFAULT_TTL_MS,
                ),
                Err(ApprovalError::Invalid { .. })
            ));
        }
        let mut other = x402_root(12);
        let stellar_xdr::SorobanAuthorizedFunction::ContractFn(function) = &mut other.function
        else {
            unreachable!()
        };
        function.function_name = "approve".try_into().unwrap();
        assert!(matches!(
            PendingApproval::new_x402_pending(
                &[1; 32],
                &other,
                None,
                "1000".into(),
                DEFAULT_TTL_MS
            ),
            Err(ApprovalError::Invalid { .. })
        ));
    }

    #[test]
    fn x402_payer_must_be_an_address() {
        use crate::approval::view::{ApprovalSummaryView, PendingApprovalView};
        use stellar_xdr::WriteXdr as _;
        let mut not_address = x402_root(12);
        let stellar_xdr::SorobanAuthorizedFunction::ContractFn(function) =
            &mut not_address.function
        else {
            unreachable!()
        };
        let mut args = function.args.to_vec();
        args[0] = stellar_xdr::ScVal::U32(4);
        function.args = args.try_into().unwrap();
        assert!(matches!(
            PendingApproval::new_x402_pending(
                &[1; 32],
                &not_address,
                None,
                "1000".into(),
                DEFAULT_TTL_MS
            ),
            Err(ApprovalError::Invalid { .. })
        ));

        let mut entry = x402_entry(None);
        let ApprovalKind::X402Payment {
            root_invocation_xdr,
            ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        *root_invocation_xdr = not_address
            .to_xdr_base64(stellar_xdr::Limits::none())
            .unwrap();
        let ApprovalSummaryView::X402Payment {
            payee,
            amount,
            asset,
            ..
        } = PendingApprovalView::from_entry(&entry, TEST_NOW_MS).summary
        else {
            panic!("x402 view required")
        };
        assert_eq!((payee, amount, asset), (None, None, None));
    }

    #[test]
    fn x402_reload_validates_digest_and_invocation() {
        let bytes = toml::to_string(&x402_entry(None)).unwrap();
        let valid: toml::Value = toml::from_str(&bytes).unwrap();
        assert!(valid.clone().try_into::<PendingApproval>().is_ok());
        let mut upper = valid.clone();
        let digest = upper["x402_payment"]["intent_digest"]
            .as_str()
            .unwrap()
            .to_ascii_uppercase();
        upper["x402_payment"]["intent_digest"] = toml::Value::String(digest);
        assert!(
            upper
                .try_into::<PendingApproval>()
                .unwrap_err()
                .to_string()
                .contains("intent digest must be lowercase hex")
        );
        let mut undecodable = valid;
        undecodable["x402_payment"]["root_invocation_xdr"] = toml::Value::String("AAAA".to_owned());
        assert!(undecodable.try_into::<PendingApproval>().is_err());
    }

    #[test]
    fn x402_pending_round_trip() {
        for domain in [None, Some("merchant.example".into())] {
            let entry = x402_entry(domain.clone());
            let bytes = toml::to_string(&entry).unwrap();
            assert!(bytes.contains("[x402_payment]"));
            let mut golden = r#"[x402_payment]
intent_digest = "475f55b4485773675cc0b84d4c31c6200b5a503f609d3ff390bbc37acdc8c133"
root_invocation_xdr = "AAAAAAAAAAEHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwAAAAh0cmFuc2ZlcgAAAAMAAAASAAAAAAAAAAAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAAAABIAAAAAAAAAAAUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFAAAACgAAAAAAAAAAAAAAAAAAAAwAAAAA"
payee = "GACQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKG7N"
amount = "12"
asset = "CADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP5KR"
"#.to_owned();
            if domain.is_some() {
                golden.push_str("home_domain = \"merchant.example\"\n");
            }
            assert_eq!(&bytes[bytes.find("[x402_payment]").unwrap()..], golden);

            assert_eq!(bytes.contains("home_domain ="), domain.is_some());
            assert_eq!(entry.kind.kind_name(), "X402Payment");
            let decoded: PendingApproval = toml::from_str(&bytes).unwrap();
            assert_eq!(decoded.kind, entry.kind);
            assert_eq!(toml::to_string(&decoded).unwrap(), bytes);
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("pending.toml");
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            drop(store);
            assert_eq!(
                PendingApprovalStore::open(path)
                    .unwrap()
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .kind,
                entry.kind
            );
            let claim = toml::to_string(&make_claim_entry(DEFAULT_TTL_MS)).unwrap();
            let claim_table = &claim[claim.find("[claim_simulated]").unwrap()..];
            assert!(toml::from_str::<PendingApproval>(&format!("{bytes}\n{claim_table}")).is_err());
            assert!(
                toml::from_str::<PendingApproval>(&format!("envelope_xdr_b64 = \"AA==\"\n{bytes}"))
                    .is_err()
            );
            let mut bad: toml::Value = toml::from_str(&bytes).unwrap();
            bad["x402_payment"]["amount"] = toml::Value::String("0".into());
            assert!(bad.try_into::<PendingApproval>().is_err());
        }
    }
    /// Terms edited after consent, with the original fingerprint and its
    /// valid attestation left in place, are refused at commit by the term
    /// check alone: the fingerprint, artifact and HMAC all still match.
    #[test]
    fn mpp_attestation_refuses_terms_edited_after_consent() {
        for field in ["amount", "recipient"] {
            let dir = TempDir::new().unwrap();
            let mut fixture = attested_mpp_store(&dir);
            let entry = fixture
                .reopened
                .entries
                .iter_mut()
                .find(|entry| entry.approval_nonce == fixture.nonce)
                .unwrap();
            let ApprovalKind::MppChargeSimulated {
                amount, recipient, ..
            } = &mut entry.kind
            else {
                unreachable!()
            };
            match field {
                "amount" => "7".clone_into(amount),
                _ => {
                    "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".clone_into(recipient)
                }
            }
            assert!(
                !fixture.reopened.verify_mpp_charge_attestation(
                    &fixture.key,
                    &crate::approval::AttestationBinding::new("mpp-profile", "stellar:testnet"),
                    &fixture.nonce,
                    &fixture.fingerprint,
                    &fixture.artifact,
                    fixture.now
                ),
                "{field}"
            );
        }
    }

    #[test]
    fn mpp_attestation_refuses_fingerprint_replacement_after_consent() {
        let dir = TempDir::new().unwrap();
        let mut fixture = attested_mpp_store(&dir);
        let entry = fixture
            .reopened
            .entries
            .iter_mut()
            .find(|entry| entry.approval_nonce == fixture.nonce)
            .unwrap();
        if let ApprovalKind::MppChargeSimulated { amount, .. } = &mut entry.kind {
            *amount = "7".to_owned();
        }
        *entry = super::super::fixtures::bind_mpp_entry(entry.clone());
        let ApprovalKind::MppChargeSimulated {
            authorization_fingerprint,
            ..
        } = &entry.kind
        else {
            unreachable!()
        };
        let changed = *authorization_fingerprint;
        assert!(!fixture.reopened.verify_mpp_charge_attestation(
            &fixture.key,
            &crate::approval::AttestationBinding::new("mpp-profile", "stellar:testnet"),
            &fixture.nonce,
            &changed,
            &fixture.artifact,
            fixture.now
        ));
    }

    /// A remote approver round-trips through the file with its credential
    /// ID and selects the version 4 layout. A malformed approver is refused
    /// before anything is written, and a hand-edited approver that names
    /// another shape, an unknown field, or no attestation refuses to load.
    #[test]
    fn remote_attestation_authenticates_approver() {
        use super::super::attestation::{AttestationScope, PENDING_ATTESTATION_VERSION};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let approver = AttestedApprover::Remote {
            credential_id_b64url: "AAECAw".to_owned(),
        };
        let nonce = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = make_payment_entry(DEFAULT_TTL_MS);
            let nonce = entry.approval_nonce.clone();
            store.insert(entry, TEST_NOW_MS).unwrap();
            store
                .record_attestation(&nonce, [0x42; 32], approver.clone())
                .unwrap();
            nonce
        };
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("[pending.attested_approver]"), "{text}");
        let store = PendingApprovalStore::open(path.clone()).unwrap();
        let record = store.get(&nonce).unwrap();
        assert_eq!(record.attestation_version, PENDING_ATTESTATION_VERSION);
        assert!(record.attested_approver.as_ref() == Some(&approver));
        let scope = record.attestation_scope().unwrap();
        assert!(matches!(scope, AttestationScope::V4(_, a) if *a == approver));
        drop(store);

        let malformed_dir = TempDir::new().unwrap();
        let malformed_path = malformed_dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(malformed_path.clone()).unwrap();
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let malformed_nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        for id in ["", "AAECAx", "AAECAw=="] {
            let err = store
                .record_attestation(
                    &malformed_nonce,
                    [0x42; 32],
                    AttestedApprover::Remote {
                        credential_id_b64url: id.to_owned(),
                    },
                )
                .unwrap_err();
            assert!(
                matches!(err, ApprovalError::Invalid { .. }),
                "{id}: {err:?}"
            );
        }
        drop(store);
        let store = PendingApprovalStore::open(malformed_path).unwrap();
        let record = store.get(&malformed_nonce).unwrap();
        assert!(record.attestation_blob_b64.is_none());
        assert!(record.attested_approver.is_none());
        drop(store);

        let original = std::fs::read_to_string(&path).unwrap();
        let header =
            "[pending.attested_approver]\nkind = \"remote\"\ncredential_id_b64url = \"AAECAw\"";
        assert!(original.contains(header), "{original}");
        for replacement in [
            "[pending.attested_approver]\nkind = \"local\"\ncredential_id_b64url = \"AAECAw\"",
            "[pending.attested_approver]\nkind = \"remote\"",
            "[pending.attested_approver]\nkind = \"remote\"\ncredential_id_b64url = \"AAECAx\"",
            "[pending.attested_approver]\nkind = \"operator\"\ncredential_id_b64url = \"AAECAw\"",
            "[pending.attested_approver]\nkind = \"remote\"\ncredential_id_b64url = \"AAECAw\"\nrp_id = \"x\"",
        ] {
            std::fs::write(&path, original.replace(header, replacement)).unwrap();
            assert!(
                PendingApprovalStore::open(path.clone()).is_err(),
                "{replacement}"
            );
        }
        let without_blob: String = original
            .lines()
            .filter(|line| !line.starts_with("attestation_blob_b64"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_ne!(without_blob, original.trim_end());
        std::fs::write(&path, without_blob).unwrap();
        assert!(PendingApprovalStore::open(path.clone()).is_err());
        std::fs::write(&path, &original).unwrap();
        assert!(PendingApprovalStore::open(path).is_ok());
    }

    /// The creation time of every entry in the base inbox vector.
    const BASE_INBOX_CREATED_MS: u64 = 1_700_000_000_000;

    /// The entries of the base inbox vector: every inbox kind, and each
    /// attestable kind under attestation versions 2 to 5, with fixed nonces
    /// and times.
    fn base_inbox_entries() -> Vec<PendingApproval> {
        use super::super::fixtures;
        let receipt = fixtures::fixed_presence_receipt(BASE_INBOX_CREATED_MS);
        let passkey = AttestedApprover::MainnetPasskey {
            credential_id_b64url: receipt.credential_id_b64url(),
        };
        let remote = AttestedApprover::Remote {
            credential_id_b64url: "AAECAw".to_owned(),
        };
        let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
        let destination = stellar_strkey::ed25519::PublicKey([2; 32]).to_string();
        let uid = "1000".to_owned();
        let layouts: [(
            u32,
            Option<AttestedApprover>,
            Option<MainnetPresenceReceipt>,
        ); 5] = [
            (2, None, None),
            (3, None, None),
            (4, Some(AttestedApprover::Local), None),
            (4, Some(remote), None),
            (5, Some(passkey), Some(receipt)),
        ];
        let attest = |entry: &PendingApproval,
                      (version, approver, receipt): &(
            u32,
            Option<AttestedApprover>,
            Option<MainnetPresenceReceipt>,
        )| {
            let mut attested = entry.clone();
            attested.attestation_blob_b64 =
                Some(URL_SAFE_NO_PAD.encode([u8::try_from(*version).unwrap(); 32]));
            attested.attestation_version = *version;
            attested.attested_approver.clone_from(approver);
            attested.mainnet_presence.clone_from(receipt);
            attested
        };
        let mainnet_kinds = [
            fixtures::payment_pending(
                &source,
                &destination,
                "XLM",
                10,
                Some("base"),
                100,
                7,
                uid.clone(),
                DEFAULT_TTL_MS,
            ),
            fixtures::claim_pending(
                &source,
                [9; 32],
                Some(("XLM", 5)),
                100,
                7,
                uid.clone(),
                DEFAULT_TTL_MS,
            ),
            fixtures::trustline_pending(
                &source,
                "USDC",
                TESTNET_USDC_ISSUER,
                Some(100),
                100,
                7,
                uid.clone(),
                DEFAULT_TTL_MS,
            ),
            x402_entry(None),
            PendingApproval::new_trustline_clawback_opt_in_pending(
                "stellar:mainnet".to_owned(),
                "USDC".to_owned(),
                TESTNET_USDC_ISSUER.to_owned(),
                uid.clone(),
                DEFAULT_TTL_MS,
            )
            .unwrap(),
        ];
        let mut entries = Vec::new();
        for entry in &mainnet_kinds {
            entries.push(entry.clone());
            entries.extend(layouts.iter().map(|layout| attest(entry, layout)));
        }
        let testnet_attested = [
            make_rule_proposal_entry(DEFAULT_TTL_MS),
            fixtures::bind_mpp_entry(
                PendingApproval::new_mpp_charge_pending_at(
                    [0; 32],
                    [0x22; 32],
                    "a".to_owned(),
                    "stellar:testnet".to_owned(),
                    SHAPED_G.to_owned(),
                    "mcp".to_owned(),
                    "merchant".to_owned(),
                    "tools/charge".to_owned(),
                    "1000000".to_owned(),
                    "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
                    SHAPED_G.to_owned(),
                    BASE_INBOX_CREATED_MS / 1_000 + 3_600,
                    1_100,
                    uid.clone(),
                    60_000,
                    BASE_INBOX_CREATED_MS,
                )
                .unwrap(),
            ),
        ];
        for entry in &testnet_attested {
            entries.push(entry.clone());
            entries.push(attest(entry, &layouts[2]));
        }
        let mut register = make_register_passkey_entry(DEFAULT_TTL_MS);
        let ApprovalKind::RegisterPasskey {
            registration_challenge,
            ..
        } = &mut register.kind
        else {
            panic!("register passkey kind required")
        };
        *registration_challenge = Some([0x33; 32]);
        // The released vector records a request whose destination fails its
        // checksum; the constructor refuses that text, so the fixture sets it.
        let mut released_gate = make_toolset_gate_entry(DEFAULT_TTL_MS);
        set_destination(&mut released_gate, SHAPED_G);
        entries.extend([make_passkey_entry(DEFAULT_TTL_MS), register, released_gate]);
        let tombstones = [
            attest(&mainnet_kinds[0], &layouts[4]),
            attest(&mainnet_kinds[1], &layouts[2]),
            mainnet_kinds[2].clone(),
        ];
        let first_tombstone = entries.len();
        entries.extend(tombstones);
        for (index, entry) in entries.iter_mut().enumerate() {
            entry.approval_nonce = format!("baseinboxnonce{index:08}");
            entry.created_at_unix_ms = BASE_INBOX_CREATED_MS;
            entry.expires_at_unix_ms = BASE_INBOX_CREATED_MS + DEFAULT_TTL_MS;
        }
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        store.entries.clone_from(&entries);
        let nonce = |index: usize| format!("baseinboxnonce{index:08}");
        let hash = "ab".repeat(32);
        assert!(
            store
                .consume(&nonce(first_tombstone), &hash, ConsumedOutcome::Confirmed)
                .unwrap()
        );
        assert!(
            store
                .consume(&nonce(first_tombstone + 1), &hash, ConsumedOutcome::Unknown)
                .unwrap()
        );
        assert!(
            store
                .reject(
                    &nonce(first_tombstone + 2),
                    BASE_INBOX_CREATED_MS,
                    DEFAULT_TTL_MS
                )
                .unwrap()
        );
        store.entries.clone()
    }

    /// A payment to an M address and requests for a G account and two of its
    /// M addresses, with the fixed nonces and times of the canonical vector.
    fn canonical_inbox_entries() -> Vec<PendingApproval> {
        let [g, m0, m_max] = payment_destinations();
        let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
        let mut entries = vec![super::super::fixtures::payment_pending(
            source.as_str(),
            &m_max,
            "XLM",
            10,
            None,
            100,
            7,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )];
        for destination in [&g, &m0, &m_max] {
            entries.push(toolset_gate_to("sign-payment", destination).unwrap());
        }
        for (index, entry) in entries.iter_mut().enumerate() {
            entry.approval_nonce = format!("canonicalinbox{index:08}");
            entry.created_at_unix_ms = BASE_INBOX_CREATED_MS;
            entry.expires_at_unix_ms = BASE_INBOX_CREATED_MS + DEFAULT_TTL_MS;
        }
        entries
    }

    /// Canonical G and M destinations load from a vector without a refused
    /// record, reopen with their stored text, and rewrite byte for byte.
    #[test]
    fn canonical_inbox_destinations_keep_their_bytes() {
        const CANONICAL_INBOX: &str = include_str!("inbox_vectors/canonical_inbox.toml");
        let [g, m0, m_max] = payment_destinations();
        assert!(toml::from_str::<StoreFile>(CANONICAL_INBOX).is_ok());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        std::fs::write(&path, CANONICAL_INBOX).unwrap();
        let store = PendingApprovalStore::open(path.clone()).unwrap();
        assert!(
            store
                .entries
                .iter()
                .all(|entry| super::super::verify_stored_destination(&entry.kind).is_ok())
        );
        let stored: Vec<&str> = (0..4)
            .map(|index| {
                stored_destination(store.get(&format!("canonicalinbox{index:08}")).unwrap())
            })
            .collect();
        assert_eq!(stored, [&m_max, &g, &m0, &m_max]);
        for view in store.snapshot(BASE_INBOX_CREATED_MS) {
            assert!(
                !matches!(view.summary, ApprovalSummaryView::Inconsistent { .. }),
                "{:?}",
                view.summary
            );
        }
        store.persist().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), CANONICAL_INBOX);
        assert_eq!(
            toml::to_string_pretty(&StoreFile {
                payment_recovery: Vec::new(),
                pending: canonical_inbox_entries(),
            })
            .unwrap(),
            CANONICAL_INBOX
        );
    }

    /// The released vector records request 36 with a destination whose
    /// checksum fails. The strict decoder refuses it. The store opens the
    /// file, holds all 40 records as ordinary entries, shows request 36 as
    /// inconsistent, refuses each use of it, and rejects it on request.
    #[test]
    fn released_inbox_request_36_loads_and_refuses_its_use() {
        const BASE_INBOX: &str = include_str!("inbox_vectors/base_inbox.toml");
        let nonce = "baseinboxnonce00000036";
        assert!(toml::from_str::<StoreFile>(BASE_INBOX).is_err());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        std::fs::write(&path, BASE_INBOX).unwrap();
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        assert_eq!(store.len(), 40);
        for index in 0..40 {
            assert!(store.get(&format!("baseinboxnonce{index:08}")).is_some());
        }
        let refusing: Vec<&str> = store
            .entries
            .iter()
            .filter(|entry| super::super::verify_stored_destination(&entry.kind).is_err())
            .map(|entry| entry.approval_nonce.as_str())
            .collect();
        assert_eq!(refusing, [nonce]);
        let view = store
            .snapshot(BASE_INBOX_CREATED_MS)
            .into_iter()
            .find(|view| view.approval_nonce == nonce)
            .unwrap();
        assert!(matches!(
            view.summary,
            ApprovalSummaryView::Inconsistent { .. }
        ));
        let err = store
            .consume(nonce, &"a".repeat(64), ConsumedOutcome::Confirmed)
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::DestinationRefused { .. }),
            "{err}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), BASE_INBOX);
        assert!(store.reject(nonce, 1, DEFAULT_TTL_MS).unwrap());
        assert!(matches!(
            store.get(nonce).unwrap().kind,
            ApprovalKind::Rejected { .. }
        ));
    }

    /// Expiry collects unconsumed payloads; consumed tombstones require evidence.
    #[test]
    fn collection_requires_evidence_even_for_expired_tombstones() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let mut expired = make_payment_entry(DEFAULT_TTL_MS);
        expired.created_at_unix_ms = 1;
        expired.expires_at_unix_ms = 2;
        let consumed = consumed_row(&expired, "consumednoevidence0000".to_owned());
        let nonces = [
            expired.approval_nonce.clone(),
            consumed.approval_nonce.clone(),
        ];
        store.entries = vec![expired, consumed];
        store.persist().unwrap();
        assert_eq!(store.gc_expired(3).unwrap(), 1);
        assert_eq!(store.gc_expired_and_consumed(3).unwrap(), 0);
        store.insert(make_payment_entry(DEFAULT_TTL_MS), 3).unwrap();
        assert_eq!(store.len(), 2);
        store.allow_collection_with(|entry| entry.approval_nonce == nonces[1]);
        assert_eq!(store.gc_expired_and_consumed(3).unwrap(), 1);
        assert!(store.get(&nonces[0]).is_none());
        assert!(store.get(&nonces[1]).is_none());
        drop(store);
        let mut reopened = open_store(&dir);
        assert_eq!(reopened.gc_expired(3).unwrap(), 0);
    }

    #[test]
    #[serial_test::serial]
    fn collection_reads_durable_receipt_consumption() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut store =
            PendingApprovalStore::open(dir.path().join("approvals").join("default.toml")).unwrap();
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, 1).unwrap();
        store
            .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
            .unwrap();
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 0);
        assert!(!dir.path().join("receipts").exists());
        assert!(!sandbox.path().join("receipts").exists());
        let foreign = crate::profile::receipt::ReceiptStore::open("default").unwrap();
        foreign
            .begin_submission_with_approval(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                "foreign",
                &"ab".repeat(32),
                "source",
                1,
                0,
                100,
                Some(&nonce),
            )
            .unwrap();
        foreign.mark_submitted("foreign").unwrap();
        foreign.mark_approval_consumed("foreign").unwrap();
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 0);
        assert!(!dir.path().join("receipts").exists());
        let receipt_path = dir.path().join("receipts").join("default.json");
        std::fs::create_dir_all(&receipt_path).unwrap();
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 0);
        std::fs::remove_dir(&receipt_path).unwrap();
        std::fs::write(&receipt_path, "invalid json").unwrap();
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 0);
        std::fs::remove_file(&receipt_path).unwrap();
        let receipts =
            crate::profile::receipt::ReceiptStore::open_at(&dir.path().join("receipts"), "default")
                .unwrap();
        receipts
            .begin_submission_with_approval(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                "hash",
                &"ab".repeat(32),
                "source",
                1,
                0,
                100,
                Some(&nonce),
            )
            .unwrap();
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 0);
        receipts.mark_approval_consumed("hash").unwrap();
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 0);
        receipts.mark_submitted("hash").unwrap();
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 1);
        assert_eq!(
            receipts
                .find_by_approval_nonce(&nonce)
                .unwrap()
                .unwrap()
                .approval_nonce,
            Some(nonce)
        );
    }

    #[test]
    fn expired_gc_keeps_live_consumed_payloads_with_evidence() {
        let dir = TempDir::new().unwrap();
        let mut store =
            PendingApprovalStore::open(dir.path().join("approvals").join("default.toml")).unwrap();
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, 1).unwrap();
        store
            .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
            .unwrap();
        store.allow_collection_with(|_| true);
        assert_eq!(store.gc_expired(1).unwrap(), 0);
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 1);
    }

    #[test]
    #[serial_test::serial]
    fn a_submitted_receipt_without_consumption_retains_its_payload() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut store =
            PendingApprovalStore::open(dir.path().join("approvals").join("default.toml")).unwrap();
        let entry = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, 1).unwrap();
        store
            .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
            .unwrap();
        let receipts =
            crate::profile::receipt::ReceiptStore::open_at(&dir.path().join("receipts"), "default")
                .unwrap();
        receipts
            .begin_submission_with_approval(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                "hash",
                &"ab".repeat(32),
                "source",
                1,
                0,
                100,
                Some(&nonce),
            )
            .unwrap();
        receipts.mark_submitted("hash").unwrap();
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 0);
        assert!(store.get(&nonce).is_some());
    }

    #[test]
    fn the_cap_counts_every_retained_payload_state() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        for index in 0..MAX_PENDING_APPROVALS {
            let mut entry = make_payment_entry(DEFAULT_TTL_MS);
            match index % 5 {
                0 => {
                    entry.created_at_unix_ms = 1;
                    entry.expires_at_unix_ms = 2;
                    entry = consumed_row(&entry, entry.approval_nonce.clone());
                }
                1 => {
                    entry.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode([7; 32]));
                }
                2 => {
                    entry.kind = ApprovalKind::Rejected {
                        original_kind_name: "PaymentSimulated".to_owned(),
                    };
                }
                3 => {
                    entry = consumed_row(&entry, entry.approval_nonce.clone());
                }
                _ => {}
            }
            store.entries.push(entry);
        }
        assert_eq!(store.retained_count(), MAX_PENDING_APPROVALS);
        assert!(matches!(
            store.insert(make_payment_entry(DEFAULT_TTL_MS), 3),
            Err(ApprovalError::PendingStoreFull { .. })
        ));
        assert_eq!(store.gc_expired_and_consumed(3).unwrap(), 0);
        assert_eq!(store.retained_count(), MAX_PENDING_APPROVALS);
    }

    /// The TOML text of one entry, for byte comparisons of single rows.
    fn entry_toml(entry: &PendingApproval) -> String {
        toml::to_string_pretty(entry).unwrap()
    }

    /// With supplied evidence, collection drops expired rows and consumed outcomes,
    /// and keeps live pending, attested and rejected rows byte for byte. It
    /// persists exactly once when it removed a row and never otherwise.
    #[test]
    fn gc_with_consumed_removes_consumed_and_keeps_live_rows() {
        let now = BASE_INBOX_CREATED_MS + 1_000;
        let mut entries = base_inbox_entries();
        let mut expired = entries[0].clone();
        expired.approval_nonce = "baseinboxexpired000000".to_owned();
        expired.expires_at_unix_ms = now;
        entries.push(expired);
        let removed_nonces: Vec<String> = entries
            .iter()
            .filter(|e| {
                matches!(e.kind, ApprovalKind::Consumed { .. }) || e.expires_at_unix_ms <= now
            })
            .map(|e| e.approval_nonce.clone())
            .collect();
        assert_eq!(
            removed_nonces.len(),
            3,
            "two consumed outcomes and one expiry"
        );
        assert!(entries.iter().any(|e| matches!(
            e.kind,
            ApprovalKind::Consumed {
                outcome: ConsumedOutcome::Confirmed,
                ..
            }
        )));
        assert!(entries.iter().any(|e| matches!(
            e.kind,
            ApprovalKind::Consumed {
                outcome: ConsumedOutcome::Unknown,
                ..
            }
        )));
        let kept: Vec<String> = entries
            .iter()
            .filter(|e| !removed_nonces.contains(&e.approval_nonce))
            .map(entry_toml)
            .collect();
        assert!(
            entries
                .iter()
                .any(|e| matches!(e.kind, ApprovalKind::Rejected { .. })),
            "a rejected row is among the kept rows"
        );
        assert!(
            entries.iter().any(|e| e.attestation_blob_b64.is_some()
                && !matches!(e.kind, ApprovalKind::Consumed { .. })),
            "an attested row is among the kept rows"
        );

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store.entries.clone_from(&entries);
        store.persist().unwrap();

        store.allow_collection_with(|entry| removed_nonces.contains(&entry.approval_nonce));
        let (removed, persists) = persists_during(|| store.gc_expired_and_consumed(now).unwrap());
        assert_eq!(removed, 3);
        assert_eq!(persists, 1, "a collection that removes rows persists once");
        let in_memory: Vec<String> = store.entries.iter().map(entry_toml).collect();
        assert_eq!(in_memory, kept, "kept rows keep their bytes in memory");
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            written,
            toml::to_string_pretty(&StoreFile {
                payment_recovery: Vec::new(),
                pending: store.entries.clone(),
            })
            .unwrap(),
            "the collection is written"
        );

        let marked = format!("{written}# unchanged\n");
        std::fs::write(&path, &marked).unwrap();
        let (removed, persists) = persists_during(|| store.gc_expired_and_consumed(now).unwrap());
        assert_eq!(removed, 0);
        assert_eq!(
            persists, 0,
            "a collection that removes nothing persists nothing"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            marked,
            "a collection that removes nothing writes nothing"
        );
        drop(store);

        let reopened = PendingApprovalStore::open(path).unwrap();
        let on_disk: Vec<String> = reopened.entries.iter().map(entry_toml).collect();
        assert_eq!(on_disk, kept, "kept rows keep their bytes on disk");
    }

    /// A consumed tombstone of `entry` under a fresh nonce.
    fn consumed_row(entry: &PendingApproval, nonce: String) -> PendingApproval {
        let mut row = entry.clone();
        row.approval_nonce = nonce;
        row.kind = ApprovalKind::Consumed {
            original_kind_name: "PaymentSimulated".to_owned(),
            tx_hash: "ab".repeat(32),
            outcome: ConsumedOutcome::Confirmed,
        };
        row
    }

    /// With supplied evidence, an expired consumed row counts once, and
    /// collecting a store full of consumed rows frees capacity durably.
    #[test]
    fn gc_with_consumed_counts_once_and_frees_capacity() {
        let now = 1_000_000;
        let template = make_payment_entry(DEFAULT_TTL_MS);
        let mut expired = consumed_row(&template, "consumedexpired0000000".to_owned());
        expired.created_at_unix_ms = 1;
        expired.expires_at_unix_ms = now;
        let mut live = consumed_row(&template, "consumedlive0000000000".to_owned());
        live.created_at_unix_ms = 1;
        live.expires_at_unix_ms = now + DEFAULT_TTL_MS;
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        store.entries = vec![expired, live];
        store.allow_collection_with(|_| true);
        assert_eq!(
            store.gc_expired_and_consumed(now).unwrap(),
            2,
            "an expired consumed row counts once"
        );
        assert_eq!(store.len(), 0);
        drop(store);

        let path = dir.path().join("full.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        for index in 0..MAX_PENDING_APPROVALS {
            let mut row = consumed_row(&template, format!("consumedfull{index:010}"));
            row.created_at_unix_ms = 1;
            row.expires_at_unix_ms = now + DEFAULT_TTL_MS;
            store.entries.push(row);
        }
        store.persist().unwrap();
        let mut fresh = make_payment_entry(DEFAULT_TTL_MS);
        fresh.created_at_unix_ms = now;
        fresh.expires_at_unix_ms = now + DEFAULT_TTL_MS;
        assert!(matches!(
            store.insert(fresh.clone(), now).unwrap_err(),
            ApprovalError::PendingStoreFull {
                max: MAX_PENDING_APPROVALS
            }
        ));
        assert_eq!(
            {
                store.allow_collection_with(|_| true);
                store.gc_expired_and_consumed(now).unwrap()
            },
            MAX_PENDING_APPROVALS
        );
        drop(store);

        let mut reopened = PendingApprovalStore::open(path.clone()).unwrap();
        assert_eq!(reopened.len(), 0, "reopening keeps the removal");
        let nonce = fresh.approval_nonce.clone();
        reopened.insert(fresh, now).unwrap();
        drop(reopened);
        let reopened = PendingApprovalStore::open(path).unwrap();
        assert_eq!(reopened.len(), 1);
        assert!(
            reopened.get(&nonce).is_some(),
            "the freed store accepts an insert"
        );
    }

    /// An absent subject kind reads as the envelope text and is omitted on
    /// write. `intent-digest` persists on a classic kind and its consumed
    /// tombstone. It refuses on any other kind, and so does an unknown value.
    #[test]
    fn subject_kind_defaults_omits_and_round_trips() {
        const BASE_INBOX: &str = include_str!("inbox_vectors/base_inbox.toml");
        assert!(!BASE_INBOX.contains("subject_kind"));
        // The store's load decoding admits the released request 36.
        let load = |text: &str| StoreFile {
            payment_recovery: Vec::new(),
            pending: toml::from_str::<StoredFile>(text)
                .unwrap()
                .pending
                .into_iter()
                .map(|stored| stored.0)
                .collect(),
        };
        let legacy = load(BASE_INBOX);
        assert!(
            legacy
                .pending
                .iter()
                .all(|e| e.subject_kind == SubjectKind::EnvelopeText),
            "an absent subject kind reads as the envelope text"
        );
        let explicit = BASE_INBOX.replacen(
            "attestation_version = 4\n",
            "attestation_version = 4\nsubject_kind = \"envelope-text\"\n",
            1,
        );
        assert_ne!(explicit, BASE_INBOX);
        let explicit = load(&explicit);
        assert_eq!(
            toml::to_string_pretty(&explicit).unwrap(),
            BASE_INBOX,
            "the default is omitted on write"
        );

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let classic = base_inbox_entries();
        let mut kept = classic[0].clone();
        kept.subject_kind = SubjectKind::IntentDigest;
        let mut consumed = classic[6].clone();
        consumed.approval_nonce = "intentconsumed00000000".to_owned();
        consumed.subject_kind = SubjectKind::IntentDigest;
        let mut rejected = classic[12].clone();
        rejected.approval_nonce = "intentrejected00000000".to_owned();
        rejected.subject_kind = SubjectKind::IntentDigest;
        for entry in [&kept, &consumed, &rejected] {
            assert!(matches!(
                entry.kind,
                ApprovalKind::PaymentSimulated { .. }
                    | ApprovalKind::ClaimSimulated { .. }
                    | ApprovalKind::TrustlineSimulated { .. }
            ));
            assert!(entry_toml(entry).contains("subject_kind = \"intent-digest\"\n"));
        }
        store.entries = vec![kept.clone(), consumed.clone(), rejected.clone()];
        store.persist().unwrap();
        assert!(
            store
                .consume(
                    "intentconsumed00000000",
                    &"cd".repeat(32),
                    ConsumedOutcome::Confirmed
                )
                .unwrap()
        );
        assert!(
            store
                .reject(
                    "intentrejected00000000",
                    BASE_INBOX_CREATED_MS,
                    DEFAULT_TTL_MS
                )
                .unwrap()
        );
        drop(store);
        let reopened = PendingApprovalStore::open(path).unwrap();
        assert_eq!(
            reopened.get(&kept.approval_nonce).unwrap().subject_kind,
            SubjectKind::IntentDigest,
            "intent-digest persists"
        );
        let tombstone = reopened.get("intentconsumed00000000").unwrap();
        assert!(matches!(tombstone.kind, ApprovalKind::Consumed { .. }));
        assert_eq!(
            tombstone.subject_kind,
            SubjectKind::IntentDigest,
            "consume keeps the kind"
        );
        let rejection = reopened.get("intentrejected00000000").unwrap();
        assert!(matches!(rejection.kind, ApprovalKind::Rejected { .. }));
        assert_eq!(
            rejection.subject_kind,
            SubjectKind::EnvelopeText,
            "reject writes the default"
        );
        assert!(!entry_toml(rejection).contains("subject_kind"));

        let unknown = entry_toml(&kept).replace(
            "subject_kind = \"intent-digest\"",
            "subject_kind = \"intent-text\"",
        );
        assert!(
            toml::from_str::<PendingApproval>(&unknown).is_err(),
            "unknown value"
        );
        for (index, entry) in classic.iter().enumerate() {
            let mut edited = entry.clone();
            edited.subject_kind = SubjectKind::IntentDigest;
            let admitted = match &entry.kind {
                ApprovalKind::PaymentSimulated { .. }
                | ApprovalKind::ClaimSimulated { .. }
                | ApprovalKind::TrustlineSimulated { .. } => true,
                ApprovalKind::Consumed {
                    original_kind_name, ..
                } => matches!(
                    original_kind_name.as_str(),
                    "PaymentSimulated" | "ClaimSimulated" | "TrustlineSimulated"
                ),
                _ => false,
            };
            assert_eq!(
                toml::from_str::<PendingApproval>(&entry_toml(&edited)).is_ok(),
                admitted,
                "entry {index} of kind {}",
                entry.kind.kind_name()
            );
        }
        assert!(classic.iter().any(|e| !matches!(
            e.kind,
            ApprovalKind::PaymentSimulated { .. }
                | ApprovalKind::ClaimSimulated { .. }
                | ApprovalKind::TrustlineSimulated { .. }
                | ApprovalKind::Consumed { .. }
        )));
    }

    /// An inbox without subject kinds keeps its bytes. The vector loads, and
    /// a rewrite reproduces it byte for byte. The same entries built by the
    /// constructors serialize to it.
    #[test]
    fn legacy_inbox_rewrite_keeps_base_bytes() {
        const BASE_INBOX: &str = include_str!("inbox_vectors/base_inbox.toml");
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        std::fs::write(&path, BASE_INBOX).unwrap();
        let store = PendingApprovalStore::open(path.clone()).unwrap();
        assert_eq!(store.entries.len(), 40, "every vector entry loads");
        store.persist().unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            BASE_INBOX,
            "a rewrite keeps the bytes"
        );
        assert_eq!(
            toml::to_string_pretty(&StoreFile {
                payment_recovery: Vec::new(),
                pending: base_inbox_entries(),
            })
            .unwrap(),
            BASE_INBOX,
            "the constructors serialize the entries to the vector"
        );
    }

    #[test]
    #[serial_test::serial]
    fn repeated_reject_is_idempotent_and_preserves_tombstone_and_bytes() {
        use super::super::mainnet_fixtures::MainnetConsentFixture;
        use crate::policy::ApprovalRequest;
        use crate::profile::{ProtectionRequirements, caip2::Caip2};

        let fixture = MainnetConsentFixture::new("reject-idempotent");
        let policy = fixture.current_policy();
        let path = fixture.store_path();
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let envelope = super::super::fixtures::payment_envelope(
            &stellar_strkey::ed25519::PublicKey([3; 32]).to_string(),
            super::super::mainnet_fixtures::ALLOWED_DESTINATION,
            "XLM",
            1_000_000,
            None,
            100,
            1,
        );
        let start = 1_800_000_000_000;
        let entry = store
            .recover_payment(
                PaymentRecoveryContext {
                    profile: "reject-idempotent",
                    chain: Caip2::Mainnet,
                    requirements: ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap(),
                    policy: &policy,
                    operation: Some(([7; 16], start + 600_000)),
                },
                &envelope,
                "1000".to_owned(),
                start,
                start + 60_000,
                start,
                &ApprovalRequest::new("review".to_owned(), 60),
                SubjectKind::EnvelopeText,
            )
            .unwrap();
        let nonce = entry.approval_nonce.clone();

        // First rejection converts to Rejected tombstone.
        assert!(store.reject(&nonce, start + 1_000, 30_000).unwrap());
        let first_entry = store.get(&nonce).unwrap().clone();
        assert_eq!(
            first_entry.kind,
            ApprovalKind::Rejected {
                original_kind_name: "PaymentSimulated".to_owned(),
            }
        );
        assert_eq!(first_entry.created_at_unix_ms, start + 1_000);
        assert_eq!(first_entry.expires_at_unix_ms, start + 31_000);
        assert_eq!(
            serde_json::to_value(&store.payment_recovery[0]).unwrap()["disposition"],
            serde_json::json!("rejected")
        );
        let first_bytes = std::fs::read(&path).unwrap();

        // Second rejection later with a different TTL is a write-free no-op.
        let (changed, persists) =
            persists_during(|| store.reject(&nonce, start + 20_000, 999_000).unwrap());
        assert!(!changed);
        assert_eq!(persists, 0);
        let after_entry = store.get(&nonce).unwrap();
        assert_eq!(after_entry.kind, first_entry.kind);
        assert_eq!(
            after_entry.created_at_unix_ms,
            first_entry.created_at_unix_ms
        );
        assert_eq!(
            after_entry.expires_at_unix_ms,
            first_entry.expires_at_unix_ms
        );
        assert_eq!(
            serde_json::to_value(&store.payment_recovery[0]).unwrap()["disposition"],
            serde_json::json!("rejected")
        );
        assert_eq!(std::fs::read(&path).unwrap(), first_bytes);

        // Consumed and absent entries also return false without writing.
        let consumed = make_payment_entry(DEFAULT_TTL_MS);
        let consumed_nonce = consumed.approval_nonce.clone();
        store.insert(consumed, start).unwrap();
        assert!(
            store
                .consume(
                    &consumed_nonce,
                    &"ab".repeat(32),
                    ConsumedOutcome::Confirmed
                )
                .unwrap()
        );
        let before_consumed = std::fs::read(&path).unwrap();
        let (changed, persists) = persists_during(|| {
            store
                .reject(&consumed_nonce, start + 50_000, 10_000)
                .unwrap()
        });
        assert!(!changed);
        assert_eq!(persists, 0);
        assert_eq!(std::fs::read(&path).unwrap(), before_consumed);

        let (changed, persists) = persists_during(|| {
            store
                .reject("absent0000000000000000", start + 50_000, 10_000)
                .unwrap()
        });
        assert!(!changed);
        assert_eq!(persists, 0);
        assert_eq!(std::fs::read(&path).unwrap(), before_consumed);
    }
}
