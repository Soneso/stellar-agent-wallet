//! Shared attest path for a pending approval.
//!
//! The `stellar-agent approve --id <nonce> --profile <name>` CLI command and
//! server-driven approval surfaces share this canonical path.
//! [`load_and_validate_entry`] checks the nonce, expiry, attestation state, and
//! process UID. [`attest_and_persist`] sends validated HMAC subjects through
//! one row acceptance and persistence transaction. The CLI crate owns the tty prompt, exit-code mapping,
//! and JSON rendering.
//!
//! # Layering note: the `ToolsetFirstInvokeGate` grant step
//!
//! `stellar-agent-toolsets-runtime` (which owns `record_first_invoke_grant`,
//! the durable-grant persistence path) depends on `stellar-agent-core`, not
//! the reverse: core calling into it directly would be an illegal dependency
//! cycle. [`attest_and_persist`] therefore takes the grant-persistence step as
//! an injected closure (`persist_toolset_grant`). Core owns the validation,
//! the per-kind dispatch, the sequencing (write the consent row, persist the
//! grant, then consume the pending entry), and the audit emission. Only the
//! literal `record_first_invoke_grant` call is supplied by the caller, which
//! already depends on `stellar-agent-toolsets-runtime`.
//!
//! # Consent row before the approval
//!
//! [`attest_and_persist`] writes the consent row through a required
//! [`ConsentAudit`] sink before it persists anything. A sink that refuses
//! refuses the approval with nothing persisted.
//!
//! # Protected consent
//!
//! A protected profile admits only an authorization that carries a
//! [`VerifiedPresence`] and the current owner-signed policy. A
//! [`ConsentAuthorization::Standard`] approver needs a binding of
//! [`AttestationBinding::for_requirements`](super::AttestationBinding::for_requirements)
//! with standard protections. Every other binding, on either chain, refuses it with
//! `approval.presence_required` before the key is read, a row is written or
//! anything is persisted, in every build. The protected path rechecks the
//! locked entry against the challenged snapshot and reloads the current policy.
//! The caller and presence must agree on kind, subject convention, UID and
//! signed lifetime before audit acquisition. A changed snapshot refuses with
//! `approval.presence_changed`; profile, chain and nonce binding failures retain
//! `approval.binding_mismatch`.
//! It refuses a receipt whose signed-origin listener serves another policy.
//! It verifies the receipt again and checks both challenge deadlines immediately
//! before the row. It records a version 5 attestation on an envelope-text
//! record and a version 6 attestation on an intent-digest record, each with
//! its receipt. The
//! remote surface records protected consent only from the signed-origin
//! listener.
//! After the row is durable, the keyring anchor advance and store record can
//! wait on the keyring. Every consumer rechecks the entry's expiry and
//! the current policy at consumption.

use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use keyring_core::Entry as KeyringEntry;
use zeroize::Zeroizing;

use crate::audit_log::EvidenceReservation;
use crate::audit_log::entry::AuditEntry;
use crate::audit_log::outbox::{AuditOutbox, OutboxRowRef, PreparedOutboxAppend};
use crate::audit_log::writer::{
    AuditWriter, PreparedAuditEntry, WriterError, audit_writer_refusal,
};
use crate::error::{ApprovalFailure, WalletError};
use crate::keyring_errors::{KeyringOperation, map_keyring_operation_error};
use crate::profile::schema::KeyringEntryRef;
use crate::timefmt;

use crate::envelope_decode::{ClassicSummary, ClassicTransactionKind, classic_summary};

use super::attestation::{
    AttestationScope, AttestedApprover, PENDING_ATTESTATION_VERSION, compute_attestation_v4,
    compute_attestation_v5, compute_attestation_v6, compute_trustline_clawback_opt_in_digest,
    protected_attestation_version,
};
use super::error::ApprovalError;
use super::presence::{VerifiedPresence, approval_view_digest};
use super::publication::{ConsentPublicationV1, PublicationFacts};
use super::store::{ApprovalKind, PendingApproval, PendingApprovalStore};
use super::subject::{SubjectKind, approval_subject_classic};
use super::user_id::ApproverIdentity;
use crate::protected::verified_policy::VerifiedPolicy;

// ─────────────────────────────────────────────────────────────────────────────
// Surface
// ─────────────────────────────────────────────────────────────────────────────

/// Which UI surface drove an attest or reject action.
///
/// Carried into the `ApprovalAttested` / `ApprovalRejected` audit events so
/// the forensic record distinguishes the interactive CLI path from a
/// server-driven approve surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Surface {
    /// Interactive typed-profile protected confirmation.
    CliMainnetConfirm,
    /// The `stellar-agent approve --id <nonce> --profile <name>` CLI command.
    Cli,
    /// A resident, server-driven approve surface bound to loopback.
    Serve,
    /// A resident, server-driven approve surface reachable from beyond
    /// loopback, authenticated by a passkey-authenticated
    /// [`super::user_id::ApproverIdentity::PasskeyCredential`] identity
    /// rather than the OS process boundary. On mainnet it is the listener of
    /// the owner-signed approval origin, and a consent from it carries a
    /// receipt that names that listener's identity.
    ServeRemote,
}

impl Surface {
    /// Returns the wire string for this surface: `"cli"`,
    /// `"cli-mainnet-confirm"`, `"serve"`, or `"serve-remote"`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::CliMainnetConfirm => "cli-mainnet-confirm",
            Self::Serve => "serve",
            Self::ServeRemote => "serve-remote",
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ToolsetGrantRequest: injected-closure parameters for the grant step
// ─────────────────────────────────────────────────────────────────────────────

/// Parameters for the caller-supplied `persist_toolset_grant` closure passed
/// to [`attest_and_persist`].
///
/// The caller forwards all fields, including `grant_id`, `binding`, `process_uid`,
/// `now_unix_ms`, and the attestation key into
/// `stellar_agent_toolsets_runtime::record_first_invoke_grant`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ToolsetGrantRequest<'a> {
    /// ID the grant takes: the nonce of the approved request. A second approval
    /// of the same request replaces the grant of the first.
    pub grant_id: &'a str,
    /// Profile and chain binding forwarded to the grant attester.
    pub binding: &'a super::AttestationBinding<'a>,
    /// Name of the toolset requesting signing-adjacent capability access.
    pub toolset_name: &'a str,
    /// Random installation identity, 32 lowercase hex characters.
    pub install_id: &'a str,
    /// Version of the package requesting consent.
    pub package_version: &'a str,
    /// SHA-256 of the package bytes, 64 lowercase hex characters.
    pub package_shasum: &'a str,
    /// The signing-adjacent capability token being requested.
    pub capability: &'a str,
    /// Destination from the authoritative envelope: a canonical G, M, or C
    /// address for `sign-payment`, and a G- or C-shaped strkey for other
    /// capabilities.
    pub destination: &'a str,
    /// Full asset identifier (`"XLM"` or `"<code>:<G-strkey>"`).
    pub asset: &'a str,
    /// Minimum amount bound in stroops for this grant bucket.
    pub amount_min_stroops: i64,
    /// Maximum amount bound in stroops for this grant bucket.
    pub amount_max_stroops: i64,
    /// Platform-stable user identity bound into the grant.
    pub process_uid: &'a str,
    /// Current time, read once by [`attest_and_persist`] so the grant and any
    /// subsequent store mutation share a single clock read.
    pub now_unix_ms: u64,
}

// ─────────────────────────────────────────────────────────────────────────────
// load_and_validate_entry
// ─────────────────────────────────────────────────────────────────────────────

/// Loads the pending approval entry for `nonce`, validating expiry,
/// already-attested state, and the caller's identity binding.
///
/// `identity` is an [`ApproverIdentity`] so local and remote surfaces share
/// this entry point. For [`ApproverIdentity::OsUid`],
/// [`ApproverIdentity::is_authorized_for_entry`] compares against the stored
/// entry's `process_uid`, and `allowed_credentials` is not consulted. For
/// [`ApproverIdentity::PasskeyCredential`], the check requires the identity's
/// credential ID to be non-empty and present in `allowed_credentials` (the
/// profile's operator-approval allowlist), and requires the identity's
/// verified-assertion witness to be bound to this exact entry's nonce,
/// regardless of the entry's stored `process_uid`. The nonce-binding check
/// prevents a witness verified for one pending entry's per-action challenge
/// from authorizing a different entry. Surfaces that only construct `OsUid`
/// identities pass an empty `allowed_credentials` slice.
///
/// # Errors
///
/// Returns [`WalletError::Approval`] in these cases:
///
/// - `approval.entry_inconsistent`: a linked payment recovery binding disagrees
///   with its stored payload.
/// - `approval.rejected` or `approval.consumed`: a linked payment recovery
///   binding already ended in rejection or consumption.
/// - `approval.not_found`: no pending approval exists for `nonce`.
/// - `approval.clock_error`: the system clock cannot be read.
/// - `approval.expired`: the entry or its recovery binding has expired.
/// - `approval.already_attested`: the entry is already attested.
/// - `approval.user_mismatch`: the caller's identity is not authorized for the
///   entry.
pub fn load_and_validate_entry(
    store: &PendingApprovalStore,
    nonce: &str,
    identity: &ApproverIdentity,
    allowed_credentials: &[String],
) -> Result<PendingApproval, WalletError> {
    store
        .check_payment_recovery(nonce)
        .map_err(|e| record_error(&e))?;
    let entry = store.get(nonce).cloned().ok_or_else(|| {
        // This operator-run path names a missing entry.
        // The MCP commit path reports missing and expired approvals as
        // `policy.approval_required`.
        WalletError::Approval(ApprovalFailure::NotFound {
            detail: "no pending approval with that nonce".to_owned(),
        })
    })?;

    let now_ms = timefmt::now_unix_ms().map_err(|e| map_clock_error(&e))?;
    if entry.is_expired(now_ms) {
        return Err(WalletError::Approval(ApprovalFailure::Expired {
            detail: "this pending approval has expired".to_owned(),
        }));
    }

    if entry.attestation_blob_b64.is_some() {
        return Err(WalletError::Approval(ApprovalFailure::AlreadyAttested {
            detail: "this pending approval has already been attested".to_owned(),
        }));
    }

    if !identity.is_authorized_for_entry(
        &entry.process_uid,
        &entry.approval_nonce,
        allowed_credentials,
    ) {
        return Err(WalletError::Approval(ApprovalFailure::UserMismatch {
            detail: "this pending approval was created by a different \
                     local user (process_uid mismatch), or the presented passkey credential is \
                     not authorized for this profile; this caller cannot attest it"
                .to_owned(),
        }));
    }

    Ok(entry)
}

/// Refuses unless `shown` is the [`approval_view_digest`] of `entry`, so an
/// approval attests only the terms its surface rendered.
///
/// # Errors
///
/// `approval.presence_changed` for another digest and for none, and the errors
/// of [`approval_view_digest`].
pub fn check_shown_terms(
    entry: &PendingApproval,
    binding: &super::AttestationBinding<'_>,
    shown: Option<[u8; 32]>,
) -> Result<(), WalletError> {
    if shown == Some(approval_view_digest(entry, binding)?) {
        Ok(())
    } else {
        Err(WalletError::Approval(ApprovalFailure::PresenceChanged))
    }
}

/// Loads the entry `nonce` from a store that was opened again after a wait,
/// and refuses unless it is still the pending entry whose terms were `shown`.
///
/// A surface releases the pending store while the owner answers a question or
/// a keyring asks for a password. Another process can change the entry then,
/// so every check runs again on the entry this returns, never on the one read
/// before the wait.
///
/// # Errors
///
/// `approval.rejected` or `approval.consumed` for an entry that was decided or
/// spent during the wait, the errors of [`load_and_validate_entry`], and those
/// of [`check_shown_terms`].
pub fn reload_shown_entry(
    store: &PendingApprovalStore,
    nonce: &str,
    identity: &ApproverIdentity,
    allowed_credentials: &[String],
    binding: &super::AttestationBinding<'_>,
    shown: Option<[u8; 32]>,
) -> Result<PendingApproval, WalletError> {
    // A tombstone keeps the attestation of the entry it replaced, which the
    // validation below would report as an approval.
    match store.get(nonce).map(|entry| &entry.kind) {
        Some(ApprovalKind::Rejected { .. }) => return Err(rejected_error()),
        Some(ApprovalKind::Consumed { .. }) => return Err(consumed_error()),
        _ => {}
    }
    let entry = load_and_validate_entry(store, nonce, identity, allowed_credentials)?;
    check_shown_terms(&entry, binding, shown)?;
    Ok(entry)
}

pub(super) fn map_clock_error(err: &crate::wallet::WalletLifecycleError) -> WalletError {
    WalletError::Approval(ApprovalFailure::ClockError {
        detail: format!("system clock error: {err}"),
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// decode_sha256_hex
// ─────────────────────────────────────────────────────────────────────────────

/// Decodes a hexadecimal SHA-256 digest through [`crate::hex::decode_hex32`],
/// which accepts exactly 64 hex digits of either letter case.
///
/// # Errors
///
/// Returns `approval.sha256_hex_error` for any other input. The text names the
/// length or the offset of the first bad byte, never the input.
pub fn decode_sha256_hex(hex: &str) -> Result<[u8; 32], WalletError> {
    crate::hex::decode_hex32(hex).map_err(|error| {
        WalletError::Approval(ApprovalFailure::Sha256HexError {
            detail: format!("the SHA-256 digest does not decode: {error}"),
        })
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// classic_entry_summary
// ─────────────────────────────────────────────────────────────────────────────

/// Borrowed classic or contextual contract-payment inputs for
/// [`classic_summary_for_entry`].
#[derive(Clone, Copy)]
pub(super) enum ClassicEntry<'a> {
    SacPayment(&'a ApprovalKind),
    Classic {
        envelope_xdr_b64: &'a str,
        envelope_sha256_hex: &'a str,
        classic_kind: ClassicTransactionKind,
    },
}

impl<'a> ClassicEntry<'a> {
    fn from_kind(kind: &'a ApprovalKind) -> Option<Self> {
        match kind {
            ApprovalKind::PaymentSimulated {
                sac_payment_context: Some(_),
                ..
            } => Some(Self::SacPayment(kind)),
            ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                ..
            } => Some(Self::Classic {
                envelope_xdr_b64,
                envelope_sha256_hex,
                classic_kind: ClassicTransactionKind::Payment,
            }),
            ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                ..
            } => Some(Self::Classic {
                envelope_xdr_b64,
                envelope_sha256_hex,
                classic_kind: ClassicTransactionKind::Trustline,
            }),
            ApprovalKind::ClaimSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                ..
            } => Some(Self::Classic {
                envelope_xdr_b64,
                envelope_sha256_hex,
                classic_kind: ClassicTransactionKind::Claim,
            }),
            _ => None,
        }
    }
}

fn verify_classic_envelope_digest(
    envelope_xdr_b64: &str,
    envelope_sha256_hex: &str,
) -> Result<(), WalletError> {
    let digest_matches = decode_sha256_hex(envelope_sha256_hex)
        .is_ok_and(|stored| stored == approval_subject_classic(envelope_xdr_b64));
    if !digest_matches {
        return Err(super::inconsistent(
            "the stored digest is not the digest of the stored envelope",
        ));
    }
    Ok(())
}

/// Decodes and verifies a classic or contextual contract-payment entry.
pub(super) fn classic_summary_for_entry(
    entry: ClassicEntry<'_>,
) -> Result<ClassicSummary, WalletError> {
    match entry {
        ClassicEntry::SacPayment(kind) => sac_entry_payment(kind).map(|payment| payment.summary()),
        ClassicEntry::Classic {
            envelope_xdr_b64,
            envelope_sha256_hex,
            classic_kind,
        } => {
            verify_classic_envelope_digest(envelope_xdr_b64, envelope_sha256_hex)?;
            classic_summary(envelope_xdr_b64, classic_kind).map_err(|error| {
                super::inconsistent(&format!("the stored envelope does not decode: {error}"))
            })
        }
    }
}

/// Decodes the transaction a classic pending approval holds, after checking
/// that its stored digest is the SHA-256 of its stored envelope.
///
/// Returns `None` for a kind that holds no classic envelope. For a
/// `PaymentSimulated`, `TrustlineSimulated` or `ClaimSimulated` entry the
/// attestation binds only the stored digest, so the envelope that digest
/// names is the one transaction an approval surface may show and the
/// attestation may approve. Every approval surface renders the returned
/// [`ClassicSummary`] rather than the entry's stored `summary_*` fields, and
/// [`attest_and_persist`] refuses an entry for which this returns an error.
///
/// A payment with a contract payment context is the verified transfer of
/// [`crate::sac_payment::verify_sac_payment`], and its stored summary fields
/// must equal the verified facts.
///
/// # Errors
///
/// `approval.entry_inconsistent` when the stored digest is not the digest of
/// the stored envelope, the envelope does not decode as the entry's kind
/// (see [`classic_summary`]), or a contract payment's envelope or stored
/// summary does not verify.
#[must_use]
pub fn classic_entry_summary(kind: &ApprovalKind) -> Option<Result<ClassicSummary, WalletError>> {
    ClassicEntry::from_kind(kind).map(classic_summary_for_entry)
}

/// Verifies the contextual envelope, its stored digest, and its display facts.
pub(super) fn sac_entry_payment(
    kind: &ApprovalKind,
) -> Result<crate::sac_payment::VerifiedSacPayment, WalletError> {
    let ApprovalKind::PaymentSimulated {
        envelope_xdr_b64,
        envelope_sha256_hex,
        summary_to,
        summary_amount_stroops,
        summary_asset,
        summary_memo,
        summary_simulated_fee_stroops,
        summary_simulated_seq_num,
        sac_payment_context: Some(context),
    } = kind
    else {
        return Err(super::inconsistent("contract payment context is required"));
    };
    verify_classic_envelope_digest(envelope_xdr_b64, envelope_sha256_hex)?;
    let payment =
        crate::sac_payment::verify_sac_payment(envelope_xdr_b64, context).map_err(|error| {
            super::inconsistent(&format!(
                "the stored envelope is not the recorded contract payment: {}",
                error.message()
            ))
        })?;
    let summary = payment.summary();
    let stored = *summary_to == payment.destination()
        && *summary_amount_stroops == payment.amount_stroops()
        && *summary_asset == payment.asset_text()
        && summary_memo.is_none()
        && *summary_simulated_fee_stroops == summary.fee_stroops
        && *summary_simulated_seq_num == summary.seq_num;
    if !stored {
        return Err(super::inconsistent(
            "the stored contract payment summary differs from its envelope",
        ));
    }
    Ok(payment)
}

// ─────────────────────────────────────────────────────────────────────────────
// load_attestation_key
// ─────────────────────────────────────────────────────────────────────────────

/// Byte length of the HMAC-SHA256 attestation key.
const ATTESTATION_KEY_BYTES: usize = 32;

fn validate_attestation_key(key_bytes: &[u8]) -> Result<&[u8; ATTESTATION_KEY_BYTES], WalletError> {
    key_bytes.try_into().map_err(|_| {
        WalletError::Approval(ApprovalFailure::KeyLengthError {
            detail: format!(
                "attestation key must be {ATTESTATION_KEY_BYTES} bytes, got {}",
                key_bytes.len()
            ),
        })
    })
}

/// Loads the validated 32-byte attestation HMAC key from the platform keyring.
pub(super) fn load_attestation_key_bytes(
    entry_ref: &KeyringEntryRef,
    owner: &crate::profile::owner_key::OwnerKeyContext,
) -> Result<Zeroizing<[u8; ATTESTATION_KEY_BYTES]>, WalletError> {
    crate::profile::owner_key::refuse_reserved_key_coordinate(entry_ref, ATTESTATION_KEY_FIELD)?;
    let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).map_err(|e| {
        tracing::debug!(
            service = %entry_ref.service,
            "keyring Entry::new failed for attestation key"
        );
        map_keyring_operation_error(&e, KeyringOperation::Construct, &entry_ref.service)
    })?;

    let secret_b64 = Zeroizing::new(entry.get_password().map_err(|e| {
        tracing::debug!(
            service = %entry_ref.service,
            "get_password failed for attestation key"
        );
        map_keyring_operation_error(&e, KeyringOperation::Read, &entry_ref.service)
    })?);

    let key_bytes =
        Zeroizing::new(URL_SAFE_NO_PAD.decode(secret_b64.as_bytes()).map_err(|_| {
            tracing::debug!("attestation key base64 decode failed");
            WalletError::Approval(ApprovalFailure::KeyDecodeFailed {
                detail: "attestation key is not valid base64".to_owned(),
            })
        })?);

    let key_array = Zeroizing::new(*validate_attestation_key(&key_bytes)?);
    crate::profile::owner_key::refuse_owner_public_key(
        key_array.as_slice(),
        owner,
        ATTESTATION_KEY_FIELD,
    )?;
    Ok(key_array)
}

/// Loads the attestation HMAC key from the platform keyring.
///
/// The platform keyring store must already be initialised (via
/// `stellar_agent_network::keyring::init_platform_keyring_store` or
/// equivalent) before calling this function; that bootstrap step stays with
/// the caller, since it is a process-wide, one-time registration rather than
/// part of the per-approval attest path.
///
/// A reserved coordinate is refused before any keyring read
/// ([`crate::profile::owner_key::refuse_reserved_key_coordinate`]), and a
/// loaded key equal to the owner public key at a coordinate of `owner` after
/// decoding ([`crate::profile::owner_key::refuse_owner_public_key`]). Both name
/// `attestation_key_id`.
///
/// # Errors
///
/// Returns a [`WalletError`] when the keyring entry is missing or contains
/// invalid base64/wrong-length data, when the coordinate is reserved, when the
/// key is the owner public key, or when an owner entry cannot be read.
pub fn load_attestation_key(
    entry_ref: &KeyringEntryRef,
    owner: &crate::profile::owner_key::OwnerKeyContext,
) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    load_attestation_key_bytes(entry_ref, owner).map(|key| Zeroizing::new(key.to_vec()))
}

/// The profile field an attestation-key refusal names.
pub const ATTESTATION_KEY_FIELD: &str = "attestation_key_id";

// ─────────────────────────────────────────────────────────────────────────────
// ConsentAudit
// ─────────────────────────────────────────────────────────────────────────────

/// Where [`attest_and_persist`] writes the consent row.
///
/// The row is durable in the log or in the log's outbox before the approval
/// takes effect, and a sink that refuses refuses the approval.
/// Reference-returning protected attesters require a current direct anchor.
/// Compatibility wrappers use the writer's best-effort anchor.
/// Durable producers retain queued references so consumers can refuse consent without delivery evidence.
/// Only reference-returning attesters request queued delivery evidence.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConsentAudit<'a> {
    /// Append the row through the audit writer this process holds. A
    /// draining writer drains the outbox before the row.
    Writer(&'a mut AuditWriter),
    /// Queue the row in the audit outbox, for the draining writer in another
    /// process that holds the log. That writer appends it before any process
    /// loads a signing key for the approved action, unless its drain defers
    /// the batch; a protected consumer then refuses.
    Outbox(&'a AuditOutbox),
    /// Write the row through a sink whose waits are complete, for a caller
    /// that checks its authorization between those waits and the row. The row
    /// is written as the sink it was prepared from writes it.
    Prepared(PreparedConsentAudit<'a>),
}

impl<'a> ConsentAudit<'a> {
    /// Completes every wait of one row before the caller checks its
    /// authorization and deadlines: the writer's drain and rotation, or the
    /// outbox lock and its admission. A prepared sink is returned as it is.
    ///
    /// # Errors
    /// The refusals of [`AuditWriter::prepare_entry`], and for the outbox
    /// those of [`AuditOutbox::append`] that precede its first write.
    pub fn prepare(self) -> Result<PreparedConsentAudit<'a>, WriterError> {
        match self {
            Self::Writer(writer) => writer.prepare_entry().map(PreparedSink::Writer),
            Self::Outbox(outbox) => outbox.prepare_append().map(PreparedSink::Outbox),
            Self::Prepared(prepared) => return Ok(prepared),
        }
        .map(PreparedConsentAudit)
    }

    /// Writes the row of a standard consent. A strict consent through a keyed
    /// outbox returns the reference of its queued row; every other row is
    /// ordinary.
    ///
    /// A writer that was not prepared appends through
    /// [`AuditWriter::write_entry`], which anchors the owed row when the log
    /// moved under it.
    fn write<const STRICT: bool>(
        self,
        entry: AuditEntry,
    ) -> Result<Option<OutboxRowRef>, WriterError> {
        match self {
            Self::Writer(writer) => writer.write_entry(entry).map(|()| None),
            sink => match sink.prepare()?.0 {
                PreparedSink::Outbox(append) if STRICT && append.is_keyed() => {
                    append.append_queued(&entry).map(Some)
                }
                prepared => PreparedConsentAudit(prepared).write(entry).map(|()| None),
            },
        }
    }
}

/// A consent sink with its pre-row waits complete.
///
/// Dropping it writes no row and anchors none: a refused decision owes no row.
/// The drain and the rotation of its preparation stay.
pub struct PreparedConsentAudit<'a>(PreparedSink<'a>);

impl std::fmt::Debug for PreparedConsentAudit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedConsentAudit")
            .finish_non_exhaustive()
    }
}

enum PreparedSink<'a> {
    Writer(PreparedAuditEntry<'a>),
    Outbox(PreparedOutboxAppend<'a>),
}

impl PreparedConsentAudit<'_> {
    /// Writes `entry` as an ordinary row, durable in the log or in its outbox.
    ///
    /// # Errors
    /// The refusals of [`PreparedAuditEntry::write`], and for the outbox those
    /// of [`AuditOutbox::append`].
    pub fn write(self, entry: AuditEntry) -> Result<(), WriterError> {
        self.write_row(entry, false).map(drop)
    }

    /// Writes `entry` and names the sink arm that accepted it.
    fn write_row(self, entry: AuditEntry, strict: bool) -> Result<WrittenConsentRow, WriterError> {
        match self.0 {
            PreparedSink::Writer(writer) if strict => writer
                .write_anchored(entry)
                .map(|()| WrittenConsentRow::Anchored),
            PreparedSink::Writer(writer) => {
                writer.write(entry).map(|()| WrittenConsentRow::Unsealed)
            }
            PreparedSink::Outbox(append) if strict => {
                append.append_queued(&entry).map(WrittenConsentRow::Queued)
            }
            PreparedSink::Outbox(append) => {
                append.append(&entry).map(|()| WrittenConsentRow::Unsealed)
            }
        }
    }
}

/// The sink an operator row is written through: the consent row of
/// `approve --id` and of the protected confirmation, the decision rows of the
/// approval inbox, the revocation row of `approve revoke` and of the inbox,
/// and the halt and resume rows of `profile halt` and `profile resume`.
#[cfg_attr(
    windows,
    allow(
        clippy::large_enum_variant,
        reason = "a command holds one value, so the size of the smaller variant costs nothing"
    )
)]
pub enum OperatorRowSink {
    /// This process holds the keyed writer.
    Writer(Arc<Mutex<AuditWriter>>),
    /// A draining writer in another process holds the log.
    Outbox(AuditOutbox),
}

/// Acquires the [`OperatorRowSink`] of one decision.
pub type OperatorRowSinkSource =
    Arc<dyn Fn() -> Result<OperatorRowSink, WalletError> + Send + Sync>;

impl OperatorRowSink {
    /// Attaches `reservation` to a queued consent row, whose delivery it
    /// proves. A direct row is its own evidence and needs none.
    #[must_use]
    pub fn with_evidence_reservation(self, reservation: Option<EvidenceReservation>) -> Self {
        match (self, reservation) {
            (Self::Outbox(outbox), Some(reservation)) => {
                Self::Outbox(outbox.with_evidence_reservation(reservation))
            }
            (sink, _) => sink,
        }
    }

    /// The sink as a [`ConsentAudit`], with a writer's mutex held in `guard`.
    /// `None` for a poisoned mutex, which may guard a writer left mid-append.
    pub fn audit<'g, 's: 'g>(
        &'s self,
        guard: &'g mut Option<MutexGuard<'s, AuditWriter>>,
    ) -> Option<ConsentAudit<'g>> {
        match self {
            Self::Writer(writer) => Some(ConsentAudit::Writer(guard.insert(writer.lock().ok()?))),
            Self::Outbox(outbox) => Some(ConsentAudit::Outbox(outbox)),
        }
    }
}

/// The sink arm that accepted a consent row.
enum WrittenConsentRow {
    /// The strict direct writer anchored the row.
    Anchored,
    /// The strict keyed outbox queued the row under this reference.
    Queued(OutboxRowRef),
    /// An ordinary or compatibility sink wrote the row; no handoff is sealed.
    Unsealed,
}

/// The existing atomic replacement selected by a validated approval kind.
#[derive(Clone, Copy)]
enum AttestationPersistence<'a> {
    Entry,
    Clawback,
    Rule,
    Protected(&'a super::presence::PresenceReceipt),
}

/// Computes the signed blob, accepts its row, and replaces the pending image.
/// The acceptance step preserves each mode's sink and clock contract.
#[allow(
    clippy::too_many_arguments,
    reason = "validated attestation facts and acceptance are explicit"
)]
fn persist_consent<const STRICT: bool>(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key: &[u8; 32],
    binding: &super::AttestationBinding<'_>,
    subject: [u8; 32],
    approver: AttestedApprover,
    persistence: AttestationPersistence<'_>,
    accept: impl FnOnce() -> Result<(WrittenConsentRow, u64), WalletError>,
) -> Result<(Option<String>, Option<OutboxRowRef>), WalletError> {
    let receipt = match &persistence {
        AttestationPersistence::Protected(receipt) => Some(*receipt),
        _ => None,
    };
    let lifetime = entry.attested_lifetime();
    // The consumers verify only what this selector admits, so an entry it
    // refuses gets neither a row nor a record.
    let version = match receipt {
        None => PENDING_ATTESTATION_VERSION,
        Some(_) => protected_attestation_version(entry.subject_kind),
    };
    AttestationScope::pending_for_subject(
        version,
        lifetime,
        Some(&approver),
        receipt,
        entry.subject_kind,
    )
    .ok_or_else(super::presence::policy_unavailable)?;
    let blob = match (receipt, entry.subject_kind) {
        (None, _) => compute_attestation_v4(
            key,
            binding,
            &entry.approval_nonce,
            &subject,
            &entry.process_uid,
            &lifetime,
            &approver,
        ),
        (Some(receipt), SubjectKind::EnvelopeText) => compute_attestation_v5(
            key,
            binding,
            &entry.approval_nonce,
            &subject,
            &entry.process_uid,
            &lifetime,
            &approver,
            receipt,
        ),
        (Some(receipt), SubjectKind::IntentDigest) => compute_attestation_v6(
            key,
            binding,
            &entry.approval_nonce,
            &subject,
            &entry.process_uid,
            &lifetime,
            &approver,
            receipt,
        ),
    };
    // A clawback opt-in has no durable record, so no publication names it.
    let published = !matches!(entry.kind, ApprovalKind::TrustlineClawbackOptIn { .. });
    let sealed_receipt = if STRICT && published {
        receipt
            .map(|receipt| {
                receipt
                    .digest()
                    .ok_or(WalletError::Approval(ApprovalFailure::PresenceInvalid))
            })
            .transpose()?
    } else {
        None
    };
    let (written, now) = accept()?;
    let seal_row = match written {
        WrittenConsentRow::Anchored => Some(None),
        WrittenConsentRow::Queued(reference) => Some(Some(reference)),
        WrittenConsentRow::Unsealed => None,
    };
    let outbox_row = seal_row.flatten();
    let publication = seal_row.zip(sealed_receipt).map(|(outbox_row, receipt)| {
        ConsentPublicationV1::seal(
            key,
            &PublicationFacts {
                binding,
                entry,
                subject,
                attestation: blob,
                receipt,
            },
            outbox_row,
        )
    });
    #[cfg(any(test, feature = "test-helpers"))]
    consent_test_seam::run(store.path());
    match persistence {
        AttestationPersistence::Entry => store
            .record_attestation_at(&entry.approval_nonce, blob, approver, now)
            .map_err(|e| record_error(&e))?,
        AttestationPersistence::Clawback => store
            .record_trustline_clawback_opt_in_attestation_at(
                &entry.approval_nonce,
                blob,
                approver,
                now,
            )
            .map_err(|e| record_error(&e))?,
        AttestationPersistence::Rule => store
            .record_rule_proposal_attestation_at(&entry.approval_nonce, blob, approver, now)
            .map_err(|e| record_error(&e))?,
        AttestationPersistence::Protected(receipt) => store
            .record_protected_attestation_at(
                &entry.approval_nonce,
                blob,
                approver,
                receipt.clone(),
                publication,
                now,
            )
            .map_err(|e| record_error(&e))?,
    }
    let attestation = store
        .get(&entry.approval_nonce)
        .and_then(PendingApproval::attestation_for_agent);
    Ok((attestation, outbox_row))
}

/// Supplies a validated standard subject and its ordinary consent row.
#[allow(
    clippy::too_many_arguments,
    reason = "the standard sink retains its captured clock"
)]
fn persist_standard_consent<const STRICT: bool>(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key: &[u8; 32],
    binding: &super::AttestationBinding<'_>,
    audit: ConsentAudit<'_>,
    surface: Surface,
    approver: &AttestedApprover,
    credential: Option<&str>,
    now: u64,
    subject: [u8; 32],
    digest_hex: Option<String>,
    tool: &str,
    persistence: AttestationPersistence<'_>,
) -> Result<(Option<String>, Option<OutboxRowRef>), WalletError> {
    persist_consent::<STRICT>(
        store,
        entry,
        key,
        binding,
        subject,
        approver.clone(),
        persistence,
        || {
            let reference = emit_attested_audit::<STRICT>(
                audit,
                binding.profile_name,
                entry.kind.kind_name(),
                tool,
                digest_hex,
                &entry.approval_nonce,
                surface,
                credential,
            )?;
            Ok((
                reference.map_or(WrittenConsentRow::Unsealed, WrittenConsentRow::Queued),
                now,
            ))
        },
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// ConsentAuthorization
// ─────────────────────────────────────────────────────────────────────────────

/// What authorizes a consent.
///
/// Not `Clone`: a protected authorization carries a verified presence that
/// one attestation consumes.
#[derive(Debug)]
#[non_exhaustive]
#[allow(
    clippy::large_enum_variant,
    reason = "one value is built per consent and moved straight into the attester"
)]
pub enum ConsentAuthorization<'a> {
    /// The approver the approving surface verified, for a profile with standard
    /// protections. A binding of a protected profile, or one without
    /// requirements, refuses it with `approval.presence_required`.
    Standard(&'a AttestedApprover),
    /// A verified WebAuthn presence and the current owner-signed policy the
    /// caller loaded after its waits, for the policy's actual protected chain.
    Presence {
        /// The verified ceremony, consumed by the attestation.
        presence: VerifiedPresence,
        /// The current verified policy.
        policy: &'a VerifiedPolicy,
    },
    /// [`Self::Presence`] for a request that holds `admission`: the attester
    /// reads the current policy through its guard and takes no lock.
    PresenceAdmitted {
        /// The verified ceremony, consumed by the attestation.
        presence: VerifiedPresence,
        /// The current verified policy.
        policy: &'a VerifiedPolicy,
        /// The policy-state guard the request holds.
        admission: &'a super::presence_policy::PolicyAdmission,
    },
}

// ─────────────────────────────────────────────────────────────────────────────
// attest_and_persist
// ─────────────────────────────────────────────────────────────────────────────

/// Computes and persists the operator's attestation (or recorded consent) for
/// a pending approval, dispatching on [`ApprovalKind`].
///
/// Returns the base64url attestation of a `RuleProposalSimulated` entry, which
/// [`PendingApproval::attestation_for_agent`] gives, and `None` for every other
/// kind: their gates read the recorded consent from the wallet's own store.
///
/// Stored destination validation through [`super::verify_stored_destination`]
/// runs before authorization dispatch. After that check, each authorization
/// path runs in this order:
///
/// 1. Re-read the entry from the locked `store` and refuse unless it is the
///    same pending entry the caller validated. For
///    [`ConsentAuthorization::Standard`], one captured clock read serves this
///    check and the store's own expiry check. For protected consent, a
///    post-wait clock read serves the pending and receipt checks, and a second
///    pre-row clock read serves the challenge deadline check and store
///    persistence.
/// 2. Write the consent row through `audit`: `ApprovalAttested` for a
///    [`AttestedApprover::Local`] approver, `ApprovalAttestedRemote` with the
///    operator's redacted credential pseudonym for a
///    [`AttestedApprover::Remote`] one, or the protected presence row. The row
///    is fatal: when the sink refuses, nothing is persisted and the sink's
///    error is returned.
/// 3. Persist the attestation, the grant, or the consent. A pending-record
///    attestation uses version 4 for Standard and version 5 or 6 for protected
///    consent, stored with its approver and any receipt and handoff in one
///    replacement. A persist failure returns no success. Recovery reopens
///    the durable image because an unconfirmed write has reached the file.
///
/// `authorization` is what the approving surface verified, never a value
/// read from request input. For [`ConsentAuthorization::Standard`],
/// [`Surface::ServeRemote`] requires a [`AttestedApprover::Remote`] approver
/// and every other surface requires [`AttestedApprover::Local`]; any other
/// pairing refuses with `approval.user_mismatch` before anything is written.
/// After stored destination validation, a binding of a protected profile and
/// one without requirements refuse `Standard` with
/// `approval.presence_required` before key reads, rows, or store writes.
/// Every variant of [`ConsentAuthorization`] other than `Standard` is admitted
/// on a matching protected chain, for a payment, claim, trustline, x402 payment,
/// or trustline clawback opt-in; the module documentation describes its checks.
/// From [`Surface::ServeRemote`] it is admitted only for a receipt that names
/// a signed-origin listener's identity. Every receipt that names one must
/// name the current policy's digest and certificate pin.
///
/// # Errors
///
/// Returns a [`WalletError`] in each of these cases:
///
/// - Approval: a key-length mismatch (`approval.key_length_error`), a hash-decode
///   failure (`approval.sha256_hex_error`), a binding mismatch
///   (`approval.binding_mismatch`), including a binding whose chain differs
///   from that of its requirements, or an unattestable `entry.kind`
///   (`approval.wrong_kind`).
/// - A classic entry whose stored digest disagrees with its envelope or whose
///   envelope does not decode, an x402 payment whose invocation is not a token
///   transfer, or a rule proposal whose terms disagree with its digest
///   (`approval.entry_inconsistent`). `ApprovalKind::Rejected` and
///   `ApprovalKind::Consumed` are tombstones and can never be attested.
/// - A stored destination refused by [`super::verify_stored_destination`]
///   (`approval.entry_inconsistent`), before authorization dispatch or any row
///   or store change.
/// - A surface and approver that do not belong together, or a remote
///   approver whose credential ID is malformed (`approval.user_mismatch`).
/// - An entry that changed since validation: `approval.not_found`,
///   `approval.expired`, `approval.already_attested`, `approval.rejected`,
///   `approval.consumed`, or `approval.wrong_kind`.
/// - A refused consent row, with the `audit.*` code of the refusal.
/// - A store or `persist_toolset_grant` failure after the row.
/// - A standard approver on an entry with an intent-digest subject, which no
///   version 4 attestation covers: `approval.presence_policy_unavailable`,
///   before the row.
/// - A binding of a protected profile, or one without requirements, with a
///   standard approver: `approval.presence_required`.
///   Protected consent on either chain: `approval.presence_remote_unsupported`
///   from the remote surface with a receipt of a loopback ceremony.
///   `approval.listener_policy_stale` applies to a
///   receipt whose listener identity names a policy digest or certificate
///   pin other than the current policy's.
///   `approval.presence_policy_unavailable` applies when the current policy cannot be
///   loaded or differs from the challenged one. `approval.presence_expired`
///   applies past a challenge deadline, and `approval.presence_invalid` for a receipt
///   that does not verify again. A captured authorization of another profile or
///   chain refuses with `approval.binding_mismatch`; a policy whose checked scope
///   differs from the binding refuses with `approval.presence_policy_unavailable`.
#[allow(
    clippy::too_many_arguments,
    reason = "every attester passes the store, the entry, the key, the binding and the surface explicitly"
)]
pub fn attest_and_persist(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &[u8],
    binding: &super::AttestationBinding<'_>,
    surface: Surface,
    audit: ConsentAudit<'_>,
    authorization: ConsentAuthorization<'_>,
    persist_toolset_grant: impl FnOnce(&ToolsetGrantRequest<'_>, &[u8; 32]) -> Result<(), String>,
) -> Result<Option<String>, WalletError> {
    attest_and_persist_impl::<false>(
        store,
        entry,
        key_bytes,
        binding,
        surface,
        audit,
        authorization,
        persist_toolset_grant,
    )
    .map(|(attestation, _)| attestation)
}

/// Attests consent and returns the attestation of a rule proposal and the
/// optional queued row reference.
///
/// Durable producers retain the reference for delivery enforcement by consumers.
/// Direct rows return no reference. The compatibility wrapper uses ordinary append.
///
/// # Errors
/// Returns the refusals of [`attest_and_persist`].
/// Protected direct rows also refuse if their tip anchor cannot be made current.
#[allow(
    clippy::too_many_arguments,
    reason = "every attester passes the store, entry, key, binding and surface explicitly"
)]
pub fn attest_and_persist_with_row(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key: &[u8],
    binding: &super::AttestationBinding<'_>,
    surface: Surface,
    audit: ConsentAudit<'_>,
    auth: ConsentAuthorization<'_>,
    grant: impl FnOnce(&ToolsetGrantRequest<'_>, &[u8; 32]) -> Result<(), String>,
) -> Result<(Option<String>, Option<OutboxRowRef>), WalletError> {
    attest_and_persist_impl::<true>(store, entry, key, binding, surface, audit, auth, grant)
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one arm per attestable kind keeps the validation, row and persistence order"
)]
fn attest_and_persist_impl<const STRICT: bool>(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &[u8],
    binding: &super::AttestationBinding<'_>,
    surface: Surface,
    audit: ConsentAudit<'_>,
    authorization: ConsentAuthorization<'_>,
    persist_toolset_grant: impl FnOnce(&ToolsetGrantRequest<'_>, &[u8; 32]) -> Result<(), String>,
) -> Result<(Option<String>, Option<OutboxRowRef>), WalletError> {
    super::verify_stored_destination(&entry.kind)?;
    let approver = match authorization {
        ConsentAuthorization::Standard(approver) => {
            binding.check_standard_consent()?;
            approver
        }
        ConsentAuthorization::Presence { presence, policy } => {
            let gated_tool = protected_gated_tool(&entry.kind)?;
            return attest_presence::<STRICT>(
                store, entry, key_bytes, binding, surface, audit, presence, policy, gated_tool,
                None,
            );
        }
        ConsentAuthorization::PresenceAdmitted {
            presence,
            policy,
            admission,
        } => {
            let gated_tool = protected_gated_tool(&entry.kind)?;
            return attest_presence::<STRICT>(
                store,
                entry,
                key_bytes,
                binding,
                surface,
                audit,
                presence,
                policy,
                gated_tool,
                Some(admission),
            );
        }
    };
    let operator_credential_id_b64url = approver_matches_surface(surface, approver)?;
    let (key_arr, now_ms) = prepare_attestation(store, entry, key_bytes, binding)?;
    let profile = binding.profile_name;

    // Every arm writes the consent row before it persists anything, so an
    // approval never takes effect without its row.
    let attested = match &entry.kind {
        ApprovalKind::X402Payment {
            intent_digest,
            root_invocation_xdr,
            home_domain,
            ..
        } => {
            super::verify_entry_terms(&entry.kind)?;
            let chain: crate::profile::caip2::Caip2 = binding.chain_id.parse().map_err(|_| {
                WalletError::Approval(ApprovalFailure::BindingMismatch {
                    detail: "approval chain is invalid".to_owned(),
                })
            })?;
            let subject = super::subject::verified_x402_subject(
                intent_digest,
                root_invocation_xdr,
                home_domain.as_deref(),
                chain.network_passphrase(),
            )?;
            persist_standard_consent::<STRICT>(
                store,
                entry,
                key_arr,
                binding,
                audit,
                surface,
                approver,
                operator_credential_id_b64url,
                now_ms,
                subject,
                Some(crate::hex::encode(&subject)),
                "stellar_x402_create_payment",
                AttestationPersistence::Entry,
            )?
        }

        ApprovalKind::PaymentSimulated {
            envelope_sha256_hex,
            ..
        } => attest_envelope_and_persist::<STRICT>(
            store,
            entry,
            key_arr,
            binding,
            audit,
            surface,
            approver,
            operator_credential_id_b64url,
            now_ms,
            envelope_sha256_hex,
            "stellar_pay_commit",
        )?,
        ApprovalKind::TrustlineSimulated {
            envelope_sha256_hex,
            ..
        } => attest_envelope_and_persist::<STRICT>(
            store,
            entry,
            key_arr,
            binding,
            audit,
            surface,
            approver,
            operator_credential_id_b64url,
            now_ms,
            envelope_sha256_hex,
            "stellar_trustline_commit",
        )?,
        ApprovalKind::ClaimSimulated {
            envelope_sha256_hex,
            ..
        } => attest_envelope_and_persist::<STRICT>(
            store,
            entry,
            key_arr,
            binding,
            audit,
            surface,
            approver,
            operator_credential_id_b64url,
            now_ms,
            envelope_sha256_hex,
            "stellar_claim_commit",
        )?,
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
        } => {
            super::toolset_grant::verify_toolset_gate_entry_terms(&entry.kind)?;
            // A `ToolsetFirstInvokeGate` entry MUST NOT use `store.record_attestation_at`
            // (which returns `WrongKind` for this variant) and MUST NOT set
            // `attestation_blob_b64` on the entry (the ToolsetFirstInvokeGate
            // deserialiser rejects it as cross-kind contamination on the next
            // store reload).
            //
            // Correct flow for ToolsetFirstInvokeGate approval:
            //   1. Write the consent row.
            //   2. Build and persist the ToolsetGrant via the caller-injected
            //      `persist_toolset_grant` closure (see module docs for why this
            //      step cannot be a direct core-internal call).
            //   3. CONSUME (remove) the pending entry so it cannot be re-used.
            let request = ToolsetGrantRequest {
                grant_id: &entry.approval_nonce,
                binding,
                toolset_name,
                install_id,
                package_version,
                package_shasum,
                capability,
                destination,
                asset,
                amount_min_stroops: *amount_min_stroops,
                amount_max_stroops: *amount_max_stroops,
                process_uid: &entry.process_uid,
                now_unix_ms: now_ms,
            };
            let outbox_row = emit_attested_audit::<STRICT>(
                audit,
                profile,
                "ToolsetFirstInvokeGate",
                &format!("toolset:{toolset_name}:{capability}"),
                None,
                &entry.approval_nonce,
                surface,
                operator_credential_id_b64url,
            )?;
            persist_toolset_grant(&request, key_arr)
                .map_err(|e| WalletError::Approval(ApprovalFailure::GrantPersist { detail: e }))?;

            // Step 3: CONSUME the pending entry so it cannot be replayed.
            // A failed removal does not undo the approval, because the grant is
            // stored. The entry then stays approvable until it expires, and a
            // second approval replaces the grant under the same ID.
            if let Err(e) = store.remove(&entry.approval_nonce) {
                tracing::warn!(
                    nonce = %entry.approval_nonce,
                    error = %e,
                    "ToolsetFirstInvokeGate: pending entry remove failed after grant persist; \
                     the entry stays until it expires"
                );
            }

            tracing::debug!(
                toolset = %toolset_name,
                capability = %capability,
                "ToolsetFirstInvokeGate: grant persisted"
            );

            // The first-invoke gate reads the persisted grant from the grant
            // store at re-invoke time.
            (None, outbox_row)
        }
        ApprovalKind::TrustlineClawbackOptIn {
            network,
            code,
            issuer,
        } => {
            let subject = compute_trustline_clawback_opt_in_digest(network, code, issuer);
            persist_standard_consent::<STRICT>(
                store,
                entry,
                key_arr,
                binding,
                audit,
                surface,
                approver,
                operator_credential_id_b64url,
                now_ms,
                subject,
                None,
                "stellar_trustline_commit",
                AttestationPersistence::Clawback,
            )?
        }
        ApprovalKind::RuleProposalSimulated {
            proposal_sha256, ..
        } => {
            super::verify_rule_proposal_entry_terms(&entry.kind)?;
            persist_standard_consent::<STRICT>(
                store,
                entry,
                key_arr,
                binding,
                audit,
                surface,
                approver,
                operator_credential_id_b64url,
                now_ms,
                *proposal_sha256,
                Some(crate::hex::encode(proposal_sha256)),
                "stellar_rule_create_commit",
                AttestationPersistence::Rule,
            )?
        }
        ApprovalKind::MppChargeSimulated {
            prepared_artifact_hash,
            authorization_fingerprint,
            ..
        } => {
            super::mpp::verify_mpp_entry_terms(&entry.kind)?;
            persist_standard_consent::<STRICT>(
                store,
                entry,
                key_arr,
                binding,
                audit,
                surface,
                approver,
                operator_credential_id_b64url,
                now_ms,
                super::mpp::approval_subject(authorization_fingerprint, prepared_artifact_hash),
                Some(crate::hex::encode(prepared_artifact_hash)),
                "stellar_mpp_charge_commit",
                AttestationPersistence::Entry,
            )?
        }
        ApprovalKind::Rejected { .. } => {
            return Err(rejected_error());
        }
        ApprovalKind::Consumed { .. } => {
            return Err(consumed_error());
        }
        other => {
            return Err(WalletError::Approval(ApprovalFailure::WrongKind {
                detail: format!(
                    "attest_and_persist does not support {}, \
                     expected PaymentSimulated, ClaimSimulated, TrustlineSimulated, MppChargeSimulated, \
                     ToolsetFirstInvokeGate, TrustlineClawbackOptIn, RuleProposalSimulated, or X402Payment",
                    other.kind_name()
                ),
            }));
        }
    };

    Ok(attested)
}

pub(super) fn rejected_error() -> WalletError {
    WalletError::Approval(ApprovalFailure::Rejected {
        detail: "this pending approval was rejected by the operator \
                 and cannot be attested"
            .to_owned(),
    })
}

pub(super) fn consumed_error() -> WalletError {
    WalletError::Approval(ApprovalFailure::Consumed {
        detail: "this pending approval was already spent on a \
                 submission and cannot be attested"
            .to_owned(),
    })
}

/// Checks that `approver` is the approver `surface` verifies and returns the
/// credential ID the consent row attributes the approval to.
///
/// The remote listener is the only surface that authenticates an operator
/// credential, so [`Surface::ServeRemote`] requires a well-formed
/// [`AttestedApprover::Remote`] and every other surface requires
/// [`AttestedApprover::Local`].
fn approver_matches_surface(
    surface: Surface,
    approver: &AttestedApprover,
) -> Result<Option<&str>, WalletError> {
    let mismatch = |detail: &str| {
        WalletError::Approval(ApprovalFailure::UserMismatch {
            detail: detail.to_owned(),
        })
    };
    match (surface, approver) {
        (
            Surface::ServeRemote,
            AttestedApprover::Remote {
                credential_id_b64url,
            },
        ) if approver.is_well_formed() => Ok(Some(credential_id_b64url.as_str())),
        (Surface::ServeRemote, _) => Err(mismatch(
            "a remote approval requires a verified operator credential",
        )),
        (_, AttestedApprover::Local) => Ok(None),
        (_, _) => Err(mismatch(
            "only the remote-approval listener attests for an operator credential",
        )),
    }
}

/// Runs the checks every attestation runs before it matches the entry's kind.
///
/// In order: the entry's own profile and chain, for the kinds that record
/// them, equal the binding's; the key is 32 bytes, borrowed from `key_bytes`
/// so that no copy of the secret outlives the caller's zeroizing buffer; one
/// clock read; and [`refuse_unless_still_pending`] at that time. The clock
/// read is returned so the store's own expiry check uses the same instant.
fn prepare_attestation<'k>(
    store: &PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &'k [u8],
    binding: &super::AttestationBinding<'_>,
) -> Result<(&'k [u8; 32], u64), WalletError> {
    let binding_matches = match &entry.kind {
        ApprovalKind::RuleProposalSimulated { chain_id, .. } => chain_id == binding.chain_id,
        ApprovalKind::MppChargeSimulated {
            profile, chain_id, ..
        } => profile == binding.profile_name && chain_id == binding.chain_id,
        ApprovalKind::PaymentSimulated {
            sac_payment_context: Some(context),
            ..
        } => context.chain().caip2_str() == binding.chain_id,
        _ => true,
    };
    if !binding_matches {
        return Err(WalletError::Approval(ApprovalFailure::BindingMismatch {
            detail: "this request belongs to another profile or network".to_owned(),
        }));
    }
    let key = validate_attestation_key(key_bytes)?;
    let now_ms = timefmt::now_unix_ms().map_err(|e| map_clock_error(&e))?;
    refuse_unless_still_pending(store, entry, now_ms)?;
    Ok((key, now_ms))
}

fn same_pending_snapshot(a: &PendingApproval, b: &PendingApproval) -> bool {
    a.kind == b.kind
        && a.subject_kind == b.subject_kind
        && a.process_uid == b.process_uid
        && a.created_at_unix_ms == b.created_at_unix_ms
        && a.expires_at_unix_ms == b.expires_at_unix_ms
}

/// Checks that `store` still holds the live, unattested `validated` entry and
/// returns the current stored entry.
pub(super) fn checked_pending_entry<'a>(
    store: &'a PendingApprovalStore,
    validated: &PendingApproval,
    now_ms: u64,
) -> Result<&'a PendingApproval, WalletError> {
    store
        .check_payment_recovery(&validated.approval_nonce)
        .map_err(|e| record_error(&e))?;
    let Some(current) = store.get(&validated.approval_nonce) else {
        return Err(record_error(&ApprovalError::NotFound));
    };
    if !same_pending_snapshot(current, validated) {
        return Err(match current.kind {
            ApprovalKind::Rejected { .. } => rejected_error(),
            ApprovalKind::Consumed { .. } => consumed_error(),
            _ => WalletError::Approval(ApprovalFailure::PresenceChanged),
        });
    }
    if current.is_expired(now_ms) {
        return Err(record_error(&ApprovalError::Expired));
    }
    if current.created_at_unix_ms > now_ms {
        return Err(WalletError::Approval(ApprovalFailure::Expired {
            detail: "approval creation time is after the attestation clock".to_owned(),
        }));
    }
    if current.attestation_blob_b64.is_some() {
        return Err(record_error(&ApprovalError::AlreadyAttested));
    }
    Ok(current)
}

/// Refuses unless the locked `store` still holds the pending entry the caller
/// validated.
///
/// The caller validated `validated` earlier, possibly through another store
/// handle, and another process may have attested, rejected, consumed, or
/// replaced it since. The same pending entry means the whole `kind` value,
/// the subject kind, the `process_uid`, and both lifetime fields are equal.
/// A changed pending entry refuses with `approval.presence_changed`.
/// Rejected and consumed entries keep their codes. No refused entry writes a row.
pub(super) fn refuse_unless_still_pending(
    store: &PendingApprovalStore,
    validated: &PendingApproval,
    now_ms: u64,
) -> Result<(), WalletError> {
    checked_pending_entry(store, validated, now_ms).map(|_| ())
}

/// Attests a direct protected confirmation of a classic transaction with its
/// verified presence, after rechecking the pending record.
///
/// The consent is the attestation [`attest_and_persist`] records for
/// [`ConsentAuthorization::Presence`], under [`Surface::CliMainnetConfirm`]
/// and `gated_tool`. It is version 5 on an envelope-text record and version
/// 6 on an intent-digest record. The row is durable before the attestation
/// is persisted.
///
/// # Errors
/// `approval.wrong_kind` for a kind other than a payment, claim or trustline;
/// `approval.entry_inconsistent`, before the audit sink or any row, when
/// [`super::verify_stored_destination`] refuses the stored payment destination;
/// otherwise the errors of the protected path of [`attest_and_persist`].
#[allow(
    clippy::too_many_arguments,
    reason = "the store, entry, key, binding, sink, tool, policy and proof are each explicit"
)]
pub fn attest_protected_confirmation(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &[u8],
    binding: &super::AttestationBinding<'_>,
    audit: ConsentAudit<'_>,
    gated_tool: &str,
    policy: &VerifiedPolicy,
    presence: VerifiedPresence,
) -> Result<(), WalletError> {
    attest_protected_confirmation_impl::<false>(
        store, entry, key_bytes, binding, audit, gated_tool, policy, presence, None,
    )
    .map(|_| ())
}

/// Attests a direct protected confirmation and returns its optional queued consent reference.
///
/// Durable producers retain the reference for delivery enforcement by consumers.
///
/// # Errors
/// Returns the refusals of [`attest_protected_confirmation`].
/// Direct rows also refuse if their tip anchor cannot be made current.
#[cfg(test)]
#[allow(
    clippy::too_many_arguments,
    reason = "the store, entry, key, binding, sink, tool, policy and proof are each explicit"
)]
pub(crate) fn attest_protected_confirmation_with_row(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &[u8],
    binding: &super::AttestationBinding<'_>,
    audit: ConsentAudit<'_>,
    gated_tool: &str,
    policy: &VerifiedPolicy,
    presence: VerifiedPresence,
) -> Result<Option<OutboxRowRef>, WalletError> {
    attest_protected_confirmation_impl::<true>(
        store, entry, key_bytes, binding, audit, gated_tool, policy, presence, None,
    )
}

/// Strict protected confirmation under an already held policy admission.
/// The caller acquires admission before opening the pending store.
///
/// # Errors
/// Returns the refusals of [`attest_protected_confirmation`]. Direct rows also
/// refuse if their tip anchor cannot be made current.
#[allow(
    clippy::too_many_arguments,
    reason = "the attester inputs and held admission are explicit"
)]
pub fn attest_protected_confirmation_admitted_with_row(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &[u8],
    binding: &super::AttestationBinding<'_>,
    audit: ConsentAudit<'_>,
    gated_tool: &str,
    policy: &VerifiedPolicy,
    presence: VerifiedPresence,
    admission: &super::presence_policy::PolicyAdmission,
) -> Result<Option<OutboxRowRef>, WalletError> {
    attest_protected_confirmation_impl::<true>(
        store,
        entry,
        key_bytes,
        binding,
        audit,
        gated_tool,
        policy,
        presence,
        Some(admission),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "the shared implementation keeps the attester inputs explicit"
)]
fn attest_protected_confirmation_impl<const STRICT: bool>(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &[u8],
    binding: &super::AttestationBinding<'_>,
    audit: ConsentAudit<'_>,
    gated_tool: &str,
    policy: &VerifiedPolicy,
    presence: VerifiedPresence,
    admission: Option<&super::presence_policy::PolicyAdmission>,
) -> Result<Option<OutboxRowRef>, WalletError> {
    if !matches!(
        entry.kind,
        ApprovalKind::PaymentSimulated { .. }
            | ApprovalKind::ClaimSimulated { .. }
            | ApprovalKind::TrustlineSimulated { .. }
    ) {
        return Err(WalletError::Approval(ApprovalFailure::WrongKind {
            detail: "protected confirmation requires a classic transaction".to_owned(),
        }));
    }
    super::verify_stored_destination(&entry.kind)?;
    attest_presence::<STRICT>(
        store,
        entry,
        key_bytes,
        binding,
        Surface::CliMainnetConfirm,
        audit,
        presence,
        policy,
        gated_tool,
        admission,
    )
    .map(|(_, outbox_row)| outbox_row)
}

/// The commit tool a protected consent to `kind` gates.
fn protected_gated_tool(kind: &ApprovalKind) -> Result<&'static str, WalletError> {
    match kind {
        ApprovalKind::PaymentSimulated { .. } => Ok("stellar_pay_commit"),
        ApprovalKind::ClaimSimulated { .. } => Ok("stellar_claim_commit"),
        ApprovalKind::TrustlineSimulated { .. } | ApprovalKind::TrustlineClawbackOptIn { .. } => {
            Ok("stellar_trustline_commit")
        }
        ApprovalKind::X402Payment { .. } => Ok("stellar_x402_create_payment"),
        ApprovalKind::Rejected { .. } => Err(rejected_error()),
        ApprovalKind::Consumed { .. } => Err(consumed_error()),
        _ => Err(WalletError::Approval(ApprovalFailure::WrongKind {
            detail: super::presence::UNSUPPORTED_KIND_MESSAGE.to_owned(),
        })),
    }
}

/// The protected consent path of [`attest_and_persist`].
///
/// In order, all before the row:
///
/// 1. The surface is local or [`Surface::ServeRemote`] with a signed-origin receipt.
///    The binding matches the challenged profile and actual protected chain.
///    The entry matches the challenged entry.
/// 2. The key is 32 bytes, and the audit sink completes its acquisition,
///    drain and state waits. The locked store still holds the challenged
///    snapshot: same nonce, kind, process UID and both lifetime fields,
///    unattested and live.
/// 3. The current owner-signed policy is loaded again without advancing the
///    pin. A receipt that names a listener identity must name that policy's
///    digest and certificate pin, else the listener serves an earlier
///    policy. The loaded policy is `policy` and is the policy the challenge
///    bound.
/// 4. The receipt verifies again over the locked entry: the recomputed
///    subject and challenge, the raw assertion under the signed key. The
///    locked entry's subject kind selects the consent. The envelope text
///    signs under version 5 with no intent. The canonical intent digest
///    signs under version 6 and needs a classic kind and the bound intent.
/// 5. Both challenge deadlines are still live, checked immediately before
///    the row because the keyring, policy and audit waits can cross them.
///
/// Then the row, then one store replacement with the blob, the protected
/// passkey approver and the receipt.
#[allow(
    clippy::too_many_arguments,
    reason = "the store, entry, key, binding, surface, sink, proof, policy, tool and admission are each explicit"
)]
fn attest_presence<const STRICT: bool>(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &[u8],
    binding: &super::AttestationBinding<'_>,
    surface: Surface,
    audit: ConsentAudit<'_>,
    presence: VerifiedPresence,
    policy: &VerifiedPolicy,
    gated_tool: &str,
    admission: Option<&super::presence_policy::PolicyAdmission>,
) -> Result<(Option<String>, Option<OutboxRowRef>), WalletError> {
    let parts = presence.into_parts();
    // A remote surface records protected consent only from the listener of the
    // signed origin, whose receipts carry its identity.
    let listener = parts.receipt.identity();
    if surface == Surface::ServeRemote && listener.is_none() {
        return Err(WalletError::Approval(
            ApprovalFailure::PresenceRemoteUnsupported,
        ));
    }
    binding.check_chain()?;
    if parts.profile_name != binding.profile_name
        || parts.chain_id != binding.chain_id
        || parts.entry.approval_nonce != entry.approval_nonce
    {
        return Err(super::presence::binding_mismatch());
    }
    super::presence_policy::require_policy_scope(policy, binding)?;
    if !same_pending_snapshot(&parts.entry, entry) {
        return Err(WalletError::Approval(ApprovalFailure::PresenceChanged));
    }
    let key = validate_attestation_key(key_bytes)?;
    let audit = audit
        .prepare()
        .map_err(|error| audit_writer_refusal(binding.profile_name, &error))?;
    let now_ms = timefmt::now_unix_ms().map_err(|e| map_clock_error(&e))?;
    let current = checked_pending_entry(store, &parts.entry, now_ms)?.clone();

    let authority =
        super::presence_policy::PresenceApprovalAuthority::for_profile(binding.profile_name)?;
    let loaded = match admission {
        Some(admission) => authority.load_admitted(admission)?,
        None => authority.load_current_compare_only()?,
    };
    if let Some((pin, listener_digest)) = listener {
        super::presence::verify_listener_policy_current(loaded.policy(), pin, listener_digest)?;
    }
    if loaded.profile().chain_id.caip2_str() != binding.chain_id
        || !loaded.is(policy)
        || !super::presence_policy::same_policy(policy, &parts.policy)
    {
        return Err(super::presence::policy_unavailable());
    }

    let approver = AttestedApprover::MainnetPasskey {
        credential_id_b64url: parts.receipt.credential_id_b64url(),
    };
    let (subject, stored) = match current.subject_kind {
        SubjectKind::EnvelopeText => {
            let subject = super::presence::presence_consent_subject(&current, binding)?;
            let stored =
                super::presence::verify_receipt(&current, &parts.receipt, binding, policy, now_ms)?;
            (subject, stored)
        }
        SubjectKind::IntentDigest => {
            if !matches!(
                current.kind,
                ApprovalKind::PaymentSimulated { .. }
                    | ApprovalKind::ClaimSimulated { .. }
                    | ApprovalKind::TrustlineSimulated { .. }
            ) {
                return Err(WalletError::Approval(ApprovalFailure::WrongKind {
                    detail: "an intent consent requires a classic transaction".to_owned(),
                }));
            }
            let Some(intent) = parts.intent.as_ref() else {
                return Err(WalletError::Approval(ApprovalFailure::PresenceInvalid));
            };
            let subject = *intent.digest().as_bytes();
            let stored = super::presence::verify_receipt_for_intent(
                &current,
                &parts.receipt,
                binding,
                policy,
                Some(intent),
                now_ms,
            )?;
            (subject, stored)
        }
    };
    let envelope_sha256_hex = match &current.kind {
        ApprovalKind::PaymentSimulated {
            envelope_sha256_hex,
            ..
        }
        | ApprovalKind::ClaimSimulated {
            envelope_sha256_hex,
            ..
        }
        | ApprovalKind::TrustlineSimulated {
            envelope_sha256_hex,
            ..
        } => Some(envelope_sha256_hex.clone()),
        ApprovalKind::X402Payment { .. } => Some(crate::hex::encode(&subject)),
        _ => None,
    };

    persist_consent::<STRICT>(
        store,
        &current,
        key,
        binding,
        subject,
        approver,
        AttestationPersistence::Protected(&parts.receipt),
        || {
            let row_ms = timefmt::now_unix_ms().map_err(|e| map_clock_error(&e))?;
            let row_instant = std::time::Instant::now();
            #[cfg(test)]
            let row_instant = consent_test_seam::row_instant(&current.approval_nonce, row_instant);
            super::presence::check_presence_deadline(
                &parts.receipt,
                parts.deadline,
                row_instant,
                row_ms,
            )?;
            let row = AuditEntry::new_presence_approval_attested(
                current.kind.kind_name(),
                gated_tool,
                envelope_sha256_hex,
                &current.approval_nonce,
                surface.as_str(),
                parts.receipt.request_id(),
                binding.chain_id,
                super::presence::presence_audit(&stored, &parts.receipt),
            );
            let written = audit.write_row(row, STRICT).map_err(|e| {
                tracing::warn!(
                    error = %e,
                    approval_kind = current.kind.kind_name(),
                    chain_id = binding.chain_id,
                    "protected approval: the audit row was not confirmed; the consent is not stored"
                );
                audit_writer_refusal(binding.profile_name, &e)
            })?;
            Ok((written, row_ms))
        },
    )
}

/// Maps a locked approval or passkey store to `approval.presence_policy_busy`,
/// which the approval pages answer as their retriable 503 `store_busy`, and
/// every other store failure with `other`.
///
/// A lock that another request holds only delays, so it is never reported as
/// an unusable store.
pub fn store_busy_or(
    error: &ApprovalError,
    other: impl FnOnce(&ApprovalError) -> WalletError,
) -> WalletError {
    match error {
        ApprovalError::WriterLocked => WalletError::Approval(ApprovalFailure::PresencePolicyBusy),
        error => other(error),
    }
}

/// Maps a pending-store failure to its `approval.*` refusal.
///
/// `NotFound`, `Expired`, `Rejected`, `Consumed`, `AlreadyAttested`, and `WrongKind` keep
/// their own codes. A refused stored destination and an inconsistent payment
/// recovery binding are `approval.entry_inconsistent`. Every other store
/// failure, such as an unconfirmed write, is `approval.record_failed` with the
/// store's message.
#[must_use]
pub fn record_error(e: &ApprovalError) -> WalletError {
    match e {
        ApprovalError::Rejected => rejected_error(),
        ApprovalError::Consumed => consumed_error(),
        ApprovalError::WrongKind { .. } => WalletError::Approval(ApprovalFailure::WrongKind {
            detail: e.to_string(),
        }),
        ApprovalError::DestinationRefused { .. } | ApprovalError::RecoveryInconsistent => {
            WalletError::Approval(ApprovalFailure::EntryInconsistent {
                detail: e.to_string(),
            })
        }
        ApprovalError::NotFound => WalletError::Approval(ApprovalFailure::NotFound {
            detail: "entry disappeared between lookup and record".to_owned(),
        }),
        ApprovalError::Expired => WalletError::Approval(ApprovalFailure::Expired {
            detail: "entry expired between check and record".to_owned(),
        }),
        ApprovalError::AlreadyAttested => WalletError::Approval(ApprovalFailure::AlreadyAttested {
            detail: "entry was attested by a concurrent process".to_owned(),
        }),
        other => WalletError::Approval(ApprovalFailure::RecordFailed {
            detail: other.to_string(),
        }),
    }
}

/// Attests an envelope digest, writes its consent row, and persists the blob.
///
/// A classic entry is refused with `approval.entry_inconsistent`, before the
/// row, unless its stored digest is the digest of its stored envelope and
/// that envelope decodes (see [`classic_entry_summary`]); the digest an
/// attestation binds is then always the digest of the transaction the
/// approval surfaces showed.
#[allow(
    clippy::too_many_arguments,
    reason = "shared envelope attestation uses the caller's binding and consent context"
)]
fn attest_envelope_and_persist<const STRICT: bool>(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key: &[u8; 32],
    binding: &super::AttestationBinding<'_>,
    audit: ConsentAudit<'_>,
    surface: Surface,
    approver: &AttestedApprover,
    credential: Option<&str>,
    now_ms: u64,
    envelope_sha256_hex: &str,
    gated_tool: &str,
) -> Result<(Option<String>, Option<OutboxRowRef>), WalletError> {
    if let Some(consistency) = classic_entry_summary(&entry.kind) {
        consistency?;
    }
    let subject = decode_sha256_hex(envelope_sha256_hex)?;
    persist_standard_consent::<STRICT>(
        store,
        entry,
        key,
        binding,
        audit,
        surface,
        approver,
        credential,
        now_ms,
        subject,
        Some(envelope_sha256_hex.to_owned()),
        gated_tool,
        AttestationPersistence::Entry,
    )
}

/// Writes the consent row through `audit`, fatally.
///
/// A refusal is returned as the [`WalletError`] that names the condition. It
/// uses the variants and wire codes of the value verbs' audit pre-flight: a
/// tip-anchor mismatch, a condition about the log led by its `audit.*`
/// sub-code, or an open failure. The caller then persists nothing.
#[allow(
    clippy::too_many_arguments,
    reason = "flat row fields mirror the ApprovalAttested event schema"
)]
fn emit_attested_audit<const STRICT: bool>(
    audit: ConsentAudit<'_>,
    profile: &str,
    approval_kind: &str,
    gated_tool: &str,
    envelope_sha256_hex: Option<String>,
    approval_nonce: &str,
    surface: Surface,
    operator_credential_id_b64url: Option<&str>,
) -> Result<Option<OutboxRowRef>, WalletError> {
    let entry = match operator_credential_id_b64url {
        Some(cred_id) => AuditEntry::new_approval_attested_remote(
            approval_kind,
            gated_tool,
            envelope_sha256_hex,
            approval_nonce,
            cred_id,
            uuid::Uuid::new_v4().to_string(),
        ),
        None => AuditEntry::new_approval_attested(
            approval_kind,
            gated_tool,
            envelope_sha256_hex,
            approval_nonce,
            surface.as_str(),
            uuid::Uuid::new_v4().to_string(),
        ),
    };
    audit.write::<STRICT>(entry).map_err(|e| {
        tracing::warn!(
            error = %e,
            approval_kind,
            "approval attest: the consent row was not confirmed; the consent is not stored"
        );
        audit_writer_refusal(profile, &e)
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

/// The consent boundary between the written consent row and the persisted
/// attestation, which a test arms to stop a ceremony there.
#[cfg(any(test, feature = "test-helpers"))]
pub mod consent_test_seam {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    #[cfg(test)]
    use std::time::Instant;

    type Hook = Box<dyn FnOnce() + Send>;
    static HOOKS: Mutex<Vec<(PathBuf, Hook)>> = Mutex::new(Vec::new());
    #[cfg(test)]
    static CLOCKS: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());

    #[cfg(test)]
    pub(in crate::approval) fn advance_clock(nonce: &str, now: Instant) {
        if let Ok(mut clocks) = CLOCKS.lock() {
            clocks.push((nonce.to_owned(), now));
        }
    }

    #[cfg(test)]
    pub(super) fn row_instant(nonce: &str, now: Instant) -> Instant {
        CLOCKS
            .lock()
            .ok()
            .and_then(|mut clocks| {
                let index = clocks.iter().position(|(n, _)| n == nonce)?;
                Some(clocks.swap_remove(index).1)
            })
            .unwrap_or(now)
    }

    pub(super) fn run(path: &Path) {
        let hook = HOOKS.lock().ok().and_then(|mut hooks| {
            let index = hooks.iter().position(|(p, _)| p == path)?;
            Some(hooks.swap_remove(index).1)
        });
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Runs `hook` once, in the next attestation into the inbox at `path`,
    /// after its consent row is written and before the attestation persists.
    pub fn on_written(path: &Path, hook: impl FnOnce() + Send + 'static) {
        if let Ok(mut hooks) = HOOKS.lock() {
            hooks.push((path.to_path_buf(), Box::new(hook)));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::approval::fixtures;
    use crate::approval::presence::MAINNET_CHAIN_ID;
    use crate::approval::store::DEFAULT_TTL_MS;
    use crate::approval::user_id::process_uid_for_attestation;
    use stellar_agent_test_support::keyring_mock;
    use tempfile::TempDir;

    fn seed_key_32(service: &str, account: &str) -> [u8; 32] {
        let key = [0xABu8; 32];
        let encoded = URL_SAFE_NO_PAD.encode(key);
        let entry = KeyringEntry::new(service, account).unwrap();
        entry.set_password(&encoded).unwrap();
        key
    }

    const SOURCE: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const DEST: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
    const USDC_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

    fn make_entry(ttl_ms: u64) -> PendingApproval {
        fixtures::payment_pending(
            SOURCE,
            DEST,
            "XLM",
            2_500_000,
            None,
            100,
            1_234_567,
            process_uid_for_attestation().expect("UID available on test host"),
            ttl_ms,
        )
    }

    fn trustline_entry() -> PendingApproval {
        fixtures::trustline_pending(
            SOURCE,
            "USDC",
            USDC_ISSUER,
            None,
            100,
            42,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
    }

    /// Opens an unkeyed audit writer on a log inside `dir`.
    fn test_audit_writer(dir: &TempDir) -> AuditWriter {
        AuditWriter::open(dir.path().join("audit").join("audit.jsonl"), None).unwrap()
    }

    /// An entry whose stored summary destination fails its checksum refuses
    /// attestation with `approval.entry_inconsistent`, before any consent row
    /// or store change.
    #[test]
    #[serial_test::serial]
    fn attestation_refuses_a_refused_stored_destination() {
        keyring_mock::install().unwrap();
        let raw_key = seed_key_32("stellar-agent-attestation-core-test-refused", "default");
        let dir = TempDir::new().unwrap();
        let mut audit_writer = test_audit_writer(&dir);
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let mut entry = make_entry(DEFAULT_TTL_MS);
        store
            .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
            .unwrap();
        drop(store);
        let bad = format!(
            "{}{}",
            &DEST[..55],
            if DEST.ends_with('A') { "B" } else { "A" }
        );
        let text = std::fs::read_to_string(&path).unwrap();
        let edited = text.replace(
            &format!("summary_to = \"{DEST}\""),
            &format!("summary_to = \"{bad}\""),
        );
        assert_ne!(edited, text);
        std::fs::write(&path, &edited).unwrap();
        let ApprovalKind::PaymentSimulated { summary_to, .. } = &mut entry.kind else {
            unreachable!()
        };
        summary_to.clone_from(&bad);
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let rows_before = audit_writer.end_offset();
        let err = attest_and_persist(
            &mut store,
            &entry,
            &raw_key,
            &fixtures::standard_binding("a"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_req, _key| Err("must not be called for PaymentSimulated".to_owned()),
        )
        .unwrap_err();
        assert_eq!(err.code(), "approval.entry_inconsistent");
        assert_eq!(audit_writer.end_offset(), rows_before);
        drop(store);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    }

    #[test]
    fn reference_attestation_checks_destination_before_authorization() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pending.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let mut entry = make_entry(DEFAULT_TTL_MS);
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let ApprovalKind::PaymentSimulated { summary_to, .. } = &mut entry.kind else {
            unreachable!()
        };
        let last = if summary_to.ends_with('A') { "B" } else { "A" };
        summary_to.replace_range(55.., last);
        let mut writer = test_audit_writer(&dir);
        let error = attest_and_persist_with_row(
            &mut store,
            &entry,
            &[0x42; 32],
            &super::super::AttestationBinding::new("a", MAINNET_CHAIN_ID),
            Surface::Cli,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| panic!("a refused destination cannot persist a grant"),
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.entry_inconsistent");
        assert_eq!(writer.end_offset(), 0);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn decode_sha256_hex_valid() {
        let hex = "a".repeat(64);
        assert!(decode_sha256_hex(&hex).is_ok());
    }

    #[test]
    fn decode_sha256_hex_wrong_length_fails() {
        let err = decode_sha256_hex("abcd").unwrap_err();
        assert_eq!(err.code(), "approval.sha256_hex_error");
        assert!(
            err.to_string()
                .contains("expected 32 bytes (64 hex chars), got 4 input bytes"),
            "unexpected message: {err}"
        );
    }

    /// Two hexadecimal digits form a byte; a sign does not stand for one.
    #[test]
    fn decode_sha256_hex_refuses_a_signed_byte() {
        let err = decode_sha256_hex(&"+f".repeat(32)).unwrap_err();
        assert_eq!(err.code(), "approval.sha256_hex_error");
        assert!(!err.to_string().contains("+f"), "{err}");
    }

    /// Runs a standard attestation of `entry` with `key` under `binding` and
    /// returns its refusal code. No row and no attestation may be left.
    fn refused_standard_consent(
        entry: &PendingApproval,
        key: &[u8],
        binding: &crate::approval::AttestationBinding<'_>,
    ) -> String {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let mut writer = test_audit_writer(&dir);
        let error = attest_and_persist(
            &mut store,
            entry,
            key,
            binding,
            Surface::Cli,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| panic!("a payment mints no grant"),
        )
        .unwrap_err();
        assert!(consent_rows(&dir).is_empty());
        let stored = store.get(&entry.approval_nonce).unwrap();
        assert!(stored.attestation_blob_b64.is_none());
        error.code().to_owned()
    }

    /// Standard consent needs a binding that proves standard protections. The
    /// refusal comes before the key is looked at, so a key of a wrong length
    /// does not change it.
    #[test]
    fn standard_consent_needs_the_requirements_of_a_standard_profile() {
        use crate::approval::AttestationBinding;
        use crate::profile::{ProtectionRequirements, ProtectionSetting, caip2::Caip2};
        const SHORT_KEY: [u8; 31] = [0x42; 31];
        let entry = make_entry(DEFAULT_TTL_MS);
        let protected = ProtectionRequirements::derive(
            Caip2::Testnet,
            Some(ProtectionSetting::MainnetEquivalent),
        )
        .unwrap();
        for binding in [
            AttestationBinding::for_requirements("default", protected),
            AttestationBinding::new("default", "stellar:testnet"),
        ] {
            assert_eq!(
                refused_standard_consent(&entry, &SHORT_KEY, &binding),
                "approval.presence_required"
            );
        }
        let mut changed = fixtures::standard_binding("default");
        changed.chain_id = "stellar:mainnet";
        assert_eq!(
            refused_standard_consent(&entry, &SHORT_KEY, &changed),
            "approval.binding_mismatch"
        );
    }

    /// No consumer verifies a version 4 record of an intent entry, so standard
    /// consent to one writes no row that would claim an approval.
    #[test]
    fn standard_consent_to_an_intent_entry_leaves_no_row() {
        let mut entry = make_entry(DEFAULT_TTL_MS);
        entry.subject_kind = SubjectKind::IntentDigest;
        assert_eq!(
            refused_standard_consent(&entry, &[0x42; 32], &fixtures::standard_binding("default")),
            "approval.presence_policy_unavailable"
        );
    }

    #[test]
    fn attest_passkey_kind_refuses_with_wrong_kind_code() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = TempDir::new()?;
        let store_path = dir.path().join("approvals.toml");
        let mut store = PendingApprovalStore::open(store_path.clone())?;
        let entry = PendingApproval::new_passkey_pending(
            [0x11; 32],
            vec![0x22; 32],
            "CAAAA...BBBBB".to_owned(),
            vec![1],
            [0x33; 32],
            "localhost".to_owned(),
            process_uid_for_attestation()?,
            DEFAULT_TTL_MS,
        )?;
        store.insert(entry.clone(), timefmt::now_unix_ms()?)?;
        let mut writer = test_audit_writer(&dir);
        let mut grant_persisted = false;
        let err = attest_and_persist(
            &mut store,
            &entry,
            &[0x42; 32],
            &binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| {
                grant_persisted = true;
                Ok(())
            },
        )
        .err()
        .ok_or("passkey approval must refuse HMAC attestation")?;
        assert_eq!(err.code(), "approval.wrong_kind");
        assert_eq!(
            err.to_string(),
            "attest_and_persist does not support SignWithPasskey, expected PaymentSimulated, \
             ClaimSimulated, TrustlineSimulated, MppChargeSimulated, ToolsetFirstInvokeGate, \
             TrustlineClawbackOptIn, RuleProposalSimulated, or X402Payment"
        );
        assert!(!grant_persisted);
        assert!(consent_rows(&dir).is_empty());
        drop(store);
        let reopened = PendingApprovalStore::open(store_path)?;
        let pending = reopened
            .get(&entry.approval_nonce)
            .ok_or("pending entry must exist")?;
        assert!(pending.attestation_blob_b64.is_none());
        Ok(())
    }

    #[test]
    fn a_store_kind_refusal_keeps_wrong_kind() {
        let error = ApprovalError::WrongKind {
            expected: "PaymentSimulated",
            actual: "SignWithPasskey",
        };
        assert_eq!(record_error(&error).code(), "approval.wrong_kind");
    }

    #[test]
    fn an_unconfirmed_write_reports_what_to_do() {
        let error = record_error(&ApprovalError::UnconfirmedWrite { source: None });
        assert_eq!(error.code(), "approval.record_failed");
        assert!(
            error.to_string().contains(
                "the store was written but not confirmed; run the command again. A refusal \
                 because the change is already there means that it took effect"
            ),
            "{error}"
        );
    }

    #[test]
    fn a_changed_pending_entry_refuses_as_changed_consent() {
        an_entry_whose_lifetime_changed_since_validation_refuses_with_no_row();
        an_entry_whose_process_uid_changed_since_validation_refuses_with_no_row();
        a_rejected_entry_since_validation_refuses_with_its_own_code();
        a_consumed_entry_since_validation_refuses_with_its_own_code();
        for (_, entry) in every_attestable_kind() {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
            let mut changed = entry.clone();
            changed.subject_kind = match changed.subject_kind {
                crate::approval::subject::SubjectKind::EnvelopeText => {
                    crate::approval::subject::SubjectKind::IntentDigest
                }
                crate::approval::subject::SubjectKind::IntentDigest => {
                    crate::approval::subject::SubjectKind::EnvelopeText
                }
            };
            store
                .insert(changed, timefmt::now_unix_ms().unwrap())
                .unwrap();
            assert_eq!(
                attest_validated_copy(&dir, &mut store, &entry).code(),
                "approval.presence_changed"
            );
            assert!(consent_rows(&dir).is_empty());
            assert!(
                store
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .attestation_blob_b64
                    .is_none()
            );
        }
    }

    #[test]
    fn record_attestation_persist_failure_has_record_failed_code()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store_path = dir.path().join("approvals.toml");
        let mut store = PendingApprovalStore::open(store_path.clone())?;
        let entry = make_entry(DEFAULT_TTL_MS);
        let now_ms = timefmt::now_unix_ms()?;
        store.insert(entry.clone(), now_ms)?;
        std::fs::remove_file(&store_path)?;
        std::fs::create_dir(&store_path)?;
        let err = store
            .record_attestation_at(
                &entry.approval_nonce,
                [0x42; 32],
                AttestedApprover::Local,
                now_ms,
            )
            .map_err(|e| record_error(&e))
            .err()
            .ok_or("persisting over a directory must refuse")?;
        assert_eq!(err.code(), "approval.record_failed");
        assert!(store_path.is_dir());
        Ok(())
    }

    /// The owner context of the profile these loader tests name.
    fn test_owner() -> crate::profile::owner_key::OwnerKeyContext {
        crate::profile::owner_key::OwnerKeyContext::for_profile_name("core-test")
    }

    #[test]
    #[serial_test::serial]
    fn load_attestation_key_success() {
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-core-test-load";
        seed_key_32(svc, "default");
        let entry_ref = KeyringEntryRef::new(svc, "default");
        let key = load_attestation_key(&entry_ref, &test_owner()).unwrap();
        assert_eq!(key.len(), 32);
    }

    #[test]
    #[serial_test::serial]
    fn load_attestation_key_invalid_base64_has_decode_code()
    -> Result<(), Box<dyn std::error::Error>> {
        keyring_mock::install()?;
        let entry_ref = KeyringEntryRef::new("stellar-agent-attestation-invalid-base64", "default");
        KeyringEntry::new(&entry_ref.service, &entry_ref.account)?.set_password("not!base64")?;
        let err = load_attestation_key(&entry_ref, &test_owner())
            .err()
            .ok_or("invalid base64 must refuse")?;
        assert_eq!(err.code(), "approval.key_decode_failed");
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn load_attestation_key_31_bytes_has_length_code() -> Result<(), Box<dyn std::error::Error>> {
        keyring_mock::install()?;
        let entry_ref = KeyringEntryRef::new("stellar-agent-attestation-short-key", "default");
        KeyringEntry::new(&entry_ref.service, &entry_ref.account)?
            .set_password(&URL_SAFE_NO_PAD.encode([0xAB; 31]))?;
        let err = load_attestation_key(&entry_ref, &test_owner())
            .err()
            .ok_or("a 31-byte key must refuse")?;
        assert_eq!(err.code(), "approval.key_length_error");
        Ok(())
    }

    /// An attestation key equal to the profile's owner public key in the older
    /// form refuses after decoding.
    #[test]
    #[serial_test::serial]
    fn load_attestation_key_refuses_the_owner_public_key() {
        use base64::Engine as _;
        keyring_mock::install().unwrap();
        let owner_bytes = [0x2b_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(owner_bytes);
        let owner = KeyringEntryRef::default_owner_key("core-test");
        let attestation = KeyringEntryRef::new("stellar-agent-attestation-core-test", "default");
        for coordinate in [&owner, &attestation] {
            keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .unwrap()
                .set_password(&encoded)
                .unwrap();
        }
        let Err(err) = load_attestation_key(&attestation, &test_owner()) else {
            panic!("the load refuses");
        };
        assert_eq!(err.code(), "validation.key_matches_owner_public_key");
        assert!(err.to_string().contains("attestation_key_id"));
    }

    /// A G-strkey owner value at the attestation coordinate decodes to 42
    /// bytes and is refused by the length rule.
    #[test]
    #[serial_test::serial]
    fn load_attestation_key_refuses_a_g_strkey_owner_value() {
        keyring_mock::install().unwrap();
        let attestation = KeyringEntryRef::new("stellar-agent-attestation-core-strkey", "default");
        keyring_core::Entry::new(&attestation.service, &attestation.account)
            .unwrap()
            .set_password(&crate::profile::owner_key::encode_owner_public_key(
                &[0x2b; 32],
            ))
            .unwrap();
        let Err(err) = load_attestation_key(&attestation, &test_owner()) else {
            panic!("the load refuses");
        };
        assert!(
            err.to_string()
                .contains("attestation key must be 32 bytes, got 42"),
            "{err}"
        );
    }

    /// A profile whose `policy_owner_key_id.account` is not `default` still
    /// compares against the owner entry the engine reads,
    /// `default_owner_key(name)`.
    #[test]
    #[serial_test::serial]
    fn load_attestation_key_compares_the_engine_coordinate_for_a_non_default_account() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use base64::Engine as _;
        keyring_mock::install().unwrap();
        let mut profile = crate::profile::schema::Profile::builder_testnet_named(
            "core-owner-acct",
            "s",
            "a",
            "n",
            "a",
        )
        .build();
        profile.policy_owner_key_id =
            KeyringEntryRef::new("stellar-agent-owner-core-owner-acct", "operator");
        let owner =
            crate::profile::owner_key::OwnerKeyContext::for_profile("core-owner-acct", &profile);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x3c_u8; 32]);
        let engine_coordinate = KeyringEntryRef::default_owner_key("core-owner-acct");
        let attestation =
            KeyringEntryRef::new("stellar-agent-attestation-core-owner-acct", "default");
        for coordinate in [&engine_coordinate, &attestation] {
            keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .unwrap()
                .set_password(&encoded)
                .unwrap();
        }
        let Err(err) = load_attestation_key(&attestation, &owner) else {
            panic!("the load refuses");
        };
        assert_eq!(err.code(), "validation.key_matches_owner_public_key");
    }

    /// An attestation coordinate in another profile's owner namespace refuses
    /// before any keyring read: an error planted there is still pending.
    #[test]
    #[serial_test::serial]
    fn load_attestation_key_refuses_an_owner_coordinate_without_a_read() {
        keyring_mock::install().unwrap();
        let other_owner = KeyringEntryRef::new("stellar-agent-owner-B", "default");
        keyring_mock::inject_error(
            &other_owner.service,
            &other_owner.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("planted"))),
        )
        .unwrap();
        let Err(err) = load_attestation_key(&other_owner, &test_owner()) else {
            panic!("the load refuses");
        };
        assert_eq!(err.code(), "validation.key_matches_owner_public_key");
        let pending = keyring_core::Entry::new(&other_owner.service, &other_owner.account)
            .unwrap()
            .get_password()
            .unwrap_err();
        assert!(
            matches!(pending, keyring_core::Error::PlatformFailure(_)),
            "the planted error is still pending, so no read happened: {pending:?}"
        );
    }

    /// A non-interactive Windows session (the `ERROR_NO_SUCH_LOGON_SESSION`
    /// shape injected at the attestation-key coordinates) must surface as
    /// `auth.keyring_interactive_session_required`, not `auth.keyring_not_found`.
    #[test]
    #[serial_test::serial]
    fn load_attestation_key_surfaces_interactive_session_required() {
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-core-test-no-logon";
        keyring_mock::inject_no_logon_session(svc, "default").unwrap();
        let entry_ref = KeyringEntryRef::new(svc, "default");
        let Err(err) = load_attestation_key(&entry_ref, &test_owner()) else {
            panic!("the load refuses");
        };
        assert_eq!(err.code(), "auth.keyring_interactive_session_required");
    }

    /// A platform-store failure at the attestation-key coordinates must surface
    /// as `auth.keyring_platform_error`, not `auth.keyring_not_found`.
    #[test]
    #[serial_test::serial]
    fn load_attestation_key_surfaces_platform_error() {
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-core-test-platform-err";
        keyring_mock::inject_error(
            svc,
            "default",
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                "simulated platform failure",
            ))),
        )
        .unwrap();
        let entry_ref = KeyringEntryRef::new(svc, "default");
        let Err(err) = load_attestation_key(&entry_ref, &test_owner()) else {
            panic!("the load refuses");
        };
        assert_eq!(err.code(), "auth.keyring_platform_error");
    }

    #[test]
    #[serial_test::serial]
    fn load_and_validate_entry_success() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        let uid = entry.process_uid.clone();
        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let validated =
            load_and_validate_entry(&store, &nonce, &ApproverIdentity::OsUid(uid), &[]).unwrap();
        assert_eq!(validated.approval_nonce, nonce);
    }

    #[test]
    #[serial_test::serial]
    fn load_and_validate_entry_user_mismatch_fails() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let err = load_and_validate_entry(
            &store,
            &nonce,
            &ApproverIdentity::OsUid("different-uid".to_owned()),
            &[],
        )
        .unwrap_err();
        assert_eq!(err.code(), "approval.user_mismatch");
    }

    /// `load_and_validate_entry` refuses a `PasskeyCredential` whose
    /// credential ID is absent from `allowed_credentials`, even with a valid
    /// entry and verified witness.
    #[test]
    #[serial_test::serial]
    fn load_and_validate_entry_refuses_non_allowlisted_passkey_credential() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let identity = ApproverIdentity::from_verified_passkey_assertion(
            "attacker-controlled-cred-id",
            crate::approval::user_id::VerifiedPasskeyAssertion::new_for_test(&nonce),
        );
        let allowed = vec!["enrolled-operator-cred-id".to_owned()];
        let err = load_and_validate_entry(&store, &nonce, &identity, &allowed).unwrap_err();
        assert!(
            err.code() == "approval.user_mismatch",
            "unexpected error: {err}"
        );
    }

    /// `load_and_validate_entry` accepts a `PasskeyCredential` whose
    /// credential ID is present in `allowed_credentials` and whose witness is
    /// bound to the entry nonce.
    #[test]
    #[serial_test::serial]
    fn load_and_validate_entry_accepts_allowlisted_passkey_credential() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let identity = ApproverIdentity::from_verified_passkey_assertion(
            "enrolled-operator-cred-id",
            crate::approval::user_id::VerifiedPasskeyAssertion::new_for_test(&nonce),
        );
        let allowed = vec!["enrolled-operator-cred-id".to_owned()];
        let validated = load_and_validate_entry(&store, &nonce, &identity, &allowed).unwrap();
        assert_eq!(validated.approval_nonce, nonce);
    }

    /// `load_and_validate_entry` refuses an allowlisted `PasskeyCredential`
    /// whose witness is bound to a different entry nonce.
    #[test]
    #[serial_test::serial]
    fn load_and_validate_entry_refuses_witness_bound_to_different_entry() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let identity = ApproverIdentity::from_verified_passkey_assertion(
            "enrolled-operator-cred-id",
            // Bound to a different (well-formed but unrelated) nonce, not `nonce`.
            crate::approval::user_id::VerifiedPasskeyAssertion::new_for_test(
                "ZZZZZZZZZZZZZZZZZZZZZZ",
            ),
        );
        let allowed = vec!["enrolled-operator-cred-id".to_owned()];
        let err = load_and_validate_entry(&store, &nonce, &identity, &allowed).unwrap_err();
        assert!(
            err.code() == "approval.user_mismatch",
            "unexpected error: {err}"
        );
    }

    fn assert_cross_bindings_refused(
        key: &[u8; 32],
        entry: &PendingApproval,
        digest: &[u8; 32],
        blob: &[u8; 32],
    ) {
        let scope = entry.attestation_scope().unwrap();
        for binding in [
            crate::approval::AttestationBinding::new("b", "stellar:testnet"),
            crate::approval::AttestationBinding::new("a", "stellar:mainnet"),
        ] {
            assert!(!crate::approval::verify_attestation(
                key,
                &binding,
                &entry.approval_nonce,
                digest,
                &entry.process_uid,
                &scope,
                blob
            ));
        }
    }

    #[test]
    #[serial_test::serial]
    fn attest_and_persist_payment_records_hmac_and_returns_no_blob() {
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-core-test-payment";
        let raw_key = seed_key_32(svc, "default");

        let dir = TempDir::new().unwrap();
        let mut audit_writer = test_audit_writer(&dir);
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        let process_uid = entry.process_uid.clone();

        let envelope_sha256_hex = if let ApprovalKind::PaymentSimulated {
            envelope_sha256_hex,
            ..
        } = &entry.kind
        {
            envelope_sha256_hex.clone()
        } else {
            unreachable!("make_entry always produces PaymentSimulated")
        };

        store
            .insert(entry.clone(), timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let surfaced = attest_and_persist(
            &mut store,
            &entry,
            &raw_key,
            &fixtures::standard_binding("a"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_req, _key| Err("must not be called for PaymentSimulated".to_owned()),
        )
        .unwrap();
        assert_eq!(
            surfaced, None,
            "the agent sends no attestation of a payment"
        );

        let final_entry = store.get(&nonce).unwrap();

        let sha256_bytes = decode_sha256_hex(&envelope_sha256_hex).unwrap();
        let expected = compute_attestation_v4(
            &raw_key,
            &crate::approval::AttestationBinding::new("a", "stellar:testnet"),
            &nonce,
            &sha256_bytes,
            &process_uid,
            &final_entry.attested_lifetime(),
            &AttestedApprover::Local,
        );
        let persisted_bytes = final_entry.decoded_attestation_blob().unwrap();
        assert_eq!(persisted_bytes, expected);
        assert_cross_bindings_refused(&raw_key, final_entry, &sha256_bytes, &persisted_bytes);
    }

    #[test]
    #[serial_test::serial]
    fn attest_and_persist_rejected_tombstone_fails_closed() {
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-core-test-rejected";
        let raw_key = seed_key_32(svc, "default");

        let dir = TempDir::new().unwrap();
        let mut audit_writer = test_audit_writer(&dir);
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        let now_ms = timefmt::now_unix_ms().expect("clock");
        store.insert(entry, now_ms).unwrap();
        store.reject(&nonce, now_ms, 60_000).unwrap();

        let rejected_entry = store.get(&nonce).unwrap().clone();
        let err = attest_and_persist(
            &mut store,
            &rejected_entry,
            &raw_key,
            &fixtures::standard_binding("default"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_req, _key| Err("must not be called".to_owned()),
        )
        .unwrap_err();
        assert_eq!(err.code(), "approval.rejected", "unexpected error: {err}");
    }

    fn toolset_gate_entry() -> PendingApproval {
        PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "a".repeat(32),
            "1.0.0".to_owned(),
            "d".repeat(64),
            "sign-payment".to_owned(),
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
            "XLM".to_owned(),
            0,
            1_000_000,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    fn mpp_entry(profile: &str) -> PendingApproval {
        let mut entry = fixtures::mpp_pending();
        entry.expires_at_unix_ms = entry.created_at_unix_ms + DEFAULT_TTL_MS;
        if let ApprovalKind::MppChargeSimulated {
            profile: stored_profile,
            ..
        } = &mut entry.kind
        {
            profile.clone_into(stored_profile);
        }
        fixtures::bind_mpp_entry(entry)
    }

    #[test]
    #[serial_test::serial]
    fn attest_and_persist_toolset_gate_invokes_closure_and_consumes_entry() {
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-core-test-toolset";
        let raw_key = seed_key_32(svc, "default");

        let dir = TempDir::new().unwrap();
        let mut audit_writer = test_audit_writer(&dir);
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = toolset_gate_entry();
        let nonce = entry.approval_nonce.clone();
        let now_ms = timefmt::now_unix_ms().expect("clock");
        store.insert(entry.clone(), now_ms).unwrap();

        let surfaced = attest_and_persist(
            &mut store,
            &entry,
            &raw_key,
            &fixtures::standard_binding("default"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |req, _key| {
                assert_eq!(req.toolset_name, "my-toolset");
                assert_eq!(req.install_id, "a".repeat(32));
                assert_eq!(req.package_version, "1.0.0");
                assert_eq!(req.package_shasum, "d".repeat(64));
                assert_eq!(req.capability, "sign-payment");
                Ok(())
            },
        );
        assert!(
            surfaced.unwrap().is_none(),
            "ToolsetFirstInvokeGate surfaces no attestation"
        );
        assert!(
            store.get(&nonce).is_none(),
            "ToolsetFirstInvokeGate entry must be consumed after grant persist"
        );
    }

    #[test]
    #[serial_test::serial]
    fn attest_and_persist_toolset_gate_closure_failure_propagates_and_keeps_entry() {
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-core-test-toolset-fail";
        let raw_key = seed_key_32(svc, "default");

        let dir = TempDir::new().unwrap();
        let mut audit_writer = test_audit_writer(&dir);
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = toolset_gate_entry();
        let nonce = entry.approval_nonce.clone();
        let now_ms = timefmt::now_unix_ms().expect("clock");
        store.insert(entry.clone(), now_ms).unwrap();

        let err = attest_and_persist(
            &mut store,
            &entry,
            &raw_key,
            &fixtures::standard_binding("default"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_req, _key| Err("grant store unavailable".to_owned()),
        )
        .unwrap_err();
        assert_eq!(err.code(), "approval.grant_persist");
        assert!(
            store.get(&nonce).is_some(),
            "entry must survive a failed grant persist"
        );
    }

    fn make_rule_proposal_entry(ttl_ms: u64) -> PendingApproval {
        use crate::approval::rule_proposal::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
        };

        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        PendingApproval::new_rule_proposal_pending(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            "stellar:testnet".to_owned(),
            definition,
            "CallContract rule \"spend-daily\"".to_owned(),
            process_uid_for_attestation().expect("UID available on test host"),
            ttl_ms,
        )
        .unwrap()
    }

    fn assert_rule_edit_refused(edit: impl FnOnce(&mut ApprovalKind)) {
        let dir = TempDir::new().unwrap();
        let mut audit = test_audit_writer(&dir);
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let mut entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        edit(&mut entry.kind);
        store
            .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
            .unwrap();
        let error = attest_and_persist(
            &mut store,
            &entry,
            &[0x55; 32],
            &fixtures::standard_binding("default"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_req, _key| Err("rule approval does not create a grant".to_owned()),
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.entry_inconsistent");
        assert!(consent_rows(&dir).is_empty());
        assert!(
            store
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_none()
        );
    }

    #[test]
    fn attest_refuses_a_rule_entry_whose_definition_was_replaced() {
        assert_rule_edit_refused(|kind| {
            if let ApprovalKind::RuleProposalSimulated { definition, .. } = kind {
                definition.name = "replacement-rule".to_owned();
            }
        });
    }

    #[test]
    fn attest_refuses_a_rule_entry_with_an_edited_summary_line() {
        assert_rule_edit_refused(|kind| {
            if let ApprovalKind::RuleProposalSimulated { summary_line, .. } = kind {
                summary_line.push('x');
            }
        });
    }

    #[test]
    fn attest_refuses_a_rule_entry_with_an_edited_redacted_account() {
        assert_rule_edit_refused(|kind| {
            if let ApprovalKind::RuleProposalSimulated {
                smart_account_redacted,
                ..
            } = kind
            {
                smart_account_redacted.push('x');
            }
        });
    }

    #[test]
    #[serial_test::serial]
    fn attest_and_persist_rule_proposal_records_hmac_and_surfaces_blob() {
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-core-test-rule-proposal";
        let raw_key = seed_key_32(svc, "default");

        let dir = TempDir::new().unwrap();
        let mut audit_writer = test_audit_writer(&dir);
        let path = dir.path().join("default.toml");
        let mut store = PendingApprovalStore::open(path).unwrap();
        let entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        let process_uid = entry.process_uid.clone();

        let proposal_sha256 = if let ApprovalKind::RuleProposalSimulated {
            proposal_sha256, ..
        } = &entry.kind
        {
            *proposal_sha256
        } else {
            unreachable!("make_rule_proposal_entry always produces RuleProposalSimulated")
        };

        store
            .insert(entry.clone(), timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let surfaced = attest_and_persist(
            &mut store,
            &entry,
            &raw_key,
            &fixtures::standard_binding("a"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_req, _key| Err("must not be called for RuleProposalSimulated".to_owned()),
        )
        .unwrap();
        let surfaced_blob =
            surfaced.expect("RuleProposalSimulated must surface its attestation blob");

        let final_entry = store.get(&nonce).unwrap();
        let blob_b64 = final_entry.attestation_blob_b64.as_ref().unwrap();
        assert_eq!(surfaced_blob, *blob_b64);

        let expected = compute_attestation_v4(
            &raw_key,
            &crate::approval::AttestationBinding::new("a", "stellar:testnet"),
            &nonce,
            &proposal_sha256,
            &process_uid,
            &final_entry.attested_lifetime(),
            &AttestedApprover::Local,
        );
        let persisted_bytes: [u8; 32] = URL_SAFE_NO_PAD
            .decode(blob_b64)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(persisted_bytes, expected);
        assert_cross_bindings_refused(&raw_key, final_entry, &proposal_sha256, &persisted_bytes);
    }

    #[test]
    fn contract_attestation_binds_active_chain() {
        use crate::profile::caip2::Caip2;
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            let dir = TempDir::new().unwrap();
            let mut audit_writer = test_audit_writer(&dir);
            let path = dir.path().join("contract.toml");
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = crate::approval::fixtures::sac_payment_pending(
                chain,
                crate::approval::IntentAsset::Native,
            );
            store
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            let before = std::fs::read(&path).unwrap();
            let result = attest_and_persist(
                &mut store,
                &entry,
                &[0x42; 32],
                &fixtures::standard_binding("contract"),
                Surface::Cli,
                ConsentAudit::Writer(&mut audit_writer),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |_, _| Ok(()),
            );
            if chain == Caip2::Mainnet {
                assert_eq!(
                    result.unwrap_err().code(),
                    "approval.binding_mismatch",
                    "active attestation chain"
                );
                assert_eq!(
                    std::fs::read(&path).unwrap(),
                    before,
                    "refusal writes nothing"
                );
            } else {
                result.unwrap();
                assert!(
                    store
                        .get(&entry.approval_nonce)
                        .unwrap()
                        .attestation_blob_b64
                        .is_some(),
                    "matching chain attests"
                );
            }
        }
    }

    #[test]
    fn attest_rule_refuses_stored_chain_mismatch() {
        let dir = TempDir::new().unwrap();
        let mut audit_writer = test_audit_writer(&dir);
        let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
        let mut entry = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let ApprovalKind::RuleProposalSimulated { chain_id, .. } = &mut entry.kind else {
            unreachable!()
        };
        "stellar:mainnet".clone_into(chain_id);
        store
            .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
            .unwrap();
        let error = attest_and_persist(
            &mut store,
            &entry,
            &[0x42; 32],
            &fixtures::standard_binding("a"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.binding_mismatch");
        assert!(
            store
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_none()
        );
    }

    #[test]
    fn attest_mpp_refuses_stored_profile_and_chain_mismatch() {
        for mismatch_profile in [true, false] {
            let dir = TempDir::new().unwrap();
            let mut audit_writer = test_audit_writer(&dir);
            let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
            let now = timefmt::now_unix_ms().unwrap();
            let mut entry = mpp_entry(if mismatch_profile { "other" } else { "a" });
            store.insert(entry.clone(), now).unwrap();
            if !mismatch_profile
                && let ApprovalKind::MppChargeSimulated { chain_id, .. } = &mut entry.kind
            {
                *chain_id = "stellar:mainnet".to_owned();
            }
            let error = attest_and_persist(
                &mut store,
                &entry,
                &[0x42; 32],
                &fixtures::standard_binding("a"),
                Surface::Cli,
                ConsentAudit::Writer(&mut audit_writer),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |_, _| Ok(()),
            )
            .unwrap_err();
            assert_eq!(error.code(), "approval.binding_mismatch");
            assert!(
                store
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .attestation_blob_b64
                    .is_none()
            );
        }
    }

    // ── The consent row before the persist, per kind ─────────────────────────

    const BINDING_PROFILE: &str = "a";

    fn binding() -> crate::approval::AttestationBinding<'static> {
        fixtures::standard_binding(BINDING_PROFILE)
    }

    /// One pending entry of every attestable kind, labelled.
    fn every_attestable_kind() -> Vec<(&'static str, PendingApproval)> {
        let uid = process_uid_for_attestation().unwrap();
        vec![
            ("PaymentSimulated", make_entry(DEFAULT_TTL_MS)),
            ("X402Payment", x402_entry(None)),
            ("TrustlineSimulated", trustline_entry()),
            (
                "ClaimSimulated",
                fixtures::claim_pending(
                    SOURCE,
                    [0x0a; 32],
                    Some(("XLM", 500)),
                    100,
                    1,
                    uid.clone(),
                    DEFAULT_TTL_MS,
                ),
            ),
            ("ToolsetFirstInvokeGate", toolset_gate_entry()),
            (
                "TrustlineClawbackOptIn",
                PendingApproval::new_trustline_clawback_opt_in_pending(
                    "stellar:testnet".to_owned(),
                    "USDC".to_owned(),
                    "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
                    uid,
                    DEFAULT_TTL_MS,
                )
                .unwrap(),
            ),
            (
                "RuleProposalSimulated",
                make_rule_proposal_entry(DEFAULT_TTL_MS),
            ),
            ("MppChargeSimulated", mpp_entry(BINDING_PROFILE)),
        ]
    }

    fn standard_kind_transaction(kind: &str) {
        let (_, entry) = every_attestable_kind()
            .into_iter()
            .find(|(name, _)| *name == kind)
            .unwrap();
        let (subject, digest, tool) = match &entry.kind {
            ApprovalKind::PaymentSimulated {
                envelope_sha256_hex,
                ..
            }
            | ApprovalKind::TrustlineSimulated {
                envelope_sha256_hex,
                ..
            }
            | ApprovalKind::ClaimSimulated {
                envelope_sha256_hex,
                ..
            } => (
                decode_sha256_hex(envelope_sha256_hex).unwrap(),
                Some(envelope_sha256_hex.clone()),
                match kind {
                    "PaymentSimulated" => "stellar_pay_commit",
                    "TrustlineSimulated" => "stellar_trustline_commit",
                    _ => "stellar_claim_commit",
                },
            ),
            ApprovalKind::X402Payment { .. } => {
                let subject = x402_stored_subject(&entry).unwrap();
                (
                    subject,
                    Some(crate::hex::encode(&subject)),
                    "stellar_x402_create_payment",
                )
            }
            ApprovalKind::TrustlineClawbackOptIn {
                network,
                code,
                issuer,
            } => (
                compute_trustline_clawback_opt_in_digest(network, code, issuer),
                None,
                "stellar_trustline_commit",
            ),
            ApprovalKind::RuleProposalSimulated {
                proposal_sha256, ..
            } => (
                *proposal_sha256,
                Some(crate::hex::encode(proposal_sha256)),
                "stellar_rule_create_commit",
            ),
            ApprovalKind::MppChargeSimulated {
                authorization_fingerprint,
                prepared_artifact_hash,
                ..
            } => (
                crate::approval::mpp::approval_subject(
                    authorization_fingerprint,
                    prepared_artifact_hash,
                ),
                Some(crate::hex::encode(prepared_artifact_hash)),
                "stellar_mpp_charge_commit",
            ),
            _ => panic!("HMAC kind"),
        };
        for remote in [false, true] {
            for strict in [false, true] {
                let dir = TempDir::new().unwrap();
                let path = dir.path().join("pending.toml");
                let mut store = PendingApprovalStore::open(path.clone()).unwrap();
                store
                    .insert(entry.clone(), entry.created_at_unix_ms)
                    .unwrap();
                let mut writer = test_audit_writer(&dir);
                let approver = if remote {
                    AttestedApprover::Remote {
                        credential_id_b64url: "AQID".to_owned(),
                    }
                } else {
                    AttestedApprover::Local
                };
                let surface = if remote {
                    Surface::ServeRemote
                } else {
                    Surface::Cli
                };
                let (blob, row) = if strict {
                    attest_and_persist_with_row(
                        &mut store,
                        &entry,
                        &[42; 32],
                        &binding(),
                        surface,
                        ConsentAudit::Writer(&mut writer),
                        ConsentAuthorization::Standard(&approver),
                        |_, _| panic!("HMAC kind"),
                    )
                    .unwrap()
                } else {
                    (
                        attest_and_persist(
                            &mut store,
                            &entry,
                            &[42; 32],
                            &binding(),
                            surface,
                            ConsentAudit::Writer(&mut writer),
                            ConsentAuthorization::Standard(&approver),
                            |_, _| panic!("HMAC kind"),
                        )
                        .unwrap(),
                        None,
                    )
                };
                drop(store);
                let reopened = PendingApprovalStore::open(path).unwrap();
                let stored = reopened.get(&entry.approval_nonce).unwrap();
                let expected = URL_SAFE_NO_PAD.encode(compute_attestation_v4(
                    &[42; 32],
                    &binding(),
                    &entry.approval_nonce,
                    &subject,
                    &entry.process_uid,
                    &entry.attested_lifetime(),
                    &approver,
                ));
                assert_eq!(
                    stored.attestation_blob_b64.as_deref(),
                    Some(expected.as_str())
                );
                assert_eq!(stored.attestation_version, 4);
                assert_eq!(stored.attested_approver.as_ref(), Some(&approver));
                assert!(stored.mainnet_presence.is_none());
                assert!(stored.consent_publication.is_none());
                assert_eq!(
                    blob,
                    (kind == "RuleProposalSimulated").then_some(expected),
                    "{kind}: the agent sends only the attestation of a rule proposal"
                );
                assert!(row.is_none());
                let log = std::fs::read_to_string(dir.path().join("audit/audit.jsonl")).unwrap();
                let rows: Vec<serde_json::Value> = decode_audit_rows(&log)
                    .into_iter()
                    .filter(|row| row["tool"] == "approval.attested")
                    .collect();
                assert_eq!(rows.len(), 1);
                assert_eq!(
                    rows[0]["kind"],
                    if remote {
                        "approval_attested_remote"
                    } else {
                        "approval_attested"
                    }
                );
                assert_eq!(rows[0]["approval_kind"], kind);
                assert_eq!(rows[0]["gated_tool"], tool);
                assert_eq!(
                    rows[0]["operator_credential_id_redacted"],
                    if remote {
                        serde_json::Value::String(crate::hex::encode(
                            &crate::approval::envelope_sha256(b"AQID")[..4],
                        ))
                    } else {
                        serde_json::Value::Null
                    }
                );
                assert_eq!(
                    rows[0]["envelope_sha256_hex"],
                    serde_json::to_value(&digest).unwrap()
                );
            }
        }
    }

    macro_rules! standard_kind_tests {
        ($($name:ident => $kind:literal),+ $(,)?) => {$(
            #[test]
            fn $name() { standard_kind_transaction($kind); }
        )+};
    }

    standard_kind_tests! {
        standard_payment_bytes_and_row => "PaymentSimulated",
        standard_claim_bytes_and_row => "ClaimSimulated",
        standard_trustline_bytes_and_row => "TrustlineSimulated",
        standard_x402_bytes_and_row => "X402Payment",
        standard_clawback_bytes_and_row => "TrustlineClawbackOptIn",
        standard_rule_bytes_and_row => "RuleProposalSimulated",
        standard_mpp_bytes_and_row => "MppChargeSimulated",
    }

    #[test]
    #[serial_test::serial]
    fn protected_consent_preserves_v5_blob_and_seal_policy() {
        use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
        use crate::approval::witness::ApprovedKind;
        use crate::audit_log::{KeyedAuditAccess, tip_anchor::InMemoryTipAnchorStore};
        let fixture = ProtectedConsentFixture::new("protected-bytes");
        let policy = fixture.current_policy();
        let mut entries: Vec<_> = [
            ApprovedKind::Payment,
            ApprovedKind::Claim,
            ApprovedKind::Trustline,
            ApprovedKind::X402Payment,
        ]
        .into_iter()
        .map(|kind| fixture.entry(kind, DEFAULT_TTL_MS))
        .collect();
        entries.push(
            PendingApproval::new_trustline_clawback_opt_in_pending(
                MAINNET_CHAIN_ID.to_owned(),
                "USD".to_owned(),
                USDC_ISSUER.to_owned(),
                process_uid_for_attestation().unwrap(),
                DEFAULT_TTL_MS,
            )
            .unwrap(),
        );
        for entry in entries {
            for strict in [false, true] {
                for queued in [false, true] {
                    let dir = TempDir::new().unwrap();
                    let path = dir.path().join("pending.toml");
                    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
                    store
                        .insert(entry.clone(), entry.created_at_unix_ms)
                        .unwrap();
                    let anchor = std::sync::Arc::new(InMemoryTipAnchorStore::new());
                    let log = dir.path().join("audit.jsonl");
                    let mut writer = AuditWriter::open(
                        log.clone(),
                        Some(KeyedAuditAccess::new(
                            Zeroizing::new(ATTESTATION_KEY),
                            anchor.clone(),
                        )),
                    )
                    .unwrap();
                    let outbox =
                        AuditOutbox::for_log_keyed(&log, anchor, Zeroizing::new(ATTESTATION_KEY));
                    let sink = if queued {
                        ConsentAudit::Outbox(&outbox)
                    } else {
                        ConsentAudit::Writer(&mut writer)
                    };
                    let auth = ConsentAuthorization::Presence {
                        presence: fixture.presence(&entry, &policy),
                        policy: &policy,
                    };
                    let (surfaced, row) = if strict {
                        attest_and_persist_with_row(
                            &mut store,
                            &entry,
                            &ATTESTATION_KEY,
                            &fixture.binding(),
                            Surface::Cli,
                            sink,
                            auth,
                            |_, _| panic!("no grant"),
                        )
                        .unwrap()
                    } else {
                        (
                            attest_and_persist(
                                &mut store,
                                &entry,
                                &ATTESTATION_KEY,
                                &fixture.binding(),
                                Surface::Cli,
                                sink,
                                auth,
                                |_, _| panic!("no grant"),
                            )
                            .unwrap(),
                            None,
                        )
                    };
                    drop(store);
                    let reopened = PendingApprovalStore::open(path).unwrap();
                    let stored = reopened.get(&entry.approval_nonce).unwrap();
                    let subject =
                        super::super::presence_consent_subject(&entry, &fixture.binding()).unwrap();
                    let expected = compute_attestation_v5(
                        &ATTESTATION_KEY,
                        &fixture.binding(),
                        &entry.approval_nonce,
                        &subject,
                        &entry.process_uid,
                        &entry.attested_lifetime(),
                        stored.attested_approver.as_ref().unwrap(),
                        stored.mainnet_presence.as_ref().unwrap(),
                    );
                    assert_eq!(
                        stored.attestation_blob_b64.as_deref(),
                        Some(URL_SAFE_NO_PAD.encode(expected).as_str())
                    );
                    assert_eq!(stored.attestation_version, 5);
                    let clawback =
                        matches!(entry.kind, ApprovalKind::TrustlineClawbackOptIn { .. });
                    assert_eq!(surfaced, None);
                    assert_eq!(row.is_some(), strict && queued);
                    assert_eq!(stored.consent_publication.is_some(), strict && !clawback);
                    if strict && !clawback {
                        let publication = super::super::verify_consent_publication(
                            stored,
                            &ATTESTATION_KEY,
                            &fixture.binding(),
                        )
                        .unwrap();
                        assert_eq!(publication.outbox_row(), row.as_ref());
                        assert_eq!(publication.is_direct_anchored(), !queued);
                    }
                }
            }
        }
    }

    fn protected_row_clock_case(case: &str) {
        use crate::approval::presence::{issue_presence, verify_presence};
        use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let fixture = ProtectedConsentFixture::new("row-clock");
        let policy = fixture.current_policy();
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let issued = entry.created_at_unix_ms + 1;
        let instant = std::time::Instant::now();
        let pending = issue_presence(
            &entry,
            &fixture.binding(),
            &policy,
            &ProtectedConsentFixture::origin(),
            issued,
            instant,
        )
        .unwrap();
        let assertion = ProtectedConsentFixture::sign(
            &stellar_agent_test_support::webauthn::fixture_authenticator(),
            &pending,
        );
        let presence = verify_presence(
            pending,
            ProtectedConsentFixture::input(&assertion),
            issued,
            instant,
        )
        .unwrap();
        let expires = issued + crate::approval::presence::PRESENCE_CHALLENGE_TTL_MS;
        let row_time = match case {
            "before" => issued - 1,
            "start" => issued,
            "last" => expires - 1,
            "end" => expires,
            "monotonic" => issued,
            _ => panic!("clock case"),
        };
        if case == "monotonic" {
            consent_test_seam::advance_clock(
                &entry.approval_nonce,
                instant + std::time::Duration::from_millis(expires - issued),
            );
        }
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store.insert(entry.clone(), issued).unwrap();
        let before = std::fs::read(fixture.store_path()).unwrap();
        let mut writer = fixture.audit_writer();
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        let _clock = timefmt::test_clock::install(Arc::new(timefmt::MockClock::new(move || {
            Ok(if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                issued
            } else {
                row_time
            })
        })));
        let result = attest_and_persist_with_row(
            &mut store,
            &entry,
            &ATTESTATION_KEY,
            &fixture.binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Presence {
                presence,
                policy: &policy,
            },
            |_, _| panic!("value consent"),
        );
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2,
            "preparation and pre-row clocks"
        );
        if matches!(case, "start" | "last") {
            result.unwrap();
            assert!(
                store
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .consent_publication
                    .is_some()
            );
        } else {
            assert_eq!(result.unwrap_err().code(), "approval.presence_expired");
            drop(store);
            assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
            let rows = std::fs::read_to_string(fixture.audit_path()).unwrap();
            assert!(!rows.contains("approval_attested"));
        }
    }

    macro_rules! protected_row_clock_tests {
        ($($name:ident => $case:literal),+ $(,)?) => {$(
            #[test]
            #[serial_test::serial]
            fn $name() { protected_row_clock_case($case); }
        )+};
    }

    protected_row_clock_tests! {
        protected_row_refuses_before_issue => "before",
        protected_row_accepts_issue_equality => "start",
        protected_row_accepts_before_expiry => "last",
        protected_row_refuses_expiry_equality => "end",
        protected_row_refuses_monotonic_equality => "monotonic",
    }

    #[test]
    fn standard_transaction_keeps_its_captured_clock() {
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };
        let entry = make_entry(DEFAULT_TTL_MS);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pending.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let now = Arc::new(AtomicU64::new(entry.created_at_unix_ms));
        let clock = now.clone();
        let _clock = timefmt::test_clock::install(Arc::new(timefmt::MockClock::new(move || {
            Ok(clock.load(Ordering::SeqCst))
        })));
        let expires = entry.expires_at_unix_ms;
        consent_test_seam::on_written(&path, move || now.store(expires, Ordering::SeqCst));
        let mut writer = test_audit_writer(&dir);
        let (blob, row) = attest_and_persist_with_row(
            &mut store,
            &entry,
            &[42; 32],
            &binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| panic!("value consent"),
        )
        .unwrap();
        assert!(blob.is_none());
        assert!(row.is_none());
        drop(store);
        let reopened = PendingApprovalStore::open(path).unwrap();
        assert!(
            reopened
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_some()
        );
        assert_eq!(consent_rows(&dir).len(), 1);
    }

    #[test]
    fn standard_transaction_crashes_leave_whole_images() {
        use super::super::store::persist_test_seam::{self, Step};
        for (kind, entry) in every_attestable_kind() {
            if matches!(entry.kind, ApprovalKind::ToolsetFirstInvokeGate { .. }) {
                continue;
            }
            for step in [
                None,
                Some(Step::TemporarySynced),
                Some(Step::Renamed),
                Some(Step::FileSynced),
            ] {
                let dir = TempDir::new().unwrap();
                let path = dir.path().join("pending.toml");
                let mut store = PendingApprovalStore::open(path.clone()).unwrap();
                store
                    .insert(entry.clone(), entry.created_at_unix_ms)
                    .unwrap();
                let before = std::fs::read(&path).unwrap();
                let stop = || panic!("interrupted at persistence boundary");
                if let Some(step) = step {
                    persist_test_seam::on_step(&path, step, stop);
                } else {
                    consent_test_seam::on_written(&path, stop);
                }
                let mut writer = test_audit_writer(&dir);
                let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    attest_and_persist(
                        &mut store,
                        &entry,
                        &[42; 32],
                        &binding(),
                        Surface::Cli,
                        ConsentAudit::Writer(&mut writer),
                        ConsentAuthorization::Standard(&AttestedApprover::Local),
                        |_, _| panic!("no grant"),
                    )
                }));
                let interruption =
                    attempt.expect_err("the common transaction reaches the boundary");
                assert_eq!(
                    interruption.downcast_ref::<&str>(),
                    Some(&"interrupted at persistence boundary"),
                    "{kind}, {step:?}"
                );
                drop(store);
                let reopened = PendingApprovalStore::open(path.clone()).unwrap();
                let stored = reopened.get(&entry.approval_nonce).unwrap();
                let replaced = matches!(step, Some(Step::Renamed | Step::FileSynced));
                assert_eq!(
                    stored.attestation_blob_b64.is_some(),
                    replaced,
                    "{kind}, {step:?}"
                );
                assert_eq!(stored.attested_approver.is_some(), replaced);
                assert!(stored.mainnet_presence.is_none());
                assert!(stored.consent_publication.is_none());
                assert_eq!(consent_rows(&dir).len(), 1);
                if !replaced {
                    assert_eq!(std::fs::read(path).unwrap(), before);
                }
            }
        }
    }

    /// A strict standard consent returns the reference of a row it queued in a
    /// keyed outbox and none for any other sink, and writes its one row. A
    /// prepared sink writes as the sink it came from.
    #[test]
    fn the_attester_returns_the_queued_reference() {
        for (kind, entry) in every_attestable_kind() {
            for (keyed, prepared) in [(false, false), (true, false), (false, true), (true, true)] {
                let dir = TempDir::new().unwrap();
                let mut store =
                    PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
                store
                    .insert(entry.clone(), entry.created_at_unix_ms)
                    .unwrap();
                let outbox = outbox_with_key(
                    &dir.path().join("audit").join("audit.jsonl"),
                    0,
                    keyed.then_some([0x42; 32]),
                );
                let sink = ConsentAudit::Outbox(&outbox);
                let sink = if prepared {
                    ConsentAudit::Prepared(sink.prepare().unwrap())
                } else {
                    sink
                };
                let (surfaced, reference) = attest_and_persist_with_row(
                    &mut store,
                    &entry,
                    &[0x42; 32],
                    &binding(),
                    Surface::Cli,
                    sink,
                    ConsentAuthorization::Standard(&AttestedApprover::Local),
                    |_, _| Ok(()),
                )
                .unwrap();
                assert_eq!(reference.is_some(), keyed, "{kind}");
                let queued = std::fs::read_to_string(outbox.path()).unwrap();
                assert_eq!(queued.lines().count(), 1, "{kind}");
                if let Some(reference) = reference {
                    let bytes = std::fs::read(outbox.path()).unwrap();
                    let digest = crate::audit_log::outbox::test_seam::delivered_row_digest(
                        bytes.strip_suffix(b"\n").unwrap(),
                    )
                    .unwrap();
                    assert_eq!(digest, (1, *reference.digest()), "{kind}");
                    assert_eq!((reference.generation(), reference.sequence()), (0, 1));
                }
                let expected = matches!(entry.kind, ApprovalKind::RuleProposalSimulated { .. });
                assert_eq!(surfaced.is_some(), expected, "{kind}");
            }
            for prepared in [false, true] {
                let dir = TempDir::new().unwrap();
                let mut store =
                    PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
                store
                    .insert(entry.clone(), entry.created_at_unix_ms)
                    .unwrap();
                let mut writer = test_audit_writer(&dir);
                let sink = ConsentAudit::Writer(&mut writer);
                let sink = if prepared {
                    ConsentAudit::Prepared(sink.prepare().unwrap())
                } else {
                    sink
                };
                let (_, reference) = attest_and_persist_with_row(
                    &mut store,
                    &entry,
                    &[0x42; 32],
                    &binding(),
                    Surface::Cli,
                    sink,
                    ConsentAuthorization::Standard(&AttestedApprover::Local),
                    |_, _| Ok(()),
                )
                .unwrap();
                assert_eq!(reference, None, "{kind}");
                assert_eq!(consent_rows(&dir).len(), 1, "{kind}");
            }
        }
    }

    #[test]
    fn the_compatibility_wrappers_keep_their_results() {
        for (kind, entry) in every_attestable_kind() {
            let mut results = Vec::new();
            for wrapper in [false, true] {
                let dir = TempDir::new().unwrap();
                let mut store =
                    PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
                store
                    .insert(entry.clone(), entry.created_at_unix_ms)
                    .unwrap();
                let mut writer = test_audit_writer(&dir);
                let result = if wrapper {
                    attest_and_persist(
                        &mut store,
                        &entry,
                        &[0x42; 32],
                        &binding(),
                        Surface::Cli,
                        ConsentAudit::Writer(&mut writer),
                        ConsentAuthorization::Standard(&AttestedApprover::Local),
                        |_, _| Ok(()),
                    )
                    .unwrap()
                } else {
                    attest_and_persist_with_row(
                        &mut store,
                        &entry,
                        &[0x42; 32],
                        &binding(),
                        Surface::Cli,
                        ConsentAudit::Writer(&mut writer),
                        ConsentAuthorization::Standard(&AttestedApprover::Local),
                        |_, _| Ok(()),
                    )
                    .unwrap()
                    .0
                };
                results.push(result);
            }
            assert_eq!(results[0], results[1], "{kind}");
        }

        for direct in [false, true] {
            for wrapper in [false, true] {
                let (_, entry) = every_attestable_kind().into_iter().next().unwrap();
                let dir = TempDir::new().unwrap();
                let store_path = dir.path().join("pending.toml");
                let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
                store
                    .insert(entry.clone(), entry.created_at_unix_ms)
                    .unwrap();
                let before = std::fs::read(&store_path).unwrap();
                let outbox = outbox_with_key(
                    &dir.path().join("queued").join("audit.jsonl"),
                    crate::audit_log::outbox::MAX_OUTBOX_ROWS,
                    Some([0x42; 32]),
                );
                let mut writer = test_audit_writer(&dir);
                writer.set_fail_after_entry_before_sidecar(true);
                let audit = if direct {
                    ConsentAudit::Writer(&mut writer)
                } else {
                    ConsentAudit::Outbox(&outbox)
                };
                let result = if wrapper {
                    attest_and_persist(
                        &mut store,
                        &entry,
                        &[0x42; 32],
                        &binding(),
                        Surface::Cli,
                        audit,
                        ConsentAuthorization::Standard(&AttestedApprover::Local),
                        |_, _| panic!("no grant"),
                    )
                } else {
                    attest_and_persist_with_row(
                        &mut store,
                        &entry,
                        &[0x42; 32],
                        &binding(),
                        Surface::Cli,
                        audit,
                        ConsentAuthorization::Standard(&AttestedApprover::Local),
                        |_, _| panic!("no grant"),
                    )
                    .map(|(blob, _)| blob)
                };
                let error = result.unwrap_err();
                if direct {
                    assert_eq!(error.code(), "audit.chain_key_unavailable");
                } else {
                    assert_eq!(error.code(), "audit.outbox_full");
                }
                assert_eq!(std::fs::read(&store_path).unwrap(), before);
            }
        }
    }

    /// Whether the store at `path`, read back from disk, still holds `nonce`
    /// as an unattested pending entry.
    fn still_pending(path: &std::path::Path, nonce: &str) -> bool {
        let store = PendingApprovalStore::open(path.to_path_buf()).unwrap();
        store
            .get(nonce)
            .is_some_and(|entry| entry.attestation_blob_b64.is_none())
    }

    fn decode_audit_rows(log: &str) -> Vec<serde_json::Value> {
        log.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect()
    }

    fn consent_rows(dir: &TempDir) -> Vec<serde_json::Value> {
        let log = std::fs::read_to_string(dir.path().join("audit").join("audit.jsonl"))
            .unwrap_or_default();
        decode_audit_rows(&log)
            .into_iter()
            .filter(|row| row["kind"] == "approval_attested")
            .collect()
    }

    #[test]
    fn a_refusing_writer_sink_persists_nothing_for_any_kind() {
        for (kind, entry) in every_attestable_kind() {
            let dir = TempDir::new().unwrap();
            let store_path = dir.path().join("a.toml");
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            let nonce = entry.approval_nonce.clone();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let mut writer = test_audit_writer(&dir);
            writer.refuse_appends_for_test(0, usize::MAX);
            let mut grant_persisted = false;
            let err = attest_and_persist(
                &mut store,
                &entry,
                &[0x42; 32],
                &binding(),
                Surface::Cli,
                ConsentAudit::Writer(&mut writer),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |_, _| {
                    grant_persisted = true;
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(err.code(), "audit.chain_key_unavailable", "{kind}: {err}");
            assert!(err.to_string().contains("audit.io_error"), "{kind}: {err}");
            drop(store);
            assert!(
                still_pending(&store_path, &nonce),
                "{kind}: nothing persisted"
            );
            assert!(!grant_persisted, "{kind}: no grant persisted");
            assert!(consent_rows(&dir).is_empty(), "{kind}");
        }
    }

    #[test]
    fn a_failing_outbox_sink_persists_nothing_for_any_kind() {
        for (kind, entry) in every_attestable_kind() {
            let dir = TempDir::new().unwrap();
            let store_path = dir.path().join("a.toml");
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            let nonce = entry.approval_nonce.clone();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let outbox = AuditOutbox::for_log(
                &dir.path().join("audit").join("audit.jsonl"),
                std::sync::Arc::new(crate::audit_log::tip_anchor::InMemoryTipAnchorStore::new()),
            );
            crate::audit_log::outbox::test_seam::arm_partial_write(outbox.path(), 9);
            let mut grant_persisted = false;
            let result = attest_and_persist(
                &mut store,
                &entry,
                &[0x42; 32],
                &binding(),
                Surface::Cli,
                ConsentAudit::Outbox(&outbox),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |_, _| {
                    grant_persisted = true;
                    Ok(())
                },
            );
            crate::audit_log::outbox::test_seam::disarm(outbox.path());
            let err = result.unwrap_err();
            assert_eq!(err.code(), "audit.chain_key_unavailable", "{kind}: {err}");
            drop(store);
            assert!(
                still_pending(&store_path, &nonce),
                "{kind}: nothing persisted"
            );
            assert!(!grant_persisted, "{kind}: no grant persisted");
            assert_eq!(
                std::fs::read(outbox.path()).unwrap_or_default(),
                Vec::<u8>::new(),
                "{kind}: the refused append leaves no line"
            );
        }
    }

    /// An outbox for the log at `log`, with its carriers enrolled and `rows`
    /// consent rows queued.
    fn outbox_with_rows(log: &std::path::Path, rows: usize) -> AuditOutbox {
        outbox_with_key(log, rows, None)
    }

    fn outbox_with_key(log: &std::path::Path, rows: usize, key: Option<[u8; 32]>) -> AuditOutbox {
        let store =
            std::sync::Arc::new(crate::audit_log::tip_anchor::InMemoryTipAnchorStore::new());
        crate::audit_log::test_helpers::enroll_carriers(log, store.as_ref()).unwrap();
        let outbox = match key {
            Some(key) => AuditOutbox::for_log_keyed(log, store, Zeroizing::new(key)),
            None => AuditOutbox::for_log(log, store),
        };
        for index in 0..rows {
            outbox
                .append(&AuditEntry::new_approval_attested(
                    "PaymentSimulated",
                    "stellar_pay_commit",
                    None,
                    "ABCDEFGHIJKLMNOPQRSTUV",
                    "cli",
                    format!("queued-{index}"),
                ))
                .unwrap();
        }
        outbox
    }

    /// A refused outbox enqueue stores no consent. On the standard path, a
    /// full outbox refuses every kind. On the prepared protected path, a full
    /// outbox and an oversized row each refuse. No attestation, receipt, or
    /// grant is stored, and the outbox keeps its bytes.
    #[test]
    #[serial_test::serial]
    fn a_refused_outbox_enqueue_stores_no_attestation_receipt_or_grant() {
        use crate::approval::protected_fixtures::ProtectedConsentFixture;
        use crate::audit_log::outbox::MAX_OUTBOX_ROWS;

        for (kind, entry) in every_attestable_kind() {
            let dir = TempDir::new().unwrap();
            let store_path = dir.path().join("a.toml");
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            let nonce = entry.approval_nonce.clone();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let outbox = outbox_with_rows(&dir.path().join("audit").join("audit.jsonl"), 64);
            assert_eq!(MAX_OUTBOX_ROWS, 64);
            let queued = std::fs::read(outbox.path()).unwrap();
            let mut grant_persisted = false;
            let err = attest_and_persist(
                &mut store,
                &entry,
                &[0x42; 32],
                &binding(),
                Surface::Cli,
                ConsentAudit::Outbox(&outbox),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |_, _| {
                    grant_persisted = true;
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(err.code(), "audit.outbox_full", "{kind}: {err}");
            let stored = store.get(&nonce).unwrap();
            assert!(stored.mainnet_presence.is_none(), "{kind}: no receipt");
            drop(store);
            assert!(still_pending(&store_path, &nonce), "{kind}: no attestation");
            assert!(!grant_persisted, "{kind}: no grant persisted");
            assert_eq!(std::fs::read(outbox.path()).unwrap(), queued, "{kind}");
        }

        let fixture = ProtectedConsentFixture::new("outbox-bounds");
        refused_mainnet_enqueues_store_nothing(&fixture);
    }

    /// On the standard path an oversized refusal at the outbox stores no
    /// consent for any kind. Validated standard rows stay far below the byte
    /// cap, so the refusal is injected at the outbox the production path
    /// calls. No attestation, receipt, or grant is stored, and nothing is
    /// queued.
    #[test]
    fn an_oversized_standard_enqueue_stores_no_attestation_receipt_or_grant() {
        for (kind, entry) in every_attestable_kind() {
            let dir = TempDir::new().unwrap();
            let store_path = dir.path().join("a.toml");
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            let nonce = entry.approval_nonce.clone();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let outbox = outbox_with_rows(&dir.path().join("audit").join("audit.jsonl"), 0);
            assert!(!outbox.path().exists(), "{kind}: no outbox before");
            crate::audit_log::outbox::test_seam::arm_oversized(outbox.path());
            let mut grant_persisted = false;
            let err = attest_and_persist(
                &mut store,
                &entry,
                &[0x42; 32],
                &binding(),
                Surface::Cli,
                ConsentAudit::Outbox(&outbox),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |_, _| {
                    grant_persisted = true;
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(err.code(), "audit.outbox_row_too_large", "{kind}: {err}");
            let stored = store.get(&nonce).unwrap();
            assert!(stored.mainnet_presence.is_none(), "{kind}: no receipt");
            drop(store);
            assert!(still_pending(&store_path, &nonce), "{kind}: no attestation");
            assert!(!grant_persisted, "{kind}: no grant persisted");
            assert!(
                !outbox.path().exists(),
                "{kind}: nothing is queued and no outbox is created"
            );
        }
    }

    /// The mainnet attester reads the current policy before it persists. A
    /// writer that holds the policy-state lock through the retries refuses it
    /// as busy, and an invalid policy file refuses it as unavailable, also
    /// under the writer. Neither stores an attestation; it attests after both.
    #[test]
    #[serial_test::serial]
    fn mainnet_attestation_load_answers_busy_and_unavailable_apart() {
        use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
        let fixture = ProtectedConsentFixture::new("attest-busy");
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store
            .insert(entry.clone(), crate::timefmt::now_unix_ms().unwrap())
            .unwrap();
        let policy = fixture.current_policy();
        let attest = |store: &mut PendingApprovalStore| {
            let mut audit = fixture.audit_writer();
            attest_and_persist(
                store,
                &entry,
                &ATTESTATION_KEY,
                &fixture.binding(),
                Surface::Cli,
                ConsentAudit::Writer(&mut audit),
                ConsentAuthorization::Presence {
                    presence: fixture.presence(&entry, &policy),
                    policy: &policy,
                },
                |_, _| Err("no toolset grant in a mainnet consent".to_owned()),
            )
            .err()
            .map(|error| error.code().to_owned())
        };
        let busy = Some("approval.presence_policy_busy".to_owned());
        let unavailable = Some("approval.presence_policy_unavailable".to_owned());
        let writer = crate::policy::state_lock::WindowStoreLock::acquire_for(
            &crate::profile::schema::default_policy_window_state_path_for(fixture.name()),
            &fixture.profile().policy_window_state_key_id,
        )
        .unwrap();
        assert_eq!(attest(&mut store), busy);
        let path = fixture.policy_path();
        let signed = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, "not a policy").unwrap();
        assert_eq!(attest(&mut store), unavailable);
        drop(writer);
        assert_eq!(attest(&mut store), unavailable);
        let stored = store.get(&entry.approval_nonce).unwrap();
        assert!(stored.attestation_blob_b64.is_none());
        assert!(stored.mainnet_presence.is_none());
        std::fs::write(&path, signed).unwrap();
        assert_eq!(attest(&mut store), None);
        assert!(
            store
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_some()
        );
    }

    /// Through the prepared mainnet sink write, a full outbox and an
    /// oversized row each refuse. No attestation or receipt is stored, and
    /// the store and the outbox keep their bytes.
    fn refused_mainnet_enqueues_store_nothing(
        fixture: &crate::approval::protected_fixtures::ProtectedConsentFixture,
    ) {
        use crate::approval::protected_fixtures::ATTESTATION_KEY;
        use crate::audit_log::outbox::MAX_OUTBOX_ROWS;
        use crate::audit_log::writer::MAX_ROW_BYTES;

        let policy = fixture.current_policy();
        let (_, entry) = classic_entries().remove(0);
        for (case, rows, gated_tool, expected) in [
            (
                "full",
                MAX_OUTBOX_ROWS,
                "stellar_pay".to_owned(),
                "audit.outbox_full",
            ),
            (
                "oversized",
                0,
                "x".repeat(usize::try_from(MAX_ROW_BYTES).unwrap()),
                "audit.outbox_row_too_large",
            ),
        ] {
            let dir = TempDir::new().unwrap();
            let store_path = dir.path().join("pending.toml");
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            store
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            let stored_before = std::fs::read(&store_path).unwrap();
            let outbox = outbox_with_key(
                &dir.path().join("audit").join("audit.jsonl"),
                rows,
                Some([0x5a; 32]),
            );
            let queued = std::fs::read(outbox.path()).unwrap_or_default();
            let presence = fixture.presence(&entry, &policy);
            let mut refused = None;
            let logs = stellar_agent_test_support::with_captured_logs(|| {
                refused = attest_protected_confirmation(
                    &mut store,
                    &entry,
                    &ATTESTATION_KEY,
                    &fixture.binding(),
                    ConsentAudit::Outbox(&outbox),
                    &gated_tool,
                    &policy,
                    presence,
                )
                .err();
            });
            let err = refused.unwrap();
            assert_eq!(err.code(), expected, "{case}: {err}");
            // A full outbox refuses before the row is built.
            if case == "oversized" {
                assert!(
                    logs.contains(
                        "protected approval: the audit row was not confirmed; the consent is not stored"
                    ) && logs.contains(&format!("chain_id={:?}", fixture.binding().chain_id)),
                    "{case}: {logs}"
                );
            }
            let stored = store.get(&entry.approval_nonce).unwrap();
            assert!(
                stored.attestation_blob_b64.is_none(),
                "{case}: no attestation"
            );
            assert!(stored.mainnet_presence.is_none(), "{case}: no receipt");
            drop(store);
            assert_eq!(std::fs::read(&store_path).unwrap(), stored_before, "{case}");
            assert_eq!(
                std::fs::read(outbox.path()).unwrap_or_default(),
                queued,
                "{case}"
            );
        }
    }

    /// The row is durable before the persist runs: a persist that fails after
    /// it leaves the row and returns the failure.
    #[cfg(unix)]
    #[test]
    fn the_consent_row_precedes_the_persist_for_every_kind() {
        use std::os::unix::fs::PermissionsExt as _;

        for (kind, entry) in every_attestable_kind() {
            let dir = TempDir::new().unwrap();
            let store_dir = dir.path().join("store");
            std::fs::create_dir(&store_dir).unwrap();
            let store_path = store_dir.join("a.toml");
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let mut writer = test_audit_writer(&dir);
            let audit_path = dir.path().join("audit").join("audit.jsonl");
            // The store cannot persist; the grant closure observes the log.
            std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let mut row_before_grant = None;
            let result = attest_and_persist(
                &mut store,
                &entry,
                &[0x42; 32],
                &binding(),
                Surface::Cli,
                ConsentAudit::Writer(&mut writer),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |_, _| {
                    row_before_grant = Some(
                        std::fs::read_to_string(&audit_path)
                            .unwrap_or_default()
                            .contains(r#""kind":"approval_attested""#),
                    );
                    Err("grant store unavailable".to_owned())
                },
            );
            std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(result.is_err(), "{kind}: the persist failure is returned");
            let rows = consent_rows(&dir);
            assert_eq!(rows.len(), 1, "{kind}: the row was written first");
            assert_eq!(rows[0]["approval_kind"], kind);
            if kind == "TrustlineSimulated" {
                assert_eq!(rows[0]["gated_tool"], "stellar_trustline_commit");
            }
            if kind == "ToolsetFirstInvokeGate" {
                assert_eq!(row_before_grant, Some(true), "the row precedes the grant");
            }
        }
    }

    /// The store resolves the entry after the caller validated its copy. The
    /// mutation goes through the same locked handle `attest_and_persist`
    /// receives, which holds exactly what a fresh handle would read after
    /// another process wrote it.
    #[test]
    fn an_entry_attested_by_another_handle_since_validation_refuses_with_no_row() {
        for (kind, entry) in every_attestable_kind() {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            // `entry` is the validated copy. The store then resolves it.
            let expected_code = match kind {
                "TrustlineClawbackOptIn" => {
                    store
                        .record_trustline_clawback_opt_in_attestation(
                            &entry.approval_nonce,
                            [0x01; 32],
                            AttestedApprover::Local,
                        )
                        .unwrap();
                    "approval.already_attested"
                }
                "RuleProposalSimulated" => {
                    store
                        .record_rule_proposal_attestation(
                            &entry.approval_nonce,
                            [0x01; 32],
                            AttestedApprover::Local,
                        )
                        .unwrap();
                    "approval.already_attested"
                }
                "ToolsetFirstInvokeGate" => {
                    store.remove(&entry.approval_nonce).unwrap();
                    "approval.not_found"
                }
                _ => {
                    store
                        .record_attestation(
                            &entry.approval_nonce,
                            [0x01; 32],
                            AttestedApprover::Local,
                        )
                        .unwrap();
                    "approval.already_attested"
                }
            };
            let mut writer = test_audit_writer(&dir);
            let mut grant_persisted = false;
            let err = attest_and_persist(
                &mut store,
                &entry,
                &[0x42; 32],
                &binding(),
                Surface::Cli,
                ConsentAudit::Writer(&mut writer),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |_, _| {
                    grant_persisted = true;
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(err.code(), expected_code, "{kind}: {err}");
            assert!(consent_rows(&dir).is_empty(), "{kind}: no row is written");
            assert!(!grant_persisted, "{kind}");
        }
    }

    /// Calls `attest_and_persist` with the validated copy `entry` against
    /// `store`, which already holds whatever another handle left there, and
    /// returns the refusal. A grant persisted on the way fails the test.
    fn attest_validated_copy(
        dir: &TempDir,
        store: &mut PendingApprovalStore,
        entry: &PendingApproval,
    ) -> WalletError {
        let mut writer = test_audit_writer(dir);
        let mut grant_persisted = false;
        let err = attest_and_persist(
            store,
            entry,
            &[0x42; 32],
            &binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| {
                grant_persisted = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!grant_persisted, "no grant is persisted");
        err
    }

    /// The entry expired after the caller validated it. The re-read refuses
    /// before the row, so no row records a consent the store then refuses.
    #[test]
    fn an_entry_that_expired_since_validation_refuses_with_no_row() {
        for (kind, mut entry) in every_attestable_kind() {
            let dir = TempDir::new().unwrap();
            let store_path = dir.path().join("a.toml");
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            entry.expires_at_unix_ms = entry.created_at_unix_ms + 1;
            store
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            while !entry.is_expired(timefmt::now_unix_ms().unwrap()) {
                std::thread::yield_now();
            }

            let err = attest_validated_copy(&dir, &mut store, &entry);
            assert_eq!(err.code(), "approval.expired", "{kind}: {err}");
            assert!(consent_rows(&dir).is_empty(), "{kind}: no row is written");
            drop(store);
            let reopened = PendingApprovalStore::open(store_path).unwrap();
            let left = reopened.get(&entry.approval_nonce);
            assert!(
                left.is_some_and(|e| e.attestation_blob_b64.is_none()),
                "{kind}: nothing is persisted"
            );
        }
    }

    /// Another process replaced the entry under the same nonce with one of
    /// another lifetime. The attestation binds the lifetime, so the re-read
    /// compares both lifetime fields and refuses before the row; otherwise the
    /// stored entry would carry a blob over a lifetime it does not have.
    fn an_entry_whose_lifetime_changed_since_validation_refuses_with_no_row() {
        for (kind, entry) in every_attestable_kind() {
            for field in ["created", "expires"] {
                let dir = TempDir::new().unwrap();
                let store_path = dir.path().join("a.toml");
                let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
                let mut stored = entry.clone();
                if field == "created" {
                    stored.created_at_unix_ms -= 1;
                } else {
                    stored.expires_at_unix_ms += 1;
                }
                store
                    .insert(stored, timefmt::now_unix_ms().unwrap())
                    .unwrap();
                let err = attest_validated_copy(&dir, &mut store, &entry);
                assert_eq!(
                    err.code(),
                    "approval.presence_changed",
                    "{kind} {field}: {err}"
                );
                assert!(consent_rows(&dir).is_empty(), "{kind} {field}");
                drop(store);
                assert!(
                    still_pending(&store_path, &entry.approval_nonce),
                    "{kind} {field}"
                );
            }
        }
    }

    /// Another process replaced the entry under the same nonce with one bound
    /// to another user. The re-read compares the `process_uid` as well as the
    /// kind, and refuses before the row.
    fn an_entry_whose_process_uid_changed_since_validation_refuses_with_no_row() {
        for (kind, entry) in every_attestable_kind() {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
            let mut stored = entry.clone();
            stored.process_uid = "4242424242".to_owned();
            assert_ne!(stored.process_uid, entry.process_uid);
            store
                .insert(stored, timefmt::now_unix_ms().unwrap())
                .unwrap();

            let err = attest_validated_copy(&dir, &mut store, &entry);
            assert_eq!(err.code(), "approval.presence_changed", "{kind}: {err}");
            assert!(consent_rows(&dir).is_empty(), "{kind}: no row is written");
            let left = store.get(&entry.approval_nonce).unwrap();
            assert!(left.attestation_blob_b64.is_none(), "{kind}");
        }
    }

    fn a_rejected_entry_since_validation_refuses_with_its_own_code() {
        let entry = make_entry(DEFAULT_TTL_MS);
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
        store
            .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
            .unwrap();
        store
            .reject(
                &entry.approval_nonce,
                timefmt::now_unix_ms().unwrap(),
                60_000,
            )
            .unwrap();
        let err = attest_validated_copy(&dir, &mut store, &entry);
        assert_eq!(err.code(), "approval.rejected", "{err}");
        assert!(consent_rows(&dir).is_empty());
    }

    /// Another handle attested the entry and a commit spent it after the
    /// caller validated its unattested copy.
    fn a_consumed_entry_since_validation_refuses_with_its_own_code() {
        let entry = make_entry(DEFAULT_TTL_MS);
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
        store
            .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
            .unwrap();
        store
            .record_attestation(&entry.approval_nonce, [0x01; 32], AttestedApprover::Local)
            .unwrap();
        store
            .consume(
                &entry.approval_nonce,
                &"ab".repeat(32),
                crate::approval::ConsumedOutcome::Confirmed,
            )
            .unwrap();
        let err = attest_validated_copy(&dir, &mut store, &entry);
        assert_eq!(err.code(), "approval.consumed", "{err}");
        assert!(consent_rows(&dir).is_empty());
    }

    #[test]
    fn trustline_attest_persist_reload_keeps_a_verifiable_blob() {
        for operator in [None, Some("dHJ1c3RsaW5lLW9wZXJhdG9y")] {
            let approver = match operator {
                Some(id) => AttestedApprover::Remote {
                    credential_id_b64url: id.to_owned(),
                },
                None => AttestedApprover::Local,
            };
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("trustline.toml");
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = trustline_entry();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let mut writer = test_audit_writer(&dir);
            let key = [42; 32];
            let binding = crate::approval::fixtures::standard_binding("default");
            attest_and_persist(
                &mut store,
                &entry,
                &key,
                &binding,
                if operator.is_some() {
                    Surface::ServeRemote
                } else {
                    Surface::Cli
                },
                ConsentAudit::Writer(&mut writer),
                ConsentAuthorization::Standard(&approver),
                |_, _| panic!("trustlines do not mint grants"),
            )
            .unwrap();
            drop(store);
            let reopened = PendingApprovalStore::open(path).unwrap();
            let persisted = reopened.get(&entry.approval_nonce).unwrap();
            assert_eq!(persisted.attestation_version, 4);
            assert!(persisted.attested_approver.as_ref() == Some(&approver));
            let bytes = persisted.decoded_attestation_blob().unwrap();
            let ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64, ..
            } = &entry.kind
            else {
                unreachable!()
            };
            let expected_digest = crate::approval::envelope_sha256(envelope_xdr_b64.as_bytes());
            assert!(crate::approval::verify_attestation(
                &key,
                &binding,
                &entry.approval_nonce,
                &expected_digest,
                &entry.process_uid,
                &persisted.attestation_scope().unwrap(),
                &bytes
            ));
            let log = std::fs::read_to_string(dir.path().join("audit/audit.jsonl")).unwrap();
            let rows: Vec<serde_json::Value> = decode_audit_rows(&log)
                .into_iter()
                .filter(|row| {
                    row["kind"] == "approval_attested" || row["kind"] == "approval_attested_remote"
                })
                .collect();
            assert_eq!(rows.len(), 1);
            let row = &rows[0];
            assert_eq!(row["approval_kind"], "TrustlineSimulated");
            assert_eq!(row["gated_tool"], "stellar_trustline_commit");
            assert_eq!(
                row["envelope_sha256_hex"],
                crate::hex::encode(&expected_digest)
            );
            assert_eq!(row["nonce_prefix"], entry.approval_nonce[..8]);
            if let Some(operator) = operator {
                assert_eq!(row["kind"], "approval_attested_remote");
                let digest = crate::approval::envelope_sha256(operator.as_bytes());
                assert_eq!(
                    row["operator_credential_id_redacted"],
                    crate::hex::encode(&digest[..4])
                );
                assert!(!log.contains(operator));
            } else {
                assert_eq!(row["kind"], "approval_attested");
                assert_eq!(row["origin"], "cli");
            }
        }
    }

    #[test]
    fn attest_refuses_creation_after_its_clock() {
        for (kind, mut entry) in every_attestable_kind() {
            entry.created_at_unix_ms = timefmt::now_unix_ms().unwrap() + 86_400_000;
            entry.expires_at_unix_ms = entry.created_at_unix_ms + DEFAULT_TTL_MS;
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            assert_eq!(
                attest_validated_copy(&dir, &mut store, &entry).code(),
                "approval.expired",
                "{kind}"
            );
            assert!(consent_rows(&dir).is_empty());
            assert!(
                store
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .attestation_blob_b64
                    .is_none()
            );
        }
    }

    /// The direct mainnet confirmation rechecks the locked entry against the
    /// challenged snapshot: a changed process UID, an attestation by another
    /// handle, or a changed lifetime refuses with no row.
    #[test]
    #[serial_test::serial]
    fn protected_confirmation_rechecks_the_pending_entry() {
        use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
        let fixture = ProtectedConsentFixture::new("confirm");
        let policy = fixture.current_policy();
        for (kind, entry) in classic_entries() {
            for case in 0..3 {
                let dir = TempDir::new().unwrap();
                let mut store =
                    PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
                let mut current = entry.clone();
                let expected = match case {
                    0 => {
                        current.process_uid = "999999".into();
                        "approval.presence_changed"
                    }
                    1 => {
                        current.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode([1; 32]));
                        "approval.already_attested"
                    }
                    _ => {
                        current.expires_at_unix_ms -= 1;
                        "approval.presence_changed"
                    }
                };
                store.insert(current, entry.created_at_unix_ms).unwrap();
                let presence = fixture.presence(&entry, &policy);
                let mut writer = test_audit_writer(&dir);
                assert_eq!(
                    attest_protected_confirmation(
                        &mut store,
                        &entry,
                        &ATTESTATION_KEY,
                        &fixture.binding(),
                        ConsentAudit::Writer(&mut writer),
                        "stellar_pay",
                        &policy,
                        presence,
                    )
                    .unwrap_err()
                    .code(),
                    expected,
                    "{kind} case {case}"
                );
                assert!(consent_rows(&dir).is_empty(), "{kind} case {case}");
            }
        }
    }

    /// Every wrapper compares the caller with the signed presence before audit waits.
    fn caller_snapshot_case(field: &str) {
        caller_snapshot_on_chain(field, crate::profile::caip2::Caip2::Mainnet);
    }

    fn caller_snapshot_on_chain(field: &str, chain: crate::profile::caip2::Caip2) {
        use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
        use crate::audit_log::{KeyedAuditAccess, tip_anchor::InMemoryTipAnchorStore};
        let fixture = ProtectedConsentFixture::on_chain("caller-snapshot", chain);
        let policy = fixture.current_policy();
        for mode in 0..7 {
            let mut caller = fixture.payment(DEFAULT_TTL_MS);
            let mut entry = caller.clone();
            match field {
                "uid" | "scope" => caller.process_uid.push('9'),
                "created" => caller.created_at_unix_ms -= 1,
                "expires" => caller.expires_at_unix_ms += 1,
                "subject" => caller.subject_kind = SubjectKind::IntentDigest,
                "kind" => caller.kind = classic_entries().pop().unwrap().1.kind,
                "x402" => {
                    entry.kind = fixture
                        .entry(
                            crate::approval::witness::ApprovedKind::X402Payment,
                            DEFAULT_TTL_MS,
                        )
                        .kind
                }
                "clawback" => {
                    entry.kind = ApprovalKind::TrustlineClawbackOptIn {
                        network: chain.caip2_str().to_owned(),
                        code: "USD".to_owned(),
                        issuer: USDC_ISSUER.to_owned(),
                    }
                }
                "matching" => {}
                _ => panic!("unknown snapshot field"),
            }
            let presence = fixture.presence(&entry, &policy);
            let policy = if field == "scope" {
                VerifiedPolicy::for_test(policy.digest(), policy.engine())
            } else {
                policy.clone()
            };
            let admission = matches!(mode, 2 | 3 | 6).then(|| fixture.authority().admit().unwrap());
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("pending.toml");
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            let before = std::fs::read(&path).unwrap();
            let mut writer = AuditWriter::open(
                dir.path().join("audit/audit.jsonl"),
                Some(KeyedAuditAccess::new(
                    Zeroizing::new(ATTESTATION_KEY),
                    std::sync::Arc::new(InMemoryTipAnchorStore::new()),
                )),
            )
            .unwrap();
            if field != "matching" {
                writer.refuse_appends_for_test(0, usize::MAX);
                assert!(
                    writer.prepare_entry().is_err(),
                    "the audit preparation must refuse"
                );
            }
            let result = if mode < 4 {
                let authorization = match admission.as_ref() {
                    Some(admission) => ConsentAuthorization::PresenceAdmitted {
                        presence,
                        policy: &policy,
                        admission,
                    },
                    None => ConsentAuthorization::Presence {
                        presence,
                        policy: &policy,
                    },
                };
                if mode % 2 == 0 {
                    attest_and_persist(
                        &mut store,
                        &caller,
                        &ATTESTATION_KEY,
                        &fixture.binding(),
                        Surface::Cli,
                        ConsentAudit::Writer(&mut writer),
                        authorization,
                        |_, _| panic!("a value consent does not grant toolsets"),
                    )
                    .map(|_| ())
                } else {
                    attest_and_persist_with_row(
                        &mut store,
                        &caller,
                        &ATTESTATION_KEY,
                        &fixture.binding(),
                        Surface::Cli,
                        ConsentAudit::Writer(&mut writer),
                        authorization,
                        |_, _| panic!("a value consent does not grant toolsets"),
                    )
                    .map(|_| ())
                }
            } else if let Some(admission) = admission.as_ref() {
                attest_protected_confirmation_admitted_with_row(
                    &mut store,
                    &caller,
                    &ATTESTATION_KEY,
                    &fixture.binding(),
                    ConsentAudit::Writer(&mut writer),
                    "stellar_pay",
                    &policy,
                    presence,
                    admission,
                )
                .map(|_| ())
            } else if mode == 4 {
                attest_protected_confirmation(
                    &mut store,
                    &caller,
                    &ATTESTATION_KEY,
                    &fixture.binding(),
                    ConsentAudit::Writer(&mut writer),
                    "stellar_pay",
                    &policy,
                    presence,
                )
            } else {
                attest_protected_confirmation_with_row(
                    &mut store,
                    &caller,
                    &ATTESTATION_KEY,
                    &fixture.binding(),
                    ConsentAudit::Writer(&mut writer),
                    "stellar_pay",
                    &policy,
                    presence,
                )
                .map(|_| ())
            };
            if field == "matching" {
                result.unwrap();
                assert!(
                    store
                        .get(&entry.approval_nonce)
                        .unwrap()
                        .attestation_blob_b64
                        .is_some()
                );
                assert_eq!(consent_rows(&dir).len(), 1);
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    if field == "scope" {
                        "approval.presence_policy_unavailable"
                    } else {
                        "approval.presence_changed"
                    },
                    "{field}, wrapper {mode}"
                );
                assert!(consent_rows(&dir).is_empty(), "{field}, wrapper {mode}");
                drop(store);
                assert_eq!(
                    std::fs::read(path).unwrap(),
                    before,
                    "{field}, wrapper {mode}"
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_testnet_attestation_reopens_receipt_and_handoff() {
        use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
        use crate::audit_log::{KeyedAuditAccess, tip_anchor::InMemoryTipAnchorStore};
        let fixture = ProtectedConsentFixture::on_chain(
            "reopened-consent",
            crate::profile::caip2::Caip2::Testnet,
        );
        let policy = fixture.current_policy();
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let presence = fixture.presence(&entry, &policy);
        let request_id = presence.request_id().to_owned();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pending.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let mut writer = AuditWriter::open(
            dir.path().join("audit/audit.jsonl"),
            Some(KeyedAuditAccess::new(
                Zeroizing::new(ATTESTATION_KEY),
                std::sync::Arc::new(InMemoryTipAnchorStore::new()),
            )),
        )
        .unwrap();
        let (blob, row) = attest_and_persist_with_row(
            &mut store,
            &entry,
            &ATTESTATION_KEY,
            &fixture.binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Presence {
                presence,
                policy: &policy,
            },
            |_, _| panic!("no toolset grant"),
        )
        .unwrap();
        assert!(blob.is_none());
        assert!(row.is_none());
        let persisted = store.get(&entry.approval_nonce).unwrap().clone();
        drop(store);
        let reopened = PendingApprovalStore::open(path).unwrap();
        let stored = reopened.get(&entry.approval_nonce).unwrap();
        assert_eq!(stored.attestation_version, 5);
        assert_eq!(stored.attestation_blob_b64, persisted.attestation_blob_b64);
        let receipt = stored.mainnet_presence.as_ref().unwrap();
        assert_eq!(
            serde_json::to_value(receipt).unwrap()["request_id"],
            request_id
        );
        assert_eq!(
            serde_json::to_value(receipt).unwrap(),
            serde_json::to_value(persisted.mainnet_presence.unwrap()).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&stored.consent_publication).unwrap(),
            serde_json::to_value(&persisted.consent_publication).unwrap()
        );
        let handoff = crate::approval::verify_consent_publication(
            stored,
            &ATTESTATION_KEY,
            &fixture.binding(),
        )
        .unwrap();
        assert!(handoff.is_direct_anchored());
        assert!(handoff.outbox_row().is_none());
        let rows = consent_rows(&dir);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["chain_id"], "stellar:testnet");
    }

    #[test]
    #[serial_test::serial]
    fn protected_testnet_attestation_uses_shared_transaction() {
        for field in [
            "matching", "uid", "created", "expires", "subject", "kind", "x402", "clawback",
        ] {
            caller_snapshot_on_chain(field, crate::profile::caip2::Caip2::Testnet);
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_attestation_scope_precedes_changed_caller() {
        for chain in [
            crate::profile::caip2::Caip2::Mainnet,
            crate::profile::caip2::Caip2::Testnet,
        ] {
            caller_snapshot_on_chain("scope", chain);
        }
    }

    macro_rules! caller_snapshot_tests {
        ($($name:ident => $field:literal),+ $(,)?) => {$(
            #[test]
            #[serial_test::serial]
            fn $name() { caller_snapshot_case($field); }
        )+};
    }

    caller_snapshot_tests! {
        caller_presence_uid_must_match => "uid",
        caller_presence_creation_must_match => "created",
        caller_presence_expiry_must_match => "expires",
        caller_presence_subject_convention_must_match => "subject",
        caller_presence_kind_must_match => "kind",
        caller_presence_x402_substitution_refuses => "x402",
        caller_presence_clawback_substitution_refuses => "clawback",
        matching_caller_presence_reaches_every_wrapper => "matching",
    }

    /// An intent ceremony on an intent-digest record stores version 6. An
    /// intent ceremony on an envelope record, an envelope ceremony on an
    /// intent record, and a subject-kind edit before the attest each refuse
    /// with no row and no attestation.
    #[test]
    #[serial_test::serial]
    fn intent_consent_records_version_6_only_for_intent_records() {
        use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
        use crate::approval::subject::SubjectKind;
        let fixture = ProtectedConsentFixture::new("confirm");
        let policy = fixture.current_policy();
        let (intent_entry, intent) = fixture.intent_payment(DEFAULT_TTL_MS);
        let envelope_entry = fixture.payment(DEFAULT_TTL_MS);
        assert_eq!(envelope_entry.subject_kind, SubjectKind::EnvelopeText);
        let flipped = |entry: &PendingApproval| {
            let mut edited = entry.clone();
            edited.subject_kind = match entry.subject_kind {
                SubjectKind::EnvelopeText => SubjectKind::IntentDigest,
                SubjectKind::IntentDigest => SubjectKind::EnvelopeText,
            };
            edited
        };
        let cases = [
            (
                "intent ceremony on an intent record",
                intent_entry.clone(),
                intent_entry.clone(),
                Some(&intent),
                None,
            ),
            (
                "intent ceremony on an envelope record",
                envelope_entry.clone(),
                envelope_entry.clone(),
                Some(&intent),
                Some("approval.presence_invalid"),
            ),
            (
                "envelope ceremony on an intent record",
                intent_entry.clone(),
                intent_entry.clone(),
                None,
                Some("approval.presence_invalid"),
            ),
            (
                "intent record edited to the envelope text",
                intent_entry.clone(),
                flipped(&intent_entry),
                Some(&intent),
                Some("approval.presence_changed"),
            ),
            (
                "envelope record edited to the intent digest",
                envelope_entry.clone(),
                flipped(&envelope_entry),
                None,
                Some("approval.presence_changed"),
            ),
        ];
        for (label, challenged, stored, ceremony, refusal) in cases {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
            store.insert(stored, challenged.created_at_unix_ms).unwrap();
            let presence = match ceremony {
                Some(intent) => fixture.intent_presence(&challenged, &policy, intent),
                None => fixture.presence(&challenged, &policy),
            };
            let mut writer = test_audit_writer(&dir);
            let result = attest_protected_confirmation(
                &mut store,
                &challenged,
                &ATTESTATION_KEY,
                &fixture.binding(),
                ConsentAudit::Writer(&mut writer),
                "stellar_pay_commit",
                &policy,
                presence,
            );
            let recorded = store.get(&challenged.approval_nonce).unwrap();
            match refusal {
                None => {
                    result.unwrap();
                    assert_eq!(recorded.attestation_version, 6, "{label}");
                    assert_eq!(recorded.subject_kind, SubjectKind::IntentDigest, "{label}");
                    let receipt = recorded.mainnet_presence.as_ref().unwrap();
                    let expected = compute_attestation_v6(
                        &ATTESTATION_KEY,
                        &fixture.binding(),
                        &challenged.approval_nonce,
                        intent.digest().as_bytes(),
                        &challenged.process_uid,
                        &challenged.attested_lifetime(),
                        recorded.attested_approver.as_ref().unwrap(),
                        receipt,
                    );
                    assert_eq!(
                        recorded.attestation_blob_b64.as_deref(),
                        Some(URL_SAFE_NO_PAD.encode(expected).as_str()),
                        "{label}: the signed bytes keep their layout"
                    );
                    assert_eq!(consent_rows(&dir).len(), 1, "{label}");
                }
                Some(code) => {
                    assert_eq!(result.unwrap_err().code(), code, "{label}");
                    assert!(recorded.attestation_blob_b64.is_none(), "{label}");
                    assert!(consent_rows(&dir).is_empty(), "{label}");
                }
            }
        }
    }

    /// Protected approval, through the direct confirmation and through the
    /// protected branch of [`attest_and_persist`], refuses a payment whose
    /// stored summary destination fails its checksum, before any audit write
    /// or row.
    #[test]
    #[serial_test::serial]
    fn protected_confirmation_refuses_a_refused_stored_destination() {
        use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
        for confirmation in [true, false] {
            let fixture = ProtectedConsentFixture::new("confirm-destination");
            let policy = fixture.current_policy();
            let mut payment = fixture.payment(DEFAULT_TTL_MS);
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("pending.toml");
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store
                .insert(payment.clone(), payment.created_at_unix_ms)
                .unwrap();
            drop(store);
            let ApprovalKind::PaymentSimulated { summary_to, .. } = &mut payment.kind else {
                unreachable!()
            };
            let good = summary_to.clone();
            let last = if good.ends_with('A') { "B" } else { "A" };
            summary_to.replace_range(55.., last);
            let text = std::fs::read_to_string(&path).unwrap();
            let edited = text.replace(&good, summary_to);
            std::fs::write(&path, &edited).unwrap();
            let presence = fixture.presence(&payment, &policy);
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let mut writer = test_audit_writer(&dir);
            let error = if confirmation {
                attest_protected_confirmation(
                    &mut store,
                    &payment,
                    &ATTESTATION_KEY,
                    &fixture.binding(),
                    ConsentAudit::Writer(&mut writer),
                    "stellar_pay_commit",
                    &policy,
                    presence,
                )
                .unwrap_err()
            } else {
                attest_and_persist(
                    &mut store,
                    &payment,
                    &ATTESTATION_KEY,
                    &fixture.binding(),
                    Surface::Cli,
                    ConsentAudit::Writer(&mut writer),
                    ConsentAuthorization::Presence {
                        presence,
                        policy: &policy,
                    },
                    |_req, _key| Err("must not be called for PaymentSimulated".to_owned()),
                )
                .unwrap_err()
            };
            assert_eq!(
                error.code(),
                "approval.entry_inconsistent",
                "{confirmation}"
            );
            assert_eq!(writer.end_offset(), 0, "{confirmation}");
            assert!(consent_rows(&dir).is_empty(), "{confirmation}");
            drop(store);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        }
    }

    /// The direct mainnet confirmation admits only classic transactions.
    #[test]
    #[serial_test::serial]
    fn protected_confirmation_refuses_non_classic_kinds() {
        use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
        let fixture = ProtectedConsentFixture::new("confirm");
        let policy = fixture.current_policy();
        let payment = fixture.payment(DEFAULT_TTL_MS);
        let presence = fixture.presence(&payment, &policy);
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
        let opt_in = PendingApproval::new_trustline_clawback_opt_in_pending(
            "stellar:mainnet".to_owned(),
            "USDC".to_owned(),
            USDC_ISSUER.to_owned(),
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store
            .insert(opt_in.clone(), opt_in.created_at_unix_ms)
            .unwrap();
        let error = attest_protected_confirmation(
            &mut store,
            &opt_in,
            &ATTESTATION_KEY,
            &fixture.binding(),
            ConsentAudit::Writer(&mut test_audit_writer(&dir)),
            "stellar_trustline_commit",
            &policy,
            presence,
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.wrong_kind");
        assert!(
            matches!(error, WalletError::Approval(ApprovalFailure::WrongKind { detail }) if detail == "protected confirmation requires a classic transaction")
        );
        assert!(consent_rows(&dir).is_empty());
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
                contract_address: ScAddress::Contract(ContractId(Hash([3; 32]))),
                function_name: "transfer".try_into().unwrap(),
                args: vec![account(4), account(5), ScVal::from(amount)]
                    .try_into()
                    .unwrap(),
            }),
            sub_invocations: vec![].try_into().unwrap(),
        }
    }

    fn x402_entry(domain: Option<&str>) -> PendingApproval {
        use sha2::{Digest as _, Sha256};
        PendingApproval::new_x402_pending(
            &Sha256::digest(
                crate::profile::caip2::Caip2::Testnet
                    .network_passphrase()
                    .as_bytes(),
            )
            .into(),
            &x402_root(10),
            domain.map(str::to_owned),
            "1000".into(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    /// Attests `entry` from `surface` as the approver that surface has.
    fn x402_attest(
        store: &mut PendingApprovalStore,
        entry: &PendingApproval,
        writer: &mut AuditWriter,
        surface: Surface,
    ) -> Result<(), WalletError> {
        let approver = match surface {
            Surface::ServeRemote => AttestedApprover::Remote {
                credential_id_b64url: "AQID".to_owned(),
            },
            _ => AttestedApprover::Local,
        };
        attest_and_persist(
            store,
            entry,
            &[0x42; 32],
            &binding(),
            surface,
            ConsentAudit::Writer(writer),
            ConsentAuthorization::Standard(&approver),
            |_, _| panic!("no grant"),
        )
        .map(|_| ())
    }

    /// Whether the stored attestation of `entry` verifies over `subject`
    /// under the test key and binding.
    fn x402_verify(entry: &PendingApproval, subject: [u8; 32]) -> bool {
        let blob: [u8; 32] = URL_SAFE_NO_PAD
            .decode(entry.attestation_blob_b64.as_ref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        crate::approval::verify_attestation(
            &[0x42; 32],
            &binding(),
            &entry.approval_nonce,
            &subject,
            &entry.process_uid,
            &entry.attestation_scope().unwrap(),
            &blob,
        )
    }

    /// The subject of a stored x402 entry on the test binding's network.
    fn x402_stored_subject(entry: &PendingApproval) -> Result<[u8; 32], WalletError> {
        let ApprovalKind::X402Payment {
            intent_digest,
            root_invocation_xdr,
            home_domain,
            ..
        } = &entry.kind
        else {
            unreachable!()
        };
        crate::approval::subject::verified_x402_subject(
            intent_digest,
            root_invocation_xdr,
            home_domain.as_deref(),
            crate::profile::caip2::Caip2::Testnet.network_passphrase(),
        )
    }

    #[test]
    #[serial_test::serial]
    fn x402_approval_round_trip() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pending.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let entry = x402_entry(None);
        let ApprovalKind::X402Payment { intent_digest, .. } = &entry.kind else {
            unreachable!()
        };
        let subject = crate::approval::subject::approval_subject_x402(intent_digest);
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        x402_attest(
            &mut store,
            &entry,
            &mut test_audit_writer(&dir),
            Surface::Cli,
        )
        .unwrap();
        drop(store);
        let store = PendingApprovalStore::open(path).unwrap();
        let entry = store.get(&entry.approval_nonce).unwrap();
        assert_eq!(x402_stored_subject(entry).unwrap(), subject);
        assert!(x402_verify(entry, subject));
        assert_eq!(
            consent_rows(&dir)[0]["gated_tool"],
            "stellar_x402_create_payment"
        );
    }

    #[test]
    #[serial_test::serial]
    fn x402_home_domain_selects_authenticated_subject() {
        keyring_mock::install().unwrap();
        for domain in [None, Some("merchant.example.invalid")] {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
            let entry = x402_entry(domain);
            let ApprovalKind::X402Payment { intent_digest, .. } = &entry.kind else {
                unreachable!()
            };
            let subject = match domain {
                Some(domain) => crate::approval::subject::approval_subject_x402_authenticated(
                    intent_digest,
                    domain,
                ),
                None => crate::approval::subject::approval_subject_x402(intent_digest),
            };
            store
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            x402_attest(
                &mut store,
                &entry,
                &mut test_audit_writer(&dir),
                Surface::Cli,
            )
            .unwrap();
            let stored = store.get(&entry.approval_nonce).unwrap();
            assert_eq!(x402_stored_subject(stored).unwrap(), subject);
            assert!(x402_verify(stored, subject));
        }
    }

    #[test]
    #[serial_test::serial]
    fn x402_home_domain_edit_breaks_attestation() {
        keyring_mock::install().unwrap();
        for (before, after) in [
            (None, Some("merchant.example.invalid")),
            (Some("merchant.example.invalid"), None),
            (
                Some("merchant.example.invalid"),
                Some("other.example.invalid"),
            ),
        ] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("pending.toml");
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = x402_entry(before);
            store
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            x402_attest(
                &mut store,
                &entry,
                &mut test_audit_writer(&dir),
                Surface::Cli,
            )
            .unwrap();
            let attested = store.get(&entry.approval_nonce).unwrap().clone();
            assert!(x402_verify(
                &attested,
                x402_stored_subject(&attested).unwrap()
            ));
            let mut edited = attested.clone();
            let ApprovalKind::X402Payment { home_domain, .. } = &mut edited.kind else {
                unreachable!()
            };
            *home_domain = after.map(str::to_owned);
            let subject = x402_stored_subject(&edited).unwrap();
            assert!(!x402_verify(&edited, subject));
        }
    }

    #[test]
    #[serial_test::serial]
    fn x402_stored_digest_mismatch_refuses() {
        use stellar_xdr::WriteXdr as _;
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pending.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let entry = x402_entry(None);
        let ApprovalKind::X402Payment { intent_digest, .. } = &entry.kind else {
            unreachable!()
        };
        let subject = crate::approval::subject::approval_subject_x402(intent_digest);
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        x402_attest(
            &mut store,
            &entry,
            &mut test_audit_writer(&dir),
            Surface::Cli,
        )
        .unwrap();
        let attested = store.get(&entry.approval_nonce).unwrap().clone();
        assert_eq!(x402_stored_subject(&attested).unwrap(), subject);
        assert!(x402_verify(&attested, subject));
        drop(store);

        let mut edited = attested.clone();
        let ApprovalKind::X402Payment {
            root_invocation_xdr,
            ..
        } = &mut edited.kind
        else {
            unreachable!()
        };
        *root_invocation_xdr = x402_root(11)
            .to_xdr_base64(stellar_xdr::Limits::none())
            .unwrap();
        let error = x402_stored_subject(&edited).unwrap_err();
        assert_eq!(error.code(), "approval.attestation_invalid");
        assert!(
            error
                .to_string()
                .contains("the stored x402 invocation does not match its digest"),
            "{error}"
        );

        let mut pending = PendingApprovalStore::open(dir.path().join("unattested.toml")).unwrap();
        let mut unattested = x402_entry(None);
        let ApprovalKind::X402Payment { intent_digest, .. } = &mut unattested.kind else {
            unreachable!()
        };
        *intent_digest = [9; 32];
        pending
            .insert(unattested.clone(), unattested.created_at_unix_ms)
            .unwrap();
        let rows_before = consent_rows(&dir).len();
        assert_eq!(
            x402_attest(
                &mut pending,
                &unattested,
                &mut test_audit_writer(&dir),
                Surface::Cli
            )
            .unwrap_err()
            .code(),
            "approval.attestation_invalid"
        );
        assert!(
            pending
                .get(&unattested.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_none()
        );
        assert_eq!(consent_rows(&dir).len(), rows_before);
    }

    /// The terminal, the local inbox and the remote page attest an x402 entry
    /// with the subject of its intent. An invocation that is no transfer, and
    /// one that does not decode, refuse on each and write nothing.
    #[test]
    fn every_surface_attests_x402_with_the_intent_subject() {
        for surface in [Surface::Cli, Surface::Serve, Surface::ServeRemote] {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("pending.toml")).unwrap();
            let without_terms =
                fixtures::x402_without_terms(crate::profile::caip2::Caip2::Testnet, DEFAULT_TTL_MS);
            let mut undecodable = x402_entry(None);
            let ApprovalKind::X402Payment {
                root_invocation_xdr,
                ..
            } = &mut undecodable.kind
            else {
                unreachable!()
            };
            "AAAA".clone_into(root_invocation_xdr);
            for entry in [without_terms, undecodable] {
                store
                    .insert(entry.clone(), entry.created_at_unix_ms)
                    .unwrap();
                assert_eq!(
                    x402_attest(&mut store, &entry, &mut test_audit_writer(&dir), surface)
                        .unwrap_err()
                        .code(),
                    "approval.entry_inconsistent",
                    "{surface:?}"
                );
                let stored = store.get(&entry.approval_nonce).unwrap();
                assert!(stored.attestation_blob_b64.is_none(), "{surface:?}");
                store.remove(&entry.approval_nonce).unwrap();
            }
            assert!(consent_rows(&dir).is_empty(), "{surface:?}");

            let entry = x402_entry(None);
            let ApprovalKind::X402Payment { intent_digest, .. } = &entry.kind else {
                unreachable!()
            };
            let subject = crate::approval::subject::approval_subject_x402(intent_digest);
            store
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            x402_attest(&mut store, &entry, &mut test_audit_writer(&dir), surface).unwrap();
            let stored = store.get(&entry.approval_nonce).unwrap();
            assert!(x402_verify(stored, subject), "{surface:?}");
        }
    }

    // ── The envelope the digest names ────────────────────────────────────────

    fn classic_entries() -> Vec<(&'static str, PendingApproval)> {
        vec![
            ("PaymentSimulated", make_entry(DEFAULT_TTL_MS)),
            ("TrustlineSimulated", trustline_entry()),
            (
                "ClaimSimulated",
                fixtures::claim_pending(
                    SOURCE,
                    [0x0a; 32],
                    None,
                    100,
                    1,
                    process_uid_for_attestation().unwrap(),
                    DEFAULT_TTL_MS,
                ),
            ),
        ]
    }

    /// Replaces the stored envelope of a classic entry and keeps its stored
    /// digest, so the digest no longer names the stored envelope.
    fn swap_envelope(entry: &mut PendingApproval, envelope: &str) {
        match &mut entry.kind {
            ApprovalKind::PaymentSimulated {
                envelope_xdr_b64, ..
            }
            | ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64, ..
            }
            | ApprovalKind::ClaimSimulated {
                envelope_xdr_b64, ..
            } => envelope.clone_into(envelope_xdr_b64),
            other => panic!("not a classic entry: {}", other.kind_name()),
        }
    }

    /// A classic entry whose stored digest is not the digest of its stored
    /// envelope is refused before the consent row, and nothing is persisted:
    /// the surface would show one transaction while the attestation approves
    /// another.
    #[test]
    fn attestation_refuses_an_entry_whose_digest_is_not_its_envelopes() {
        let other =
            fixtures::payment_envelope(SOURCE, USDC_ISSUER, "XLM", 99_000_000, None, 100, 9);
        for (kind, mut entry) in classic_entries() {
            swap_envelope(&mut entry, &other);
            let dir = TempDir::new().unwrap();
            let store_path = dir.path().join("a.toml");
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let err = attest_validated_copy(&dir, &mut store, &entry);
            assert_eq!(err.code(), "approval.entry_inconsistent", "{kind}: {err}");
            assert!(
                err.to_string()
                    .contains("the stored digest is not the digest of the stored envelope"),
                "{kind}: {err}"
            );
            drop(store);
            assert!(still_pending(&store_path, &entry.approval_nonce), "{kind}");
            assert!(consent_rows(&dir).is_empty(), "{kind}");
        }
    }

    /// An envelope that does not decode as the entry's kind is refused even
    /// when the stored digest is its digest, on the approve path and by the
    /// protected consent subject.
    #[test]
    fn attestation_refuses_an_entry_whose_envelope_does_not_decode() {
        let uid = process_uid_for_attestation().unwrap();
        let undecodable = PendingApproval::new_payment_pending(
            "AAAA".to_owned(),
            b"AAAA",
            DEST.to_owned(),
            1,
            "XLM".to_owned(),
            None,
            100,
            1,
            uid.clone(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let trust = fixtures::change_trust_envelope(SOURCE, "USDC", USDC_ISSUER, None, 100, 1);
        let wrong_operation = PendingApproval::new_payment_pending(
            trust.clone(),
            trust.as_bytes(),
            DEST.to_owned(),
            1,
            "XLM".to_owned(),
            None,
            100,
            1,
            uid,
            DEFAULT_TTL_MS,
        )
        .unwrap();
        for entry in [undecodable, wrong_operation] {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let err = attest_validated_copy(&dir, &mut store, &entry);
            assert_eq!(err.code(), "approval.entry_inconsistent", "{err}");
            assert!(
                err.to_string()
                    .contains("the stored envelope does not decode"),
                "{err}"
            );
            let err = crate::approval::presence_consent_subject(
                &entry,
                &crate::approval::AttestationBinding::new(BINDING_PROFILE, "stellar:mainnet"),
            )
            .unwrap_err();
            assert_eq!(err.code(), "approval.entry_inconsistent", "{err}");
            assert!(consent_rows(&dir).is_empty());
            assert!(
                store
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .attestation_blob_b64
                    .is_none()
            );
        }
    }

    /// An unedited entry of each kind attests its stored digest exactly as
    /// the attestation verifier expects.
    #[test]
    fn unedited_entries_attest_their_stored_subject() {
        let mut entries = classic_entries();
        entries.push(("X402Payment", x402_entry(None)));
        for (kind, entry) in entries {
            let subject = match &entry.kind {
                ApprovalKind::X402Payment {
                    intent_digest,
                    root_invocation_xdr,
                    home_domain,
                    ..
                } => crate::approval::subject::verified_x402_subject(
                    intent_digest,
                    root_invocation_xdr,
                    home_domain.as_deref(),
                    crate::profile::caip2::Caip2::Testnet.network_passphrase(),
                )
                .unwrap(),
                ApprovalKind::PaymentSimulated {
                    envelope_sha256_hex,
                    ..
                }
                | ApprovalKind::TrustlineSimulated {
                    envelope_sha256_hex,
                    ..
                }
                | ApprovalKind::ClaimSimulated {
                    envelope_sha256_hex,
                    ..
                } => decode_sha256_hex(envelope_sha256_hex).unwrap(),
                other => panic!("{}", other.kind_name()),
            };
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            attest_and_persist(
                &mut store,
                &entry,
                &[0x42; 32],
                &binding(),
                Surface::Cli,
                ConsentAudit::Writer(&mut test_audit_writer(&dir)),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |_, _| panic!("no grant"),
            )
            .unwrap();
            let stored = store.get(&entry.approval_nonce).unwrap();
            let blob = stored.decoded_attestation_blob().unwrap();
            assert_eq!(
                blob,
                compute_attestation_v4(
                    &[0x42; 32],
                    &binding(),
                    &entry.approval_nonce,
                    &subject,
                    &entry.process_uid,
                    &stored.attested_lifetime(),
                    &AttestedApprover::Local,
                ),
                "{kind}"
            );
            let rows = consent_rows(&dir);
            assert_eq!(rows.len(), 1, "{kind}");
            assert_eq!(rows[0]["approval_kind"], kind);
        }
    }
    fn assert_edited_mpp_refused(edit_amount: bool) {
        let dir = TempDir::new().unwrap();
        let mut audit_writer = test_audit_writer(&dir);
        let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
        let mut entry = super::super::fixtures::mpp_pending();
        if let ApprovalKind::MppChargeSimulated {
            amount, recipient, ..
        } = &mut entry.kind
        {
            if edit_amount {
                *amount = "7".to_owned();
            } else {
                *recipient = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned();
            }
        }
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let error = attest_and_persist(
            &mut store,
            &entry,
            &[0x42; 32],
            &fixtures::standard_binding("a"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.entry_inconsistent");
        assert!(
            store
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_none()
        );
    }
    #[test]
    fn edited_mpp_amount_is_refused_at_attestation() {
        assert_edited_mpp_refused(true);
    }
    #[test]
    fn edited_mpp_recipient_is_refused_at_attestation() {
        assert_edited_mpp_refused(false);
    }

    /// Stores a toolset gate request, removes the lines of the `missing` fields
    /// from the stored record, and asserts that attestation refuses the loaded
    /// entry before any grant persists.
    fn assert_gate_request_without_fields_is_inconsistent(missing: &[&str]) {
        let dir = TempDir::new().unwrap();
        let entry = toolset_gate_entry();
        let nonce = entry.approval_nonce.clone();
        let path = dir.path().join("legacy.toml");
        let now = crate::timefmt::now_unix_ms().unwrap();
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.insert(entry, now).unwrap();
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let raw = raw
            .lines()
            .filter(|line| {
                !missing
                    .iter()
                    .any(|prefix| line.trim_start().starts_with(prefix))
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, raw).unwrap();
        let mut store = PendingApprovalStore::open(path).unwrap();
        let loaded = store.get(&nonce).unwrap().clone();
        let mut audit = test_audit_writer(&dir);
        let mut grant_persisted = false;
        let error = attest_and_persist(
            &mut store,
            &loaded,
            &[7; 32],
            &fixtures::standard_binding("default"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| {
                grant_persisted = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.entry_inconsistent");
        assert!(!grant_persisted);
        assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
    }

    #[test]
    fn a_gate_request_without_any_installation_term_is_inconsistent() {
        assert_gate_request_without_fields_is_inconsistent(&[
            "install_id =",
            "package_version =",
            "package_shasum =",
        ]);
    }

    #[test]
    fn a_gate_request_without_an_install_identity_is_inconsistent() {
        assert_gate_request_without_fields_is_inconsistent(&["install_id ="]);
    }

    #[test]
    fn a_gate_request_without_a_package_version_is_inconsistent() {
        assert_gate_request_without_fields_is_inconsistent(&["package_version ="]);

        let gate_kind = |package_version: String| ApprovalKind::ToolsetFirstInvokeGate {
            toolset_name: "my-toolset".to_owned(),
            install_id: "a".repeat(32),
            package_version,
            package_shasum: "d".repeat(64),
            capability: "sign-payment".to_owned(),
            destination: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
            asset: "XLM".to_owned(),
            amount_min_stroops: 0,
            amount_max_stroops: 1_000_000,
        };
        let at_limit = format!("1.0.0-{}", "a".repeat(58));
        assert_eq!(at_limit.len(), 64);
        crate::approval::toolset_grant::verify_toolset_gate_entry_terms(&gate_kind(at_limit))
            .unwrap();
        let over_limit = format!("1.0.0-{}", "a".repeat(59));
        assert_eq!(over_limit.len(), 65);
        let error =
            crate::approval::toolset_grant::verify_toolset_gate_entry_terms(&gate_kind(over_limit))
                .unwrap_err();
        assert_eq!(error.code(), "approval.entry_inconsistent");
    }

    #[test]
    fn a_gate_request_without_a_package_shasum_is_inconsistent() {
        assert_gate_request_without_fields_is_inconsistent(&["package_shasum ="]);
    }

    // ── The view subject and view digest ───────────────────────────────────

    fn copy_entry_frame(dst: &mut PendingApproval, src: &PendingApproval) {
        dst.approval_nonce.clone_from(&src.approval_nonce);
        dst.process_uid.clone_from(&src.process_uid);
        dst.created_at_unix_ms = src.created_at_unix_ms;
        dst.expires_at_unix_ms = src.expires_at_unix_ms;
    }

    /// An entry of the same kind as `entry` whose terms differ, so its
    /// subject differs; nonce, requester and lifetime are copied from
    /// `entry`.
    fn with_other_terms(kind: &str, entry: &PendingApproval) -> PendingApproval {
        let uid = process_uid_for_attestation().unwrap();
        let mut other = match kind {
            "PaymentSimulated" => fixtures::payment_pending(
                SOURCE,
                DEST,
                "XLM",
                9_000_000,
                None,
                100,
                1_234_567,
                uid,
                DEFAULT_TTL_MS,
            ),
            "X402Payment" => x402_entry(Some("pay.example.com")),
            "TrustlineSimulated" => fixtures::trustline_pending(
                SOURCE,
                "USDC",
                USDC_ISSUER,
                Some(5_000),
                100,
                42,
                uid,
                DEFAULT_TTL_MS,
            ),
            "ClaimSimulated" => fixtures::claim_pending(
                SOURCE,
                [0x0b; 32],
                Some(("XLM", 500)),
                100,
                1,
                uid,
                DEFAULT_TTL_MS,
            ),
            "ToolsetFirstInvokeGate" | "TrustlineClawbackOptIn" | "MppChargeSimulated" => {
                let mut other = entry.clone();
                match &mut other.kind {
                    ApprovalKind::ToolsetFirstInvokeGate {
                        amount_max_stroops, ..
                    } => *amount_max_stroops += 1,
                    ApprovalKind::TrustlineClawbackOptIn { code, .. } => *code = "EURC".to_owned(),
                    ApprovalKind::MppChargeSimulated {
                        prepared_artifact_hash,
                        ..
                    } => *prepared_artifact_hash = [0x33; 32],
                    _ => unreachable!(),
                }
                other
            }
            "RuleProposalSimulated" => {
                let (_, definition) = fixtures::rule_proposal_mutations()
                    .into_iter()
                    .find(|(label, _)| *label == "name")
                    .unwrap();
                PendingApproval::new_rule_proposal_pending(
                    "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                    "Test SDF Network ; September 2015".to_owned(),
                    "stellar:testnet".to_owned(),
                    definition,
                    "spend-daily".to_owned(),
                    process_uid_for_attestation().unwrap(),
                    DEFAULT_TTL_MS,
                )
                .unwrap()
            }
            other => panic!("no other-terms entry for {other}"),
        };
        copy_entry_frame(&mut other, entry);
        other
    }

    /// The subject an approval surface binds its page to is the subject the
    /// attestation, grant or consent of every kind binds: a page digest
    /// over it commits to exactly what the approve then attests.
    #[test]
    fn the_view_subject_is_what_the_attestation_binds() {
        let key = [0x42; 32];
        for (kind, entry) in every_attestable_kind() {
            let subject = super::super::approval_view_subject(&entry, &binding())
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("a.toml")).unwrap();
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let mut writer = test_audit_writer(&dir);
            let mut gate_digest = None;
            attest_and_persist(
                &mut store,
                &entry,
                &key,
                &binding(),
                Surface::Cli,
                ConsentAudit::Writer(&mut writer),
                ConsentAuthorization::Standard(&AttestedApprover::Local),
                |request, _| {
                    gate_digest = Some(super::super::attestation::compute_toolset_gate_digest(
                        request.toolset_name,
                        request.install_id,
                        request.package_version,
                        request.package_shasum,
                        request.capability,
                        request.destination,
                        request.asset,
                        request.amount_min_stroops,
                        request.amount_max_stroops,
                    ));
                    Ok(())
                },
            )
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
            if kind == "ToolsetFirstInvokeGate" {
                assert_eq!(
                    gate_digest,
                    Some(subject),
                    "{kind}: the grant binds the subject"
                );
                continue;
            }
            let stored = store.get(&entry.approval_nonce).unwrap();
            let blob = URL_SAFE_NO_PAD
                .decode(stored.attestation_blob_b64.as_deref().unwrap())
                .unwrap();
            let expected = compute_attestation_v4(
                &key,
                &binding(),
                &entry.approval_nonce,
                &subject,
                &entry.process_uid,
                &entry.attested_lifetime(),
                &AttestedApprover::Local,
            );
            assert_eq!(blob, expected, "{kind}: the attestation binds the subject");
        }
    }

    /// Every input of the view digest changes it, for every kind: the
    /// nonce, the kind and its subject, the requester, both lifetime fields,
    /// and the profile and chain of the binding.
    #[test]
    fn the_view_digest_covers_nonce_kind_subject_uid_lifetime_and_binding() {
        use super::super::approval_view_digest as digest;
        let entries = every_attestable_kind();
        let base_of = |entry: &PendingApproval| digest(entry, &binding()).unwrap();
        let (_, first) = &entries[0];
        let mut across_kinds = std::collections::HashSet::new();
        for (kind, entry) in &entries {
            let base = base_of(entry);
            let mut renonced = entry.clone();
            renonced.approval_nonce = "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
            let mut requester = entry.clone();
            requester.process_uid = format!("{}9", entry.process_uid);
            let mut created = entry.clone();
            created.created_at_unix_ms -= 1;
            let mut expires = entry.clone();
            expires.expires_at_unix_ms += 1;
            for (input, mutated) in [
                ("nonce", base_of(&renonced)),
                ("subject", base_of(&with_other_terms(kind, entry))),
                ("process uid", base_of(&requester)),
                ("created", base_of(&created)),
                ("expires", base_of(&expires)),
                (
                    "profile",
                    digest(
                        entry,
                        &crate::approval::AttestationBinding::new("b", "stellar:testnet"),
                    )
                    .unwrap(),
                ),
            ] {
                assert_ne!(base, mutated, "{kind}: the {input} changes the digest");
            }
            // An x402 subject exists only on the network its intent names, so
            // on another chain the digest is absent rather than different.
            let other_chain = digest(
                entry,
                &crate::approval::AttestationBinding::new(BINDING_PROFILE, "stellar:mainnet"),
            );
            match (*kind, other_chain) {
                ("X402Payment", Err(err)) => {
                    assert_eq!(err.code(), "approval.attestation_invalid", "{kind}");
                }
                (_, Ok(mutated)) => {
                    assert_ne!(base, mutated, "{kind}: the chain changes the digest");
                }
                (_, Err(err)) => panic!("{kind}: {err}"),
            }
            let mut same_frame = entry.clone();
            copy_entry_frame(&mut same_frame, first);
            assert!(
                across_kinds.insert(base_of(&same_frame)),
                "{kind}: the kind changes the digest"
            );
        }
    }

    /// The view digest is SHA-256 over the documented preimage, built field by
    /// field without the encoder it checks.
    #[test]
    fn the_view_digest_is_the_documented_preimage() {
        use super::super::{approval_view_digest, approval_view_subject};
        use sha2::{Digest as _, Sha256};

        let entry = make_entry(DEFAULT_TTL_MS);
        let binding = binding();
        let subject = approval_view_subject(&entry, &binding).unwrap();
        let mut preimage = b"stellar-agent-approval-view:v1".to_vec();
        for field in [
            entry.approval_nonce.as_bytes(),
            binding.profile_name.as_bytes(),
            binding.chain_id.as_bytes(),
            entry.kind.kind_name().as_bytes(),
        ] {
            preimage.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            preimage.extend_from_slice(field);
        }
        preimage.extend_from_slice(&subject);
        let uid = entry.process_uid.as_bytes();
        preimage.extend_from_slice(&u32::try_from(uid.len()).unwrap().to_be_bytes());
        preimage.extend_from_slice(uid);
        preimage.extend_from_slice(&entry.created_at_unix_ms.to_be_bytes());
        preimage.extend_from_slice(&entry.expires_at_unix_ms.to_be_bytes());
        let expected: [u8; 32] = Sha256::digest(&preimage).into();

        assert_eq!(approval_view_digest(&entry, &binding).unwrap(), expected);
    }

    /// A kind no approval surface approves, and an entry whose stored terms
    /// do not check, has no view subject and refuses with its own code.
    #[test]
    fn a_kind_without_a_view_subject_refuses_with_its_code() {
        use super::super::{approval_view_digest, approval_view_subject};
        let uid = process_uid_for_attestation().unwrap();
        let sign = PendingApproval::new_passkey_pending(
            [0x01; 32],
            vec![0; 32],
            "CAAAA...BBBBB".to_owned(),
            vec![0],
            [0x02; 32],
            "localhost".to_owned(),
            uid.clone(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let register = PendingApproval::new_register_passkey_pending(
            "CAAAA...BBBBB".to_owned(),
            vec![1, 2],
            [0x03; 32],
            "localhost".to_owned(),
            [0x04; 32],
            uid,
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let mut rejected = make_entry(DEFAULT_TTL_MS);
        rejected.kind = ApprovalKind::Rejected {
            original_kind_name: "PaymentSimulated".to_owned(),
        };
        let mut consumed = make_entry(DEFAULT_TTL_MS);
        consumed.kind = ApprovalKind::Consumed {
            original_kind_name: "PaymentSimulated".to_owned(),
            tx_hash: "ab".repeat(32),
            outcome: crate::approval::ConsumedOutcome::Confirmed,
        };
        let mut edited_rule = make_rule_proposal_entry(DEFAULT_TTL_MS);
        let ApprovalKind::RuleProposalSimulated {
            proposal_sha256, ..
        } = &mut edited_rule.kind
        else {
            unreachable!()
        };
        proposal_sha256[0] ^= 1;
        let mut edited_mpp = every_attestable_kind()
            .into_iter()
            .find(|(kind, _)| *kind == "MppChargeSimulated")
            .unwrap()
            .1;
        let ApprovalKind::MppChargeSimulated { amount, .. } = &mut edited_mpp.kind else {
            unreachable!()
        };
        *amount = "2000000".to_owned();
        let mut edited_envelope = make_entry(DEFAULT_TTL_MS);
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64, ..
        } = &mut edited_envelope.kind
        else {
            unreachable!()
        };
        *envelope_xdr_b64 = fixtures::payment_envelope(SOURCE, SOURCE, "XLM", 9, None, 100, 1);
        for (label, entry, code) in [
            ("SignWithPasskey", sign, "approval.wrong_kind"),
            ("RegisterPasskey", register, "approval.wrong_kind"),
            ("Rejected", rejected, "approval.rejected"),
            ("Consumed", consumed, "approval.consumed"),
            ("edited rule", edited_rule, "approval.entry_inconsistent"),
            ("edited MPP", edited_mpp, "approval.entry_inconsistent"),
            (
                "edited envelope",
                edited_envelope,
                "approval.entry_inconsistent",
            ),
        ] {
            let err = approval_view_subject(&entry, &binding()).unwrap_err();
            assert_eq!(err.code(), code, "{label}: {err}");
            let err = approval_view_digest(&entry, &binding()).unwrap_err();
            assert_eq!(err.code(), code, "{label}: {err}");
        }
    }

    /// The store holds another valid entry under the validated nonce, with
    /// the same requester and lifetime: the attest refuses before the row,
    /// so a surface that compared the validated copy never attests terms it
    /// did not compare.
    #[test]
    fn an_entry_replaced_since_validation_refuses_with_no_row() {
        let payment = make_entry(DEFAULT_TTL_MS);
        let rule = make_rule_proposal_entry(DEFAULT_TTL_MS);
        for (kind, stored) in [
            ("PaymentSimulated", payment),
            ("RuleProposalSimulated", rule),
        ] {
            let validated = with_other_terms(kind, &stored);
            assert!(
                super::super::approval_view_subject(&validated, &binding()).is_ok(),
                "{kind}: the validated copy holds a valid digest"
            );
            assert_ne!(validated.kind, stored.kind);
            let dir = TempDir::new().unwrap();
            let store_path = dir.path().join("a.toml");
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            store
                .insert(stored.clone(), stored.created_at_unix_ms)
                .unwrap();
            let err = attest_validated_copy(&dir, &mut store, &validated);
            assert_eq!(err.code(), "approval.presence_changed", "{kind}: {err}");
            assert!(consent_rows(&dir).is_empty(), "{kind}: no row is written");
            drop(store);
            assert!(
                still_pending(&store_path, &stored.approval_nonce),
                "{kind}: the stored entry stays pending"
            );
        }
    }
}
