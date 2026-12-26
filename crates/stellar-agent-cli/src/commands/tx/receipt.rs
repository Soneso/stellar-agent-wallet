//! `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge`: close a
//! submission record after reconciling it against the chain.
//!
//! `--acknowledge` records the operator's decision; clearing establishes no
//! chain outcome. A reported failure or missing transaction does not release
//! possible spending.
//!
//! An authenticated hold without a time bound can apply for as long as its
//! sequence stays unconsumed, so no endpoint or oracle report settles it. On
//! every network it stays clearable with both `--acknowledge` and
//! `--acknowledge-unbounded`, whatever its receipt records and whatever the
//! endpoint or the oracle reported before or during the clear. The clear row
//! records possible execution after unlinked untimed window entries stop counting.
//! It is written before capacity changes. A receipt
//! that records an outcome keeps it through the reconciliation; an
//! endpoint answer the reconciliation did not record on it, a `SUCCESS` or a
//! `NOT_FOUND` below the retention floor, is the clear row's `evidence`.
//!
//! # When this is needed
//!
//! A submission whose outcome never came back leaves a receipt behind and,
//! under a policy with a stateful criterion, a spending-window reservation
//! that counts against the operator's caps. `tx status` reconciles the
//! submission; a negative answer keeps its receipt and exposure. This verb
//! closes a record the operator has decided
//! about, and it reconciles first, so it decides on the chain's latest answer
//! rather than on the record as it was left.
//!
//! An absent receipt can be recovered from its authenticated reservation. A
//! reservation with a time bound is recovered only when the endpoint reports
//! `NOT_FOUND` and its submission ledger is below retention; an untimed one
//! is recovered on its hold. The recovered receipt records its provenance and
//! carries no approval metadata.
//!
//! # The decision
//!
//! The clear first selects its target from local state: the receipt, the
//! authenticated hold, and on either network the operation in
//! `sent_outcome_unknown` that the authenticated transaction lookup
//! identifies. That operation is the clear's target only when its
//! authenticated classic exposure names the envelope of the receipt being
//! cleared; the receipt's transaction hash alone selects nothing, and another
//! envelope's operation stays untouched. A receipt that disagrees with the
//! transaction recorded by its hold, accounting expiry or classic attempt
//! refuses with `submission.record_unavailable`.
//! An unreadable window refuses with its typed code. With `--acknowledge`,
//! the operation's cancellation preflight runs before audit writer
//! acquisition, including on interrupted-clear resumes.
//! A refused preflight leaves the audit log, queued rows, receipt and window
//! unchanged. A retained clear row and a cleared receipt allow cancellation
//! to resume without reconciliation only once the attempt's bound has passed
//! or the operator acknowledges an untimed attempt. A resumed cancellation
//! reports `reservation_released: false`.
//!
//! The selected exposure's opening protection then decides the rest, from
//! the selection `tx status` uses: the stored provenance of an operation
//! whose attempt exposed the transaction and names the envelope; mainnet for
//! any other mainnet exposure; and for any other testnet exposure, standard
//! only when nothing shows protection. Evidence of protection is a protected
//! current profile or stored profile file, an operation record, tombstone or
//! approval with protected provenance in the window, an authorization record
//! without an operation link, a stored recovery subject of the transaction, or
//! a witness anchor on the hold. Such an unlinked testnet exposure is
//! ambiguous and refused with `submission.not_clearable` before the
//! enablement check, any client and any request, whatever acknowledgements the
//! call carries, and nothing changes; a re-run under `--acknowledge` whose authenticated audit history
//! holds this envelope's clear row finishes that clear. The current profile
//! setting and the receipt never lower the selected protection.
//!
//! Under an untimed authenticated hold, a receipt already cleared by an
//! operator is otherwise refused with `submission.not_clearable`; every other receipt
//! state and every endpoint or oracle report go on to reconciliation, and the
//! clear needs `--acknowledge-unbounded` as well.
//!
//! Outside that resume, the record's own state comes first: a receipt recorded as
//! `success`, `reorged` or `cleared_by_operator`, or as `failed` under a held
//! reservation, is refused with `submission.not_clearable`.
//! With `--acknowledge`, a `cleared_by_operator` receipt, or an unheld
//! `success` or `reorged` receipt, linked to a `sent_outcome_unknown` operation
//! whose attempt's time bound is open refuses first with
//! `submission.still_pending`.
//! With `--acknowledge`, an unheld terminal receipt passes any operation preflight
//! before acquiring the writer to find an interrupted clear. Acquisition can drain queued
//! rows or return an audit error. Without a matching row a `success` or
//! `reorged` receipt is refused without reconciliation, release or marking,
//! and a `failed` one goes on to the endpoint. Then the chain: an endpoint
//! that reports `SUCCESS`, or `FAILED` for a held reservation, is refused the
//! same way and left for `tx status`, and so is an endpoint that cannot
//! answer, except that an HTTP 401 or 403 answer keeps
//! `network.rpc_credential_refused`. A protected exposure, every mainnet one and a protected testnet
//! one, first requires a verified enablement once its target is selected:
//! without one it refuses with `profile.protections_enablement_invalid` before
//! any client is built, and nothing is reconciled, released or written. A
//! profile whose current requirements are not protected cannot pass that
//! check, so it cannot clear a protected exposure. The enablement binds the
//! primary and oracle hosts, so the oracle it binds is asked as well and
//! refuses the clear the same way. Its `SUCCESS` refuses, and so does
//! its `FAILED` for a held reservation. So do an oracle that cannot answer
//! and one that does not report the exposure's chain, or under protection an
//! unsupported protocol, or whose identity cannot be read. An oracle client
//! that cannot be built refuses with its own error. A credential refusal
//! keeps its code, such as `network.rpc_credential_refused`, and any other
//! construction failure is `network.witness_unavailable`. Every oracle
//! precheck read ends by one deadline: the profile's submit timeout, counted
//! from before the clear's first endpoint request. A timeout no deadline can
//! represent refuses with `validation.config_invalid` before the receipt store
//! is opened, the audit writer is acquired or a request is sent.
//!
//! Without `--acknowledge` nothing is reconciled or written: the verb exits 1
//! with `submission.acknowledgement_required`, and the message names the next
//! step by the rules below. A hold, the latest accounting expiry or an exposed
//! classic attempt sets the time bound, in that order. Each counts as sent
//! regardless of the receipt's submitted mark or the operation's state. Only
//! when the window records none of them do the receipt's bound and submitted
//! mark decide. An untimed exposure recorded in the window needs both
//! acknowledgements on either network. A protected exposure also needs both
//! for an untimed sent receipt when the window records nothing. Any submission
//! with an open bound waits for the bound to pass or goes to `tx status`, also
//! an `ambiguous` or `failed` one and a hold without a receipt. Every other
//! record needs `--acknowledge`. So does an `ambiguous` receipt that carries
//! the accounting expiry of the verified window state and has no hold: it
//! clears without a wait.
//!
//! With `--acknowledge`, after any operation preflight, the verb acquires the audit writer, restores an
//! orphan's receipt from its reservation, reconciles the submission with the
//! pass `tx status` runs, re-reads the receipt and the reservation, and then:
//!
//! - **Receipt write failed.** Refused with `submission.record_unavailable`,
//!   naming the receipt-store error; run `tx status` again.
//! - **Receipt disagrees with reconciliation.** Refused with
//!   `submission.record_unavailable`; run `tx status` again.
//! - **Audit history lookup fails.** Refused with the verifier's code, such as
//!   `audit.chain_broken` for a broken chain, where the profile has an audit
//!   writer. The receipt remains clearable for a retry.
//! - **Endpoint failure.** A reconciliation read of the primary for an ordinary testnet exposure failed, and the reservation stood. Refused with
//!   `network.rpc_unreachable`, or `network.rpc_credential_refused` for an
//!   HTTP 401 or 403 answer, the codes `tx status` reports when the
//!   endpoint cannot be asked; nothing more changes. The legacy reconciliation pass sends no chain request for a protected exposure and keeps unexpired reservations pending.
//! - **Untimed hold.** Without `--acknowledge-unbounded`, refused with
//!   `submission.unbounded_exposure`. With it, the receipt is cleared and the
//!   hold's entries marked cleared whatever the receipt records; the clear row
//!   records the unbounded exposure. It records `reservation_released: true`
//!   only when an unlinked untimed window entry stops counting. Receipt
//!   bookkeeping linked to a bound signed intent carries no charge. The
//!   signed intent's charges and total-budget debits remain, so a hold of
//!   linked bookkeeping or total-budget rows alone records
//!   `reservation_released: false`. So does a hold accounting expiry ends
//!   during the clear's reconciliation.
//! - **Accounting disposition.** The verified spending window holds an
//!   accounting-expiry decision for the submission and no reservation for
//!   it, and the `ambiguous` receipt carries that decision's projection: its
//!   decision identifier and `release_code` `submission.accounting_expired`.
//!   The clear row records the code as `evidence`; it is an observation, not
//!   a chain outcome. A `release_code` on the receipt alone is display data,
//!   and such a receipt is decided by the rows below, as an unknown outcome.
//! - **Still able to apply.** A sent transaction whose bound remains open
//!   on this host's clock, with a `pending` or `ambiguous` receipt or an
//!   unheld `failed` receipt. Refused with `submission.still_pending`, naming
//!   the time bound. Nothing changes. If the window records the transaction
//!   while the clear runs, the clear refuses with the same code.
//! - **Outcome unknown.** `ambiguous` without evidence (retention window
//!   closed), `ambiguous` with a `release_code` the spending window does not
//!   bear out, `pending` or unheld `failed` with a passed time bound or none,
//!   or `pending` or `failed`, never sent and with no window record, each with
//!   the required acknowledgement flags. The receipt is cleared. A bounded
//!   hold keeps counting through its accounting horizon, so the output and
//!   the row carry `reservation_released: false`.
//!
//! During reconciliation, a `SUCCESS` on a bounded hold refuses the clear
//! with `submission.not_clearable`. A `FAILED` retains exposure; clearing
//! after the execution bound preserves its accounting horizon.
//!
//! # Why the acknowledgement is required
//!
//! The wallet cannot establish what became of the transaction: clearing is
//! the operator's judgement, made from a block explorer or a second endpoint,
//! and `--acknowledge` records that decision. An untimed transaction cleared
//! this way can still apply. Unlinked untimed window entries stop counting.
//! Bound signed-intent window legs keep their charge while the signed
//! envelope can still be submitted.
//!
//! # What it leaves behind
//!
//! The receipt is marked `cleared_by_operator`, not removed, so the envelope
//! keeps its idempotency anchor: a byte-identical resubmission of those exact
//! bytes is still recognised. That costs nothing in practice, because a
//! follow-up runs a fresh simulate whose fee moves the bytes. An audit row
//! names the state the clear replaced and any authenticated accounting
//! disposition. Clearing leaves any pending value-action row owed and keeps
//! spent approvals and total-budget debits. It establishes no chain outcome.
//! Unlinked untimed window entries stop counting. Bounded entries keep their horizon.
//! Classified bound signed-intent window legs still require witnessed ledger
//! expiry plus their admitted window, and a timelock schedule also requires its
//! terminal witness. Intents without an authenticated purpose or execution
//! bound never close and count indefinitely.
//! A `sent_outcome_unknown` operation bound to the receipt's envelope
//! becomes `cancelled` after the receipt mark, on either network. That commit records the last exposed attempt's `unknown`
//! native release: `CloseTime(max_time * 1000)` when timed, `Always` when untimed.
//! The operation record remains; clearing grants no retry under its business id.
//!
//! The row is written first, then the accounting transition, then the mark.
//! Operation cancellation follows the mark. A rerun after its write fails
//! performs no second accounting release or `submission_receipt_cleared` append.
//! A failed window generation commit can leave an `operation_transition` row.
//! A retry uses a fresh `CommitId`; the uncommitted row establishes no cancellation
//! or release. A clear of an
//! untimed hold stopped after its accounting transition leaves no hold: the
//! re-run, with both acknowledgements, finds the latest row with the unbounded
//! acknowledgement in the authenticated audit history and finishes the mark,
//! reporting the `reservation_released` value that row records. It needs no
//! window entry, so pruning does not strand it. A `success`, `failed` or
//! `reorged` receipt resumes before reconciliation.
//! For an exposure with established opening protection (a linked operation,
//! Mainnet, or ordinary Testnet), a `pending` or `ambiguous` receipt re-run first
//! passes endpoint and orphan-retention checks. Protected exposures also require
//! the oracle check; any of these checks can refuse the re-run.
//! A recovered receipt that records `success` resumes its interrupted clear
//! without them.
//!
//! An unlinked Testnet exposure whose origin is ambiguous follows a separate
//! resume path under `--acknowledge`.
//! After target selection, it finishes a clear whose row the authenticated
//! audit history holds for this envelope, before the enablement check, client
//! construction, or any endpoint or oracle request.
//! The operation preflight and audit-history read precede completion and can
//! refuse it. A recorded unbounded clear also requires `--acknowledge-unbounded`;
//! without a matching clear row, the call refuses with `submission.not_clearable`.
//!
//! # Concurrency
//!
//! Writing the audit rows needs the audit writer's exclusive lock. If an MCP
//! server holds that profile's writer, stop it, clear, and start it again.
//! The server acquires its writer when needed, including for V1 reservation
//! reconciliation during simulation. The registry normally retains it until
//! exit. A replaced-file refusal during acquisition marks it for eviction.
//! A later acquisition drops it once callers release it.
//!
//! # Output
//!
//! With `--output json` (the default): a JSON envelope wrapping `ClearData`.
//! With `--output table`: one `name: value` line per field of `ClearData`, or
//! the shared error line.
//!
//! # Exit codes
//!
//! - 0 on success.
//! - 1 without `--acknowledge`, on every refusal above, and on any failure,
//!   also when a completed clear cannot be printed.
//!
//! # Where each refusal comes from
//!
//! `submission.not_clearable`, `submission.still_pending` and
//! `submission.unbounded_exposure` are this verb's own: the record state the
//! local rule refuses, the chain answer that contradicts the operator, a
//! transaction that can still apply, and an untimed hold without the second
//! acknowledgement. The receipt store applies the local rule again when it is
//! asked to mark the receipt, but by then the verb has already passed it, so
//! a refusal from the store can only mean the record changed between the two
//! checks. That is a store condition rather than an operator one, and it is
//! reported as `submission.record_unavailable`, as are receipt writes and
//! operation state-transition refusals. Other window failures keep their submission codes.
//! An operation transition audit append failure keeps `audit.append_failed`.
//! Cancellation reports `audit.chain_key_unavailable` for a missing or poisoned writer.
//! Clearing an older attempt of a currently unknown operation fails preflight
//! with `submission.record_unavailable`. Cancellation requires the current attempt.

use std::num::NonZeroU64;

use clap::{Args, Subcommand};
use serde::Serialize;
use stellar_agent_core::audit_log::AuditEntry;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::profile::name::shell_word;
use stellar_agent_core::profile::receipt::{
    ReceiptStatus, ReceiptStore, ReleaseEvidence, SubmissionReceipt,
};
use stellar_agent_network::ReadOracle;
use stellar_agent_network::policy_state::{
    AccountingDecision, ClearForm, OperationId, OperationRecorder, OperationState, OperationStatus,
    PersistedWindowStore, ReconcileReport, ReportedAnswer, SubmissionHold, TransitionEvidence,
};
use stellar_agent_network::submit::checked_timeout_deadline;

use crate::commands::submission_record::RECONCILE_VERB;
use crate::common::help;
use crate::common::network::SUBMIT_TIMEOUT_FIELD;
use crate::common::profile_access::load_profile_or_synthesize_testnet;
use crate::common::render::{print_error, print_success, render_field_lines};
use crate::common::{ResolvedProfileName, resolve_profile_name};

/// Arguments for the `tx receipt` subcommand group.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct ReceiptArgs {
    /// The receipt subcommand to run.
    #[command(subcommand)]
    pub(crate) subcommand: ReceiptSubcommand,
}

/// Subcommands of `stellar-agent tx receipt`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub(crate) enum ReceiptSubcommand {
    /// Close the record of a transaction whose outcome stays unknown.
    ///
    /// Run `tx status` first and stop the MCP server. The wallet checks the chain once more and
    /// refuses when the transaction succeeded or its time limit has not passed. Closing the
    /// record does not cancel the transaction, and what counts against your rules stays counted.
    ///
    /// There is one exception: a transaction without a time limit whose spending the wallet
    /// still reserves. With both `--acknowledge` options its record can be closed even when the
    /// chain reports success. The reserved spending may then no longer count against limits per
    /// period, but limits on a total amount still count it.
    ///
    /// Without `--acknowledge` nothing is closed: the command says what it would close or why it
    /// refuses, and exits with code 1.
    Clear(ClearArgs),
}

/// Arguments for `tx receipt clear`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct ClearArgs {
    /// The `record.envelope_hash` that `tx status` shows, 64 lowercase hex characters.
    #[arg(value_name = "ENVELOPE_HASH")]
    pub(crate) envelope_hash: String,

    #[arg(long, value_name = "NAME", help = help::PROFILE_OR_TESTNET)]
    pub(crate) profile: Option<String>,

    /// Confirm that you want to close the record.
    #[arg(long)]
    pub(crate) acknowledge: bool,

    // Bound signed-intent legs and total-budget debits stay charged after an unbounded clear;
    // only the unlinked untimed window entries stop counting. Both flags also finish a recorded
    // unbounded clear.
    /// Also confirm that the transaction has no time limit and can still be applied later.
    /// The wallet says when it needs this.
    #[arg(long)]
    pub(crate) acknowledge_unbounded: bool,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    pub(crate) output: OutputFormat,
}

impl ReceiptArgs {
    /// The profile name this invocation operates on.
    pub(super) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            ReceiptSubcommand::Clear(a) => a.profile.as_deref(),
        }
    }
}

/// Success payload of `tx receipt clear`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
struct ClearData {
    /// The envelope hash that was cleared.
    envelope_hash: String,
    /// The transaction hash the cleared submission carried, redacted
    /// first-8-last-8.
    tx_hash_redacted: String,
    /// The receipt status the clear replaced.
    cleared_from: String,
    /// Whether a spending-window reservation was released.
    reservation_released: bool,
    /// Complete payment provenance carried by the receipt.
    #[serde(flatten)]
    destinations: stellar_agent_core::profile::receipt::DestinationFields,
}

impl ClearData {
    fn from_receipt(
        receipt: &SubmissionReceipt,
        tx_hash_redacted: String,
        cleared_from: String,
        reservation_released: bool,
    ) -> Self {
        Self {
            envelope_hash: receipt.envelope_hash.clone(),
            tx_hash_redacted,
            cleared_from,
            reservation_released,
            destinations: stellar_agent_core::profile::receipt::DestinationFields(
                receipt.destinations.clone(),
            ),
        }
    }
}

/// Non-empty target pair of an existing receipt and/or authenticated hold.
enum ClearTarget<'a> {
    ReceiptOnly(&'a SubmissionReceipt),
    HoldOnly(&'a SubmissionHold),
    Both(&'a SubmissionReceipt, &'a SubmissionHold),
}

impl<'a> ClearTarget<'a> {
    fn receipt(&self) -> Option<&'a SubmissionReceipt> {
        match self {
            Self::ReceiptOnly(r) | Self::Both(r, _) => Some(r),
            Self::HoldOnly(_) => None,
        }
    }

    fn hold(&self) -> Option<&'a SubmissionHold> {
        match self {
            Self::HoldOnly(h) | Self::Both(_, h) => Some(h),
            Self::ReceiptOnly(_) => None,
        }
    }
}

/// Runs the `tx receipt` subcommand group.
pub(crate) async fn run(args: &ReceiptArgs) -> i32 {
    match &args.subcommand {
        ReceiptSubcommand::Clear(a) => run_clear(a).await,
    }
}

async fn run_clear(args: &ClearArgs) -> i32 {
    if !stellar_agent_network::submission_flow::is_tx_hash(&args.envelope_hash) {
        print_error(
            &Envelope::err_raw(
                "validation.address_invalid",
                "ENVELOPE_HASH must be 64 lowercase hex characters",
            ),
            args.output,
        );
        return 1;
    }

    let resolved = resolve_profile_name(args.profile.as_deref());
    // Uses the same profile-loading origin rule as the value verbs so a
    // submission recorded on a synthesized testnet profile can be settled on
    // that profile.
    let (profile, origin) = match load_profile_or_synthesize_testnet(&resolved) {
        Ok(p) => p,
        Err(e) => {
            print_error(&Envelope::err_raw(e.code(), e.message()), args.output);
            return 1;
        }
    };

    let oracle_deadline = || {
        checked_timeout_deadline(profile.submit_timeout(), SUBMIT_TIMEOUT_FIELD).map_err(|e| {
            print_error(&Envelope::err(&e), args.output);
            1
        })
    };
    // Refused here, before a folder is created or a lock is taken. The clear
    // computes the deadline again when its time starts.
    if let Err(code) = oracle_deadline() {
        return code;
    }

    if let Err(e) = stellar_agent_network::keyring::init_platform_keyring_store() {
        print_error(&Envelope::err(&e), args.output);
        return 1;
    }

    let window = PersistedWindowStore::for_profile(&resolved.name);
    let scope = stellar_agent_network::policy_state::ChainScope::for_chain(profile.chain_id);
    if let Err(error) = window.require_chain_scope(&profile, &scope) {
        print_error(
            &Envelope::err_raw(error.submission_code(), error.to_string()),
            args.output,
        );
        return 1;
    }
    let receipts = match ReceiptStore::open(&resolved.name) {
        Ok(store) => store,
        Err(e) => {
            print_error(
                &Envelope::err_raw(
                    "submission.record_unavailable",
                    format!("the submission receipt store could not be opened: {e}"),
                ),
                args.output,
            );
            return 1;
        }
    };

    let existing = match receipts.get(&args.envelope_hash) {
        Ok(record) => record,
        Err(e) => {
            print_error(
                &Envelope::err_raw(
                    "submission.record_unavailable",
                    format!("the submission receipt store could not be read: {e}"),
                ),
                args.output,
            );
            return 1;
        }
    };
    let held = match open_reservation(&window, &profile, &args.envelope_hash, args.output) {
        Ok(held) => held,
        Err(code) => return code,
    };
    let target = match (&existing, &held) {
        (Some(record), Some(reservation)) => ClearTarget::Both(record, reservation),
        (Some(record), None) => ClearTarget::ReceiptOnly(record),
        (None, Some(reservation)) => ClearTarget::HoldOnly(reservation),
        (None, None) => {
            print_error(
                &Envelope::err_raw(
                    "submission.record_unavailable",
                    "no receipt or authenticated reservation exists for this envelope hash",
                ),
                args.output,
            );
            return 1;
        }
    };
    let recovered_identity = target
        .receipt()
        .is_none_or(|r| r.recovered_from_reservation);
    let recorded_transaction = || {
        window
            .recorded_transaction(&profile, &args.envelope_hash)
            .map_err(|error| {
                print_error(
                    &Envelope::err_raw(error.submission_code(), error.to_string()),
                    args.output,
                );
                1
            })
    };
    // The accounting decision comes from the verified window state, never from
    // the receipt's release code. The preview and the clear each read it: the
    // reconciliation between them can commit one.
    let verified_expiry = || {
        window
            .accounting_expiry_for(&profile, &args.envelope_hash)
            .map_err(|error| {
                print_error(
                    &Envelope::err_raw(
                        error.submission_code(),
                        format!("the spending-window file could not be read: {error}"),
                    ),
                    args.output,
                );
                1
            })
    };
    // Keep the selected bound through reconciliation even if it closes the hold.
    let (tx_hash, recorded_max_time) = match target {
        ClearTarget::ReceiptOnly(record) => match recorded_transaction() {
            Ok(Some(tx)) => (tx.tx_hash, Some(tx.max_time)),
            Ok(None) => (record.tx_hash.clone(), None),
            Err(code) => return code,
        },
        ClearTarget::Both(_, reservation) | ClearTarget::HoldOnly(reservation) => {
            if target.receipt().is_none()
                && (!stellar_agent_network::submission_flow::is_tx_hash(&reservation.tx_hash)
                    || stellar_strkey::ed25519::PublicKey::from_string(&reservation.source)
                        .is_err()
                    || reservation.sequence <= 0
                    || reservation.submission_ledger == 0)
            {
                print_error(
                    &Envelope::err_raw(
                        "submission.record_unavailable",
                        "the reservation has no complete submission identity",
                    ),
                    args.output,
                );
                return 1;
            }
            (reservation.tx_hash.clone(), Some(reservation.max_time))
        }
    };

    if let Some(record) = target.receipt()
        && let Err(refusal) = check_receipt_transaction(record, &tx_hash)
    {
        print_error(&refusal, args.output);
        return 1;
    }

    // An authenticated hold without an execution bound stays clearable with
    // both acknowledgements whatever its receipt records and whatever an
    // endpoint or oracle reports: its bytes can apply for as long as their
    // sequence stays unconsumed, so no report settles the exposure, and the
    // unauthenticated receipt cannot narrow the operator's decision.
    let unbounded_hold = held.as_ref().is_some_and(|hold| hold.max_time == 0);
    let op_clear = match pending_operation_clear(&window, &profile, &tx_hash, &args.envelope_hash) {
        Ok(clear) => clear,
        Err(envelope) => {
            print_error(&envelope, args.output);
            return 1;
        }
    };
    let op_context = |clear| OperationClearContext {
        window: &window,
        profile: &profile,
        tx_hash: &tx_hash,
        clear,
    };
    // The selected exposure's opening requirements, from the shared
    // selection status uses: a linked operation's stored provenance, mainnet,
    // or standard testnet without protection evidence. The current profile
    // setting and the receipt never lower them.
    let requirements = match stellar_agent_network::submission_flow::clear_requirements(
        &profile,
        &window,
        &tx_hash,
        &args.envelope_hash,
    ) {
        Ok(selection) => {
            if selection.ambiguous {
                return resolve_ambiguous_exposure(
                    args,
                    &resolved,
                    &profile,
                    origin,
                    &window,
                    &receipts,
                    existing.as_ref(),
                    held.as_ref(),
                    op_clear.map(op_context),
                );
            }
            selection.requirements
        }
        Err(error) => {
            print_error(
                &Envelope::err_raw(
                    error.submission_code(),
                    format!("the spending-window file could not be read: {error}"),
                ),
                args.output,
            );
            return 1;
        }
    };
    // A clear of a protected exposure is an operator decision the endpoints'
    // answers gate, so it runs only on a verified enablement, whose record
    // binds the primary and oracle hosts the clients below are built from. A
    // profile that cannot pass the check, such as one switched to standard
    // after the exposure opened protected, cannot clear it.
    if requirements.is_protected() {
        let refusal = match crate::commands::policy_engine::settlement_enablement(
            "tx receipt clear",
            &resolved,
            &profile,
            window.path(),
        ) {
            Ok(Some(_)) => None,
            Ok(None) => Some(Envelope::<()>::err(
                &stellar_agent_core::error::WalletError::Validation(
                    stellar_agent_core::error::ValidationError::ProtectionsEnablementInvalid {
                        binding: "mainnet_table",
                    },
                ),
            )),
            Err(refusal) => Some(refusal),
        };
        if let Some(refusal) = refusal {
            print_error(&refusal, args.output);
            return 1;
        }
    }
    let protected = requirements.is_protected();
    if args.acknowledge
        && let Some(record) = &existing
        && matches!(record.status, ReceiptStatus::ClearedByOperator)
        && let Some(clear) = op_clear
    {
        if let Err(envelope) = check_operation_clear(&resolved, op_context(clear)) {
            print_error(&envelope, args.output);
            return 1;
        }
        let writer = match stellar_agent_network::audit_acquisition::for_origin(
            &profile,
            &resolved.name,
            origin,
        ) {
            Ok(w) => w,
            Err(e) => {
                print_error(&Envelope::err(&e), args.output);
                return 1;
            }
        };
        if let Some(code) = finish_recorded_operation_clear(
            args,
            &resolved.name,
            writer.as_ref(),
            record,
            op_context(clear),
        ) {
            return code;
        }
    }

    // A clear of an untimed hold writes its row, marks the hold's entries
    // cleared, then marks the receipt. Interrupted after the transition, it
    // leaves an unmarked receipt and no hold. The row is the durable decision:
    // where the authenticated audit history holds this envelope's row with the
    // unbounded acknowledgement, the re-run finishes the mark on it with the
    // row's recorded release, reconciles nothing and writes no second
    // submission_receipt_cleared row.
    // An operation target passes its preflight before writer acquisition and
    // finishes cancellation after the mark. A receipt that records an
    // outcome is otherwise refused by the local rule below, so for it
    // the audit writer is acquired here, under `--acknowledge`, to look for
    // that row; a `pending` or `ambiguous` receipt is looked up once the
    // audit writer is acquired below.
    if args.acknowledge
        && held.is_none()
        && let Some(record) = &existing
        && matches!(
            record.status,
            ReceiptStatus::Success | ReceiptStatus::Failed { .. } | ReceiptStatus::Reorged
        )
    {
        if let Some(clear) = op_clear
            && let Err(envelope) = check_operation_clear(&resolved, op_context(clear))
        {
            print_error(&envelope, args.output);
            return 1;
        }
        let writer = match stellar_agent_network::audit_acquisition::for_origin(
            &profile,
            &resolved.name,
            origin,
        ) {
            Ok(w) => w,
            Err(e) => {
                print_error(&Envelope::err(&e), args.output);
                return 1;
            }
        };
        if let Some(code) = finish_recorded_unbounded_clear(
            args,
            &resolved,
            writer.as_ref(),
            &receipts,
            record,
            profile.chain_id.caip2_str(),
            op_clear.map(op_context),
        ) {
            return code;
        }
    }

    // The local rule, before anything is reconciled, released or marked.
    // With `--acknowledge`, an unheld terminal receipt passes any operation
    // preflight before acquiring the writer to find an interrupted clear. The
    // acquisition can drain queued rows or return an audit error. A `failed`
    // receipt without a hold proceeds to the endpoint check. Any other
    // receipt this rule refuses writes no clear row: a completed clear,
    // or a bounded receipt that records an outcome.
    if let Some(existing) = &existing
        && !clearable(&existing.status, held.as_ref())
    {
        let envelope = if matches!(existing.status, ReceiptStatus::ClearedByOperator) {
            already_cleared_refusal(&existing.status)
        } else {
            Envelope::<()>::err_raw(
                "submission.not_clearable",
                format!(
                    "a submission recorded as '{}' is not cleared by an operator; only a \
                     submission the endpoint cannot account for, one whose outcome is \
                     recorded as ambiguous, a failed one without an authenticated hold, and \
                     one whose authenticated hold has no time bound, are",
                    existing.status.label()
                ),
            )
        };
        print_error(&envelope, args.output);
        return 1;
    }

    // Then the chain. A bounded hold's chain answer is reconciliation's:
    // `tx status` reconciles the submission, and a negative answer keeps its
    // receipt and exposure. The endpoint is the only thing that can contradict
    // the operator. An endpoint that cannot answer is not a license to clear: a
    // transaction in flight is exactly the case in which the operator's
    // decision can be wrong.
    // One deadline bounds the oracle's identity and transaction precheck
    // reads by the profile's submit timeout, counted from before the first
    // endpoint request.
    let oracle_deadline = match oracle_deadline() {
        Ok(deadline) => deadline,
        Err(code) => return code,
    };
    let context = crate::common::network::profile_network_context(&profile);
    let client = match context.primary_client() {
        Ok(c) => c,
        Err(e) => {
            print_error(&Envelope::err(&e), args.output);
            return 1;
        }
    };
    // For a protected exposure the primary endpoint's answer is not the only
    // one that counts: the oracle the verified enablement binds is asked the
    // same question below, on the exposure's actual chain.
    let oracle = if protected {
        match context.oracle_client(&profile) {
            Ok(oracle) => oracle,
            Err(e) => {
                print_error(&Envelope::err(&e), args.output);
                return 1;
            }
        }
    } else {
        None
    };
    let chain = match client.get_transaction_status(&tx_hash).await {
        Ok(s) => s,
        Err(e) => {
            print_error(
                &primary_read_refusal(
                    "the endpoint could not say what became of this transaction, so the \
                     submission cannot be cleared",
                    &e,
                ),
                args.output,
            );
            return 1;
        }
    };
    // The endpoint and oracle are refused on the same terms. A FAILED for a
    // submission without a held reservation is an unauthenticated report
    // reconciliation records nothing on; it goes on to the acknowledged
    // unknown outcome and its time-bound guard rather than being refused here.
    let veto = if unbounded_hold {
        OracleVeto::Nothing
    } else if target.hold().is_none() {
        OracleVeto::Success
    } else {
        OracleVeto::SuccessAndFailure
    };
    if veto.refuses(&chain.status) {
        print_error(
            &settled_by_reconciliation(
                "the endpoint",
                &chain.status.to_lowercase(),
                &resolved,
                &tx_hash,
            ),
            args.output,
        );
        return 1;
    }

    // Only an oracle that reports the exposure's chain under its protocol rule
    // answers at all. The legacy reconciliation pass below sends no chain
    // request for a protected exposure.
    if let Some(oracle) = &oracle
        && let Err(refusal) = oracle_precheck(
            oracle,
            requirements,
            &resolved,
            &tx_hash,
            oracle_deadline,
            veto,
        )
        .await
    {
        print_error(&refusal, args.output);
        return 1;
    }

    // A bounded orphan is recovered only where the endpoint cannot answer
    // for it; an untimed one is the operator's to clear on its
    // authenticated hold.
    if recovered_identity && !unbounded_hold {
        let floor = match client.get_health().await {
            Ok(health) => health.oldest_ledger,
            Err(e) => {
                print_error(
                    &primary_read_refusal("the retention floor could not be checked", &e.into()),
                    args.output,
                );
                return 1;
            }
        };
        let submission_ledger = existing
            .as_ref()
            .map(|r| r.recorded_at_ledger)
            .or_else(|| held.as_ref().map(|r| r.submission_ledger));
        if chain.status != "NOT_FOUND"
            || !submission_ledger.is_some_and(|ledger| ledger > 0 && ledger < floor)
        {
            print_error(
                &Envelope::err_raw(
                    "submission.not_clearable",
                    "orphan recovery requires NOT_FOUND and a submission ledger below retention",
                ),
                args.output,
            );
            return 1;
        }
    }

    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            print_error(
                &Envelope::err_raw("wallet.clock_error", e.to_string()),
                args.output,
            );
            return 1;
        }
    };

    if !args.acknowledge {
        let releases = match window.operator_clear_releases(&profile, &args.envelope_hash) {
            Ok(releases) => releases,
            Err(error) => {
                print_error(
                    &Envelope::err_raw(
                        error.submission_code(),
                        format!("the spending-window file could not be read: {error}"),
                    ),
                    args.output,
                );
                return 1;
            }
        };
        let verified_decision = match verified_expiry() {
            Ok(decision) => decision,
            Err(code) => return code,
        };
        print_error(
            &acknowledgement_required(
                existing.as_ref(),
                held.as_ref(),
                verified_decision.as_deref(),
                &resolved,
                &tx_hash,
                now_ms,
                protected,
                recorded_max_time,
                releases,
            ),
            args.output,
        );
        return 1;
    }

    if let Some(clear) = op_clear
        && let Err(envelope) = check_operation_clear(&resolved, op_context(clear))
    {
        print_error(&envelope, args.output);
        return 1;
    }

    // Prove the audit writer is acquirable before the record is changed or
    // reconciled: the clear is only recorded if the rows that name it can be
    // written for a persisted profile. A synthesized profile attempts a keyed
    // open and can continue without a writer when the key or writer is
    // unavailable; a changed audit binding refuses before mutation.
    let audit_writer = match stellar_agent_network::audit_acquisition::for_origin(
        &profile,
        &resolved.name,
        origin,
    ) {
        Ok(w) => w,
        Err(e) => {
            print_error(&Envelope::err(&e), args.output);
            return 1;
        }
    };

    if held.is_none()
        && let Some(record) = &existing
        && let Some(code) = finish_recorded_unbounded_clear(
            args,
            &resolved,
            audit_writer.as_ref(),
            &receipts,
            record,
            context.chain_id.caip2_str(),
            op_clear.map(op_context),
        )
    {
        return code;
    }

    // An orphan's receipt is restored before the reconciliation runs. The
    // restored receipt is the durable checkpoint a re-run resumes from, and it
    // is what reconciliation records a retention-window answer on, so no
    // marker write on the window file is needed for it.
    if let ClearTarget::HoldOnly(held) = target {
        match receipts.recover_from_reservation(
            &held.id,
            &held.tx_hash,
            &held.source,
            held.sequence,
            held.max_time,
            held.submission_ledger,
            &held.destinations,
        ) {
            Ok(record) if clearable(&record.status, Some(held)) => {}
            Ok(_) => {
                print_error(
                    &Envelope::err_raw(
                        "submission.not_clearable",
                        "the receipt acquired a settled outcome during recovery",
                    ),
                    args.output,
                );
                return 1;
            }
            Err(e) => {
                print_error(
                    &Envelope::err_raw(
                        "submission.record_unavailable",
                        format!("the recovered receipt could not be written: {e}"),
                    ),
                    args.output,
                );
                return 1;
            }
        }
    }

    // Reconcile with the legacy pass `tx status` runs, which applies accounting
    // expiry before it considers any chain request.
    // For a mainnet exposure and a testnet one the exposure classification
    // keeps, the pass sends no chain request and keeps unexpired reservations
    // pending.
    let report = match window
        .reconcile_one(
            &profile,
            &client,
            Some(&receipts),
            &args.envelope_hash,
            now_ms,
        )
        .await
    {
        Ok(report) => report,
        Err(e) => {
            print_error(
                &Envelope::err_raw(
                    e.submission_code(),
                    format!("the submission could not be reconciled: {e}"),
                ),
                args.output,
            );
            return 1;
        }
    };
    let receipt = match receipts.get(&args.envelope_hash) {
        Ok(Some(record)) => record,
        Ok(None) => {
            print_error(
                &Envelope::err_raw(
                    "submission.record_unavailable",
                    "the submission receipt is missing after reconciliation",
                ),
                args.output,
            );
            return 1;
        }
        Err(e) => {
            print_error(
                &Envelope::err_raw(
                    "submission.record_unavailable",
                    format!("the submission receipt store could not be read: {e}"),
                ),
                args.output,
            );
            return 1;
        }
    };
    let held_now = match open_reservation(&window, &profile, &args.envelope_hash, args.output) {
        Ok(held) => held,
        Err(code) => return code,
    };
    // A submitter can expose the transaction before we acquire the audit
    // writer. A fresh clear must select its protection and operation again.
    if recorded_max_time.is_none() {
        match recorded_transaction() {
            Ok(Some(tx)) => {
                print_error(
                    &Envelope::err_raw(
                        "submission.still_pending",
                        format!(
                            "transaction {} was recorded while the clear ran. Run \
                         `{}` before clearing it again",
                            stellar_agent_network::redact_tx_hash(&tx.tx_hash),
                            status_command(&resolved, &tx.tx_hash),
                        ),
                    ),
                    args.output,
                );
                return 1;
            }
            Ok(None) => {}
            Err(code) => return code,
        }
    }
    // The receipt can change while the endpoints answer. Bind this read
    // to the transaction selected before the first request.
    if let Err(refusal) = check_receipt_transaction(&receipt, &tx_hash) {
        print_error(&refusal, args.output);
        return 1;
    }
    let verified_decision = match verified_expiry() {
        Ok(decision) => decision,
        Err(code) => return code,
    };

    let (evidence, exposure) = match clear_decision(
        &resolved,
        &receipt,
        &report,
        held_now.as_ref(),
        verified_decision.as_deref(),
        now_ms,
        protected,
        recorded_max_time,
        args.acknowledge_unbounded,
    ) {
        ClearDecision::Clear {
            evidence,
            unbounded_exposure,
        } => (evidence, unbounded_exposure),
        ClearDecision::Refuse(envelope) => {
            print_error(&envelope, args.output);
            return 1;
        }
    };

    commit_operator_clear(
        args,
        &resolved.name,
        &profile,
        audit_writer.as_ref(),
        &window,
        &receipts,
        &receipt,
        held_now.as_ref(),
        evidence,
        exposure,
        ClearMark::for_hold(held_now.as_ref()),
        context.chain_id.caip2_str(),
        op_clear.map(op_context),
    )
}

/// Computes any held accounting decision, records the clear row, applies the
/// decision, marks the receipt, cancels any linked operation, and renders the
/// result envelope.
#[allow(
    clippy::too_many_arguments,
    reason = "commits a decided clear across window, receipt, audit, and operation stores"
)]
fn commit_operator_clear(
    args: &ClearArgs,
    profile_name: &str,
    profile: &stellar_agent_core::profile::schema::Profile,
    audit_writer: Option<
        &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
    >,
    window: &PersistedWindowStore,
    receipts: &ReceiptStore,
    receipt: &SubmissionReceipt,
    held: Option<&SubmissionHold>,
    evidence: Option<ClearEvidence>,
    unbounded_exposure: bool,
    mark: ClearMark,
    chain_id: &str,
    op_clear: Option<OperationClearContext<'_>>,
) -> i32 {
    let decision = if held.is_some() {
        match window.operator_clear_decision(
            profile,
            &args.envelope_hash,
            args.acknowledge,
            args.acknowledge_unbounded,
        ) {
            Ok(decision) => Some(decision),
            Err(error) => {
                print_error(
                    &Envelope::err_raw(error.submission_code(), error.to_string()),
                    args.output,
                );
                return 1;
            }
        }
    } else {
        None
    };
    // Only the checked operator decision releases capacity, when it marks a
    // counted untimed window entry cleared. A bounded hold stays counted until
    // its accounting horizon, receipt bookkeeping linked to a bound signed
    // intent carries no charge while the signed intent's charges and
    // total-budget debits remain, and a hold accounting expiry ended during
    // reconciliation was not released by it.
    let reservation_released = decision
        .as_ref()
        .is_some_and(AccountingDecision::releases_capacity);
    let data = match record_and_mark_clear_with(
        profile_name,
        audit_writer,
        receipts,
        receipt,
        evidence,
        reservation_released,
        unbounded_exposure,
        mark,
        chain_id,
        || {
            if let Some(decision) = decision {
                window
                    .apply_accounting_decision(profile, decision)
                    .map_err(|error| {
                        Envelope::<()>::err_raw(error.submission_code(), error.to_string())
                    })?;
            }
            Ok(())
        },
    ) {
        Ok(data) => data,
        Err(envelope) => {
            print_error(&envelope, args.output);
            return 1;
        }
    };
    if let Some(ctx) = op_clear
        && let Err(envelope) = apply_operation_clear(profile_name, audit_writer, ctx)
    {
        print_error(&envelope, args.output);
        return 1;
    }
    print_success(
        &mut std::io::stdout(),
        data,
        args.output,
        render_field_lines,
    )
}

/// Records the clear, applies its checked accounting transition, and marks
/// the receipt `cleared_by_operator`, in that order.
///
/// 1. **Clear row.** Where the profile has an audit writer, the
///    `submission_receipt_cleared` row is appended unless retained history
///    already carries one for this submission. It records `evidence`,
///    whether capacity is released, and the unbounded acknowledgement, so the
///    operator's decision is durable before capacity changes. A failed append
///    or an unreadable history refuses, and nothing else changes.
/// 2. **Checked transition.** `apply` applies the accounting decision the
///    store checked against the authenticated hold. A refusal leaves the clear
///    row in place and the receipt clearable.
/// 3. **Mark.** The receipt is marked `cleared_by_operator` under the rule
///    `mark` names: under an untimed authenticated hold every state but an
///    earlier clear, without a hold also `Failed`, and otherwise only
///    a state the operator may clear. A failed mark leaves the receipt
///    clearable.
///
/// A re-run after a failure part-way finds the clear row already written and
/// writes none again. After a failed transition the hold stands and the
/// re-run applies it; after a failed mark of an untimed hold the hold is
/// released and the re-run finishes the mark on the row alone.
///
/// The history lookup and the row run under one guard of `audit_writer`, the
/// writer the caller acquired under the audit binding check of the profile's
/// origin. The lookup reads up to the writer's verified tip, so a clear row
/// appended to the file outside the writer does not stand in for the one this
/// clear writes.
///
/// `audit_writer` is `None` only for a synthesized profile whose writer could
/// not be acquired; nothing is recorded for it, no history is read, and the
/// receipt is marked.
///
/// # Errors
///
/// The refusal envelope: the audit error of a row that could not be written,
/// the verifier's `audit.*` code and message for a history that could not be
/// read, the store's refusal of the transition, or
/// `submission.record_unavailable` for a receipt that could not be marked.
#[allow(
    clippy::too_many_arguments,
    reason = "the clear binds its audit row, receipt, and checked accounting transition"
)]
fn record_and_mark_clear_with(
    profile_name: &str,
    audit_writer: Option<
        &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
    >,
    receipts: &ReceiptStore,
    receipt: &SubmissionReceipt,
    evidence: Option<ClearEvidence>,
    reservation_released: bool,
    unbounded_exposure: bool,
    mark: ClearMark,
    chain_id: &str,
    apply: impl FnOnce() -> Result<(), Envelope<()>>,
) -> Result<ClearData, Envelope<()>> {
    let cleared_from = receipt.status.label().to_owned();
    let tx_hash_redacted = stellar_agent_network::redact_tx_hash(&receipt.tx_hash);

    if let Some(audit) = audit_writer {
        with_guarded_clear_history(
            profile_name,
            audit,
            |writer| {
                stellar_agent_core::audit_log::reader::try_submission_receipt_cleared_exists(
                    writer,
                    &receipt.envelope_hash,
                )
            },
            |guard, already_recorded| {
                if !already_recorded {
                    let request_id = uuid::Uuid::new_v4().to_string();
                    let entry = AuditEntry::new_submission_receipt_cleared(
                        "tx receipt clear",
                        chain_id,
                        tx_hash_redacted.as_str(),
                        cleared_from.as_str(),
                        reservation_released,
                        unbounded_exposure,
                        evidence.map(|e| e.code().to_owned()),
                        Some(receipt.envelope_hash.clone()),
                        &request_id,
                    );
                    stellar_agent_network::audit_acquisition::append_strict(
                        guard,
                        profile_name,
                        entry,
                    )
                    .map_err(|e| Envelope::<()>::err(&e))?;
                }
                Ok(())
            },
        )?;
    }

    apply()?;

    let marked = match mark {
        ClearMark::UntimedHold => receipts.clear_unbounded_by_operator(&receipt.envelope_hash),
        ClearMark::BoundedHold => receipts.clear_by_operator(&receipt.envelope_hash),
        ClearMark::Unheld => receipts.clear_unheld_by_operator(&receipt.envelope_hash),
    };
    marked.map_err(|e| {
        Envelope::<()>::err_raw(
            "submission.record_unavailable",
            format!("the submission receipt could not be written: {e}"),
        )
    })?;

    Ok(ClearData::from_receipt(
        receipt,
        tx_hash_redacted,
        cleared_from,
        reservation_released,
    ))
}

/// Finishes the clear of an untimed hold that a run interrupted after its
/// accounting transition, and returns the exit code; `None` when the retained
/// history holds no such clear for `record`.
///
/// The decision is the envelope's latest clear row with the unbounded
/// acknowledgement, read through `audit_writer`; the output reports the
/// `reservation_released` value that row records. It needs no window entry,
/// so it holds after pruning removes the entries the clear marked. The
/// receipt is marked under the untimed rule, no second clear row is written,
/// and the second acknowledgement is required as on the run that wrote the
/// row. A synthesized profile without a writer records no row, so nothing is
/// finished on it.
/// An operation target passes its cancellation preflight before the mark and
/// completes cancellation after it; transition failures remain retryable.
fn finish_recorded_unbounded_clear(
    args: &ClearArgs,
    resolved: &ResolvedProfileName,
    audit_writer: Option<
        &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
    >,
    receipts: &ReceiptStore,
    record: &SubmissionReceipt,
    chain_id: &str,
    op_clear: Option<OperationClearContext<'_>>,
) -> Option<i32> {
    let writer = audit_writer?;
    let released = match unbounded_clear_recorded(&resolved.name, writer, &args.envelope_hash) {
        Ok(Some(released)) => released,
        Ok(None) => return None,
        Err(envelope) => {
            print_error(&envelope, args.output);
            return Some(1);
        }
    };
    if !args.acknowledge_unbounded {
        print_error(
            &Envelope::err_raw(
                "submission.unbounded_exposure",
                format!(
                    "the clear of untimed transaction {} is recorded and applied to its window \
                 entries; pass --acknowledge --acknowledge-unbounded to finish marking its receipt",
                    stellar_agent_network::redact_tx_hash(&record.tx_hash),
                ),
            ),
            args.output,
        );
        return Some(1);
    }
    if let Some(ctx) = op_clear
        && let Err(envelope) = check_operation_clear(resolved, ctx)
    {
        print_error(&envelope, args.output);
        return Some(1);
    }
    let data = match record_and_mark_clear_with(
        &resolved.name,
        Some(writer),
        receipts,
        record,
        None,
        released,
        true,
        ClearMark::UntimedHold,
        chain_id,
        || Ok(()),
    ) {
        Ok(data) => data,
        Err(envelope) => {
            print_error(&envelope, args.output);
            return Some(1);
        }
    };
    if let Some(ctx) = op_clear
        && let Err(envelope) = apply_operation_clear(&resolved.name, Some(writer), ctx)
    {
        print_error(&envelope, args.output);
        return Some(1);
    }
    Some(print_success(
        &mut std::io::stdout(),
        data,
        args.output,
        render_field_lines,
    ))
}

/// Prints the refusal of a clear whose exposure opened under unknown
/// protection, and returns exit code 1.
fn ambiguous_origin_refusal(output: OutputFormat) -> i32 {
    print_error(
        &Envelope::err_raw(
            "submission.not_clearable",
            "no retained operation links this submission, and its profile or spending window shows \
         protection, so the protection it opened under is unknown and it is not cleared by an \
         operator",
        ),
        output,
    );
    1
}

/// Resolves an ambiguous testnet exposure immediately after target selection,
/// before any enablement check, client construction, or fresh endpoint query.
///
/// No operation links the exposure, and its profile, stored profile file,
/// window or witness anchor shows protection, so its opening setting is
/// unknown and no acknowledgement makes a new clear the operator's to take.
/// The exception is a re-run under `--acknowledge` whose authenticated audit
/// history already holds this envelope's clear row: that decision already
/// committed, so this function finishes marking its receipt (and any recorded
/// hold release or operation transition) without consulting the endpoint.
/// Without an audit log no such row exists, so no writer is acquired.
#[allow(
    clippy::too_many_arguments,
    reason = "resuming a recorded clear needs the selected exposure stores and target"
)]
fn resolve_ambiguous_exposure(
    args: &ClearArgs,
    resolved: &ResolvedProfileName,
    profile: &stellar_agent_core::profile::schema::Profile,
    origin: stellar_agent_core::profile::loader::ProfileOrigin,
    window: &PersistedWindowStore,
    receipts: &ReceiptStore,
    existing: Option<&SubmissionReceipt>,
    held: Option<&stellar_agent_network::policy_state::SubmissionHold>,
    op_clear: Option<OperationClearContext<'_>>,
) -> i32 {
    if !args.acknowledge || !profile.audit_log_path.exists() {
        return ambiguous_origin_refusal(args.output);
    }
    if let Some(ctx) = op_clear
        && let Err(envelope) = check_operation_clear(resolved, ctx)
    {
        print_error(&envelope, args.output);
        return 1;
    }
    let writer =
        match stellar_agent_network::audit_acquisition::for_origin(profile, &resolved.name, origin)
        {
            Ok(Some(writer)) => writer,
            Ok(None) => return ambiguous_origin_refusal(args.output),
            Err(e) => {
                print_error(&Envelope::err(&e), args.output);
                return 1;
            }
        };
    resolve_ambiguous_with_writer(
        args, resolved, profile, &writer, window, receipts, existing, held, op_clear,
    )
}

/// Completes or refuses an ambiguous exposure once the keyed audit writer is
/// held, consulting verified audit history before touching any endpoint.
#[allow(
    clippy::too_many_arguments,
    reason = "resuming a recorded clear needs the selected exposure stores and writer"
)]
fn resolve_ambiguous_with_writer(
    args: &ClearArgs,
    resolved: &ResolvedProfileName,
    profile: &stellar_agent_core::profile::schema::Profile,
    writer: &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
    window: &PersistedWindowStore,
    receipts: &ReceiptStore,
    existing: Option<&SubmissionReceipt>,
    held: Option<&stellar_agent_network::policy_state::SubmissionHold>,
    op_clear: Option<OperationClearContext<'_>>,
) -> i32 {
    match clear_row_recorded(&resolved.name, writer, &args.envelope_hash) {
        Ok(true) => {}
        Ok(false) => return ambiguous_origin_refusal(args.output),
        Err(envelope) => {
            print_error(&envelope, args.output);
            return 1;
        }
    }
    if let Some(record) = existing
        && matches!(record.status, ReceiptStatus::ClearedByOperator)
    {
        if let Some(ctx) = op_clear
            && let Some(code) =
                finish_recorded_operation_clear(args, &resolved.name, Some(writer), record, ctx)
        {
            return code;
        }
        print_error(&already_cleared_refusal(&record.status), args.output);
        return 1;
    }
    if held.is_none()
        && let Some(record) = existing
        && let Some(code) = finish_recorded_unbounded_clear(
            args,
            resolved,
            Some(writer),
            receipts,
            record,
            profile.chain_id.caip2_str(),
            op_clear,
        )
    {
        return code;
    }
    let unbounded_released =
        match unbounded_clear_recorded(&resolved.name, writer, &args.envelope_hash) {
            Ok(recorded) => recorded,
            Err(envelope) => {
                print_error(&envelope, args.output);
                return 1;
            }
        };
    let Some(record) = existing else {
        print_error(
            &Envelope::err_raw(
                "submission.record_unavailable",
                "the submission receipt is missing for this recorded clear",
            ),
            args.output,
        );
        return 1;
    };
    if unbounded_released.is_some() && !args.acknowledge_unbounded {
        print_error(
            &Envelope::err_raw(
                "submission.unbounded_exposure",
                format!(
                    "the clear of untimed transaction {} is recorded; pass \
                 --acknowledge --acknowledge-unbounded to finish it",
                    stellar_agent_network::redact_tx_hash(&record.tx_hash),
                ),
            ),
            args.output,
        );
        return 1;
    }
    let mark = if unbounded_released.is_some() {
        ClearMark::UntimedHold
    } else {
        ClearMark::for_hold(held)
    };
    commit_operator_clear(
        args,
        &resolved.name,
        profile,
        Some(writer),
        window,
        receipts,
        record,
        held,
        None,
        unbounded_released.is_some(),
        mark,
        profile.chain_id.caip2_str(),
        op_clear,
    )
}

/// Authenticated `SentOutcomeUnknown` operation target for an operator clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OperationClear {
    operation_id: OperationId,
    attempt_index: u32,
    max_time: u64,
}

impl OperationClear {
    fn evidence(self) -> TransitionEvidence {
        TransitionEvidence {
            clear: Some(ClearForm::for_max_time(self.max_time)),
            ..TransitionEvidence::default()
        }
    }
}

/// Authenticated window context for checking and applying an operation clear.
#[derive(Clone, Copy)]
struct OperationClearContext<'a> {
    window: &'a PersistedWindowStore,
    profile: &'a stellar_agent_core::profile::schema::Profile,
    tx_hash: &'a str,
    clear: OperationClear,
}

/// Opaque guard returned by [`BEFORE_OPERATION_TRANSITION`] and held across the transition call.
#[cfg(test)]
type TransitionHookGuard = Box<dyn std::any::Any>;

/// Hook run before an operation transition in tests, optionally returning a guard to hold.
#[cfg(test)]
type BeforeOperationTransitionHook = Option<Box<dyn FnOnce() -> Option<TransitionHookGuard>>>;

#[cfg(test)]
thread_local! {
    /// Test-only hook invoked just before `OperationRecorder::transition` in `apply_operation_clear`.
    static BEFORE_OPERATION_TRANSITION: std::cell::RefCell<BeforeOperationTransitionHook> =
        const { std::cell::RefCell::new(None) };
}

/// Resolves the `SentOutcomeUnknown` operation for the transaction the window
/// records, or the receipt's transaction when the window records none.
/// The authenticated classic exposure must also name `envelope_hash`.
/// An unreadable window refuses with its typed code.
fn pending_operation_clear(
    window: &PersistedWindowStore,
    profile: &stellar_agent_core::profile::schema::Profile,
    tx_hash: &str,
    envelope_hash: &str,
) -> Result<Option<OperationClear>, Envelope<()>> {
    let Ok(hash) = stellar_agent_core::hex::decode_hex32(tx_hash) else {
        return Ok(None);
    };
    let progress = OperationStatus::new(window, profile)
        .submission_progress(&hash)
        .map_err(|error| {
            Envelope::<()>::err_raw(
                error.submission_code(),
                format!("the spending-window file could not be read: {error}"),
            )
        })?;
    Ok(progress
        .filter(|progress| {
            progress.operation.state == OperationState::SentOutcomeUnknown
                && progress.names_envelope(envelope_hash)
        })
        .map(|progress| OperationClear {
            operation_id: progress.operation.operation_id,
            attempt_index: progress.attempt,
            max_time: progress.max_time,
        }))
}

/// Maps an operation clear error to the refusal envelope, reporting state
/// refusals as `submission.record_unavailable`.
fn operation_clear_error(
    error: &stellar_agent_network::policy_state::WindowStoreError,
) -> Envelope<()> {
    match error {
        stellar_agent_network::policy_state::WindowStoreError::UnexpectedState { detail } => {
            Envelope::<()>::err_raw("submission.record_unavailable", detail.clone())
        }
        other => Envelope::<()>::err_raw(other.submission_code(), other.to_string()),
    }
}

/// Checks, without writing, that any time bound of the attempt has passed and that the transition
/// of the target operation to `Cancelled` would be accepted.
fn check_operation_clear(
    resolved: &ResolvedProfileName,
    ctx: OperationClearContext<'_>,
) -> Result<(), Envelope<()>> {
    if let Some(max_time) = NonZeroU64::new(ctx.clear.max_time) {
        let now_ms = stellar_agent_core::timefmt::now_unix_ms()
            .map_err(|error| crate::commands::policy_engine::clock_refusal(&error))?;
        if bound_is_open(max_time, now_ms) {
            return Err(open_bound_refusal(resolved, ctx.tx_hash, max_time));
        }
    }
    OperationStatus::new(ctx.window, ctx.profile)
        .check_transition(
            ctx.clear.operation_id,
            Some(ctx.clear.attempt_index),
            OperationState::Cancelled,
            &ctx.clear.evidence(),
        )
        .map_err(|error| operation_clear_error(&error))
}

/// Transitions the target operation to `Cancelled` through `OperationRecorder::transition`.
fn apply_operation_clear(
    profile_name: &str,
    audit_writer: Option<
        &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
    >,
    ctx: OperationClearContext<'_>,
) -> Result<(), Envelope<()>> {
    let audit = audit_writer.ok_or_else(|| {
        Envelope::<()>::err(
            &stellar_agent_network::audit_acquisition::writer_open_failed(profile_name),
        )
    })?;
    let mut guard = lock_audit_writer(profile_name, audit)?;
    let request_id = uuid::Uuid::new_v4().to_string();
    let mut recorder = OperationRecorder::new(ctx.window, ctx.profile, &mut *guard, request_id);
    #[cfg(test)]
    let _transition_guard =
        BEFORE_OPERATION_TRANSITION.with(|slot| slot.borrow_mut().take().and_then(|hook| hook()));
    recorder
        .transition(
            ctx.clear.operation_id,
            Some(ctx.clear.attempt_index),
            OperationState::Cancelled,
            &ctx.clear.evidence(),
        )
        .map(|_| ())
        .map_err(|error| operation_clear_error(&error))
}

/// Finishes cancelling a `SentOutcomeUnknown` operation whose receipt clear
/// row and mark already committed, and returns the exit code; `None` without a
/// writer or a clear row in its history.
///
/// Cancellation permanently ends the business operation. Its authenticated unknown exposure
/// remains eligible for checked status recovery, and clear alone never releases its pair.
fn finish_recorded_operation_clear(
    args: &ClearArgs,
    profile_name: &str,
    audit_writer: Option<
        &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
    >,
    record: &SubmissionReceipt,
    op_clear: OperationClearContext<'_>,
) -> Option<i32> {
    let writer = audit_writer?;
    match clear_row_recorded(profile_name, writer, &args.envelope_hash) {
        Ok(true) => {}
        Ok(false) => return None,
        Err(envelope) => {
            print_error(&envelope, args.output);
            return Some(1);
        }
    }
    if ClearForm::for_max_time(op_clear.clear.max_time) == ClearForm::Untimed
        && !args.acknowledge_unbounded
    {
        print_error(
            &Envelope::err_raw(
                "submission.unbounded_exposure",
                format!(
                    "the clear of untimed transaction {} is recorded; pass \
                 --acknowledge --acknowledge-unbounded to finish cancelling its operation",
                    stellar_agent_network::redact_tx_hash(&record.tx_hash),
                ),
            ),
            args.output,
        );
        return Some(1);
    }
    if let Err(envelope) = apply_operation_clear(profile_name, Some(writer), op_clear) {
        print_error(&envelope, args.output);
        return Some(1);
    }
    Some(print_success(
        &mut std::io::stdout(),
        ClearData::from_receipt(
            record,
            stellar_agent_network::redact_tx_hash(&record.tx_hash),
            record.status.label().to_owned(),
            false,
        ),
        args.output,
        render_field_lines,
    ))
}

/// Locks `audit_writer` and maps mutex poisoning to the audit open refusal envelope.
fn lock_audit_writer<'a>(
    profile_name: &str,
    audit_writer: &'a std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
) -> Result<std::sync::MutexGuard<'a, stellar_agent_core::audit_log::AuditWriter>, Envelope<()>> {
    audit_writer.lock().map_err(|_| {
        Envelope::<()>::err(
            &stellar_agent_network::audit_acquisition::writer_open_failed(profile_name),
        )
    })
}

/// Runs a verified audit-history lookup under the lock of `audit_writer` and
/// passes the guard and the result to `after`.
fn with_guarded_clear_history<T, R>(
    profile_name: &str,
    audit_writer: &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
    lookup: impl FnOnce(
        &stellar_agent_core::audit_log::AuditWriter,
    ) -> Result<T, stellar_agent_core::audit_log::AuditLogIntegrityError>,
    after: impl FnOnce(&mut stellar_agent_core::audit_log::AuditWriter, T) -> Result<R, Envelope<()>>,
) -> Result<R, Envelope<()>> {
    let mut guard = lock_audit_writer(profile_name, audit_writer)?;
    let found =
        lookup(&guard).map_err(|error| Envelope::err_raw(error.wire_code(), error.to_string()))?;
    after(&mut guard, found)
}

/// Checks whether the retained audit history holds a clear row for `envelope_hash`.
fn clear_row_recorded(
    profile_name: &str,
    audit_writer: &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
    envelope_hash: &str,
) -> Result<bool, Envelope<()>> {
    with_guarded_clear_history(
        profile_name,
        audit_writer,
        |writer| {
            stellar_agent_core::audit_log::reader::try_submission_receipt_cleared_exists(
                writer,
                envelope_hash,
            )
        },
        |_, recorded| Ok(recorded),
    )
}

/// Builds the refusal envelope for an untimed exposure without `--acknowledge-unbounded`.
fn unbounded_exposure_refusal(receipt: &SubmissionReceipt) -> Envelope<()> {
    Envelope::<()>::err_raw(
        "submission.unbounded_exposure",
        format!(
            "transaction {} carries no time bound and can apply for as long as \
             sequence {} of its source stays unconsumed; clearing stops counting only its \
             unlinked untimed window entries. Pass --acknowledge --acknowledge-unbounded to \
             clear it and record that exposure",
            stellar_agent_network::redact_tx_hash(&receipt.tx_hash),
            receipt.sequence,
        ),
    )
}

/// The `reservation_released` value of this envelope's latest clear row with
/// the unbounded acknowledgement, or `None` without one, read under one guard
/// of `audit_writer` up to its verified tip.
///
/// # Errors
///
/// The refusal envelope for a writer that cannot be locked, and the
/// verifier's `audit.*` code and message for a history that cannot be read.
fn unbounded_clear_recorded(
    profile_name: &str,
    audit_writer: &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
    envelope_hash: &str,
) -> Result<Option<bool>, Envelope<()>> {
    with_guarded_clear_history(
        profile_name,
        audit_writer,
        |writer| {
            stellar_agent_core::audit_log::reader::try_unbounded_submission_receipt_cleared(
                writer,
                envelope_hash,
            )
        },
        |_, recorded| Ok(recorded),
    )
}

/// Reads the reservation the window file holds pending for `envelope_hash`,
/// or prints the read failure in `output` and returns the exit code.
fn open_reservation(
    window: &PersistedWindowStore,
    profile: &stellar_agent_core::profile::schema::Profile,
    envelope_hash: &str,
    output: OutputFormat,
) -> Result<Option<stellar_agent_network::policy_state::SubmissionHold>, i32> {
    match window.pending_reservations(profile) {
        Ok(open) => Ok(open.into_iter().find(|r| r.id == envelope_hash)),
        Err(e) => {
            print_error(
                &Envelope::err_raw(
                    e.submission_code(),
                    format!("the spending-window file could not be read: {e}"),
                ),
                output,
            );
            Err(1)
        }
    }
}

/// Refuses a receipt that names another transaction than `tx_hash`, the one
/// the window records for its envelope.
fn check_receipt_transaction(
    receipt: &SubmissionReceipt,
    tx_hash: &str,
) -> Result<(), Envelope<()>> {
    if receipt.tx_hash != tx_hash {
        return Err(Envelope::err_raw(
            "submission.record_unavailable",
            format!(
                "the receipt names transaction {} but the recorded transaction is {}, so \
                 the submission is not cleared",
                stellar_agent_network::redact_tx_hash(&receipt.tx_hash),
                stellar_agent_network::redact_tx_hash(tx_hash),
            ),
        ));
    }
    Ok(())
}

/// What the clear row records as `evidence`. Neither kind establishes a
/// chain outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClearEvidence {
    /// The accounting disposition the verified window state committed.
    Disposition(ReleaseEvidence),
    /// The endpoint's answer this run's reconciliation did not record, because
    /// the receipt of an untimed hold keeps its recorded outcome.
    Answer(ReportedAnswer),
}

impl ClearEvidence {
    /// The wire code the clear row carries.
    fn code(self) -> &'static str {
        match self {
            Self::Disposition(evidence) => evidence.code(),
            Self::Answer(answer) => answer.code(),
        }
    }
}

/// What the clear does with a reconciled submission.
#[derive(Debug)]
enum ClearDecision {
    /// Clear the receipt. `evidence` describes its accounting disposition or
    /// the endpoint's unrecorded answer; neither an observation nor
    /// accounting expiry establishes chain failure.
    Clear {
        /// What the clear row records as `evidence`.
        evidence: Option<ClearEvidence>,
        /// Whether the operator acknowledged that the untimed bytes can still
        /// apply after unlinked untimed window entries stop counting.
        unbounded_exposure: bool,
    },
    /// Refuse with this envelope; nothing more changes.
    Refuse(Envelope<()>),
}

/// Which receipt rule marks a clear, by the authenticated hold the clear
/// acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClearMark {
    /// An untimed hold: every state but an earlier clear.
    UntimedHold,
    /// A bounded hold: the states [`ReceiptStatus::is_operator_clearable`]
    /// names.
    BoundedHold,
    /// No hold: the states
    /// [`ReceiptStatus::is_operator_clearable_without_hold`] names.
    Unheld,
}

impl ClearMark {
    /// The rule for a clear of a submission whose authenticated hold is
    /// `held`.
    fn for_hold(held: Option<&SubmissionHold>) -> Self {
        match held {
            Some(hold) if hold.max_time == 0 => Self::UntimedHold,
            Some(_) => Self::BoundedHold,
            None => Self::Unheld,
        }
    }
}

/// Whether the operator may clear a receipt in `status` whose authenticated
/// hold is `held`: any state but an earlier clear under an untimed hold, the
/// states [`ReceiptStatus::is_operator_clearable`] names under a bounded hold,
/// and also `Failed` without a hold. A `Failed` status settles nothing on its
/// own: it can record an unauthenticated endpoint report or an attempt that
/// was never sent. Without a hold the clear releases no counted exposure.
fn clearable(status: &ReceiptStatus, held: Option<&SubmissionHold>) -> bool {
    match ClearMark::for_hold(held) {
        ClearMark::UntimedHold => status.is_clearable_with_unbounded_hold(),
        ClearMark::BoundedHold => status.is_operator_clearable(),
        ClearMark::Unheld => status.is_operator_clearable_without_hold(),
    }
}

/// Why a sent transaction can still apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenBound {
    /// No time bound ends it, so its clear needs `--acknowledge-unbounded`.
    Untimed,
    /// Its bound, in Unix seconds, has not passed, so its clear waits.
    Until(NonZeroU64),
}

/// The open bound of a submission at `now_ms`; `None` for an unsent one, after
/// the bound, and for an untimed receipt of an unprotected exposure that the
/// window does not record.
///
/// The bound of the hold comes first, then `recorded_max_time`, the one the
/// window recorded when the transaction was selected. Both count as sent even
/// if the receipt lacks the mark, and a zero needs the second flag on every
/// network. Only without them do the bound and the sent mark of the receipt
/// decide.
fn open_bound(
    receipt: Option<&SubmissionReceipt>,
    held: Option<&SubmissionHold>,
    recorded_max_time: Option<u64>,
    protected: bool,
    now_ms: u64,
) -> Option<OpenBound> {
    let recorded = held.map(|hold| hold.max_time).or(recorded_max_time);
    let max_time = recorded.or_else(|| {
        receipt
            .filter(|receipt| receipt.submitted)
            .map(|receipt| receipt.max_time)
    })?;
    match NonZeroU64::new(max_time) {
        Some(max_time) => bound_is_open(max_time, now_ms).then_some(OpenBound::Until(max_time)),
        None => (protected || recorded.is_some()).then_some(OpenBound::Untimed),
    }
}

/// Whether `receipt` carries the projection of the accounting-expiry decision
/// `decision_id`.
///
/// Projection gives an open receipt the accounting code and leaves every other
/// status and its code in place, so only an open receipt needs the code.
fn carries_projection(receipt: &SubmissionReceipt, decision_id: &str) -> bool {
    receipt.settlement_decision_id.as_deref() == Some(decision_id)
        && (!matches!(
            receipt.status,
            ReceiptStatus::Pending | ReceiptStatus::Ambiguous
        ) || (receipt.status == ReceiptStatus::Ambiguous
            && receipt.release_code == Some(ReleaseEvidence::AccountingExpired)))
}

/// Whether an accounting expiry ended the hold of this submission, so that its
/// clear waits for no time bound.
///
/// `verified_decision` is the decision the verified window state holds. The
/// release code on the receipt alone never shortens the wait.
fn ended_by_accounting_expiry(
    receipt: &SubmissionReceipt,
    held: Option<&SubmissionHold>,
    verified_decision: Option<&str>,
) -> bool {
    held.is_none()
        && receipt.status == ReceiptStatus::Ambiguous
        && verified_decision.is_some_and(|decision_id| carries_projection(receipt, decision_id))
}

/// Whether a transaction with the bound `max_time`, in Unix seconds, can still
/// apply at `now_ms`. The bound itself is included.
fn bound_is_open(max_time: NonZeroU64, now_ms: u64) -> bool {
    now_ms / 1_000 <= max_time.get()
}

/// The command that reconciles `tx_hash` under the `resolved` profile.
///
/// A name from the option or the environment variable is always written,
/// because the variable can change. Without an explicit name the command has
/// no `--profile`: `tx status` then resolves the same profile, also when no
/// file stores it, whereas a named profile needs a file. The name is quoted
/// for a POSIX shell, so a message puts the command between backticks.
fn status_command(resolved: &ResolvedProfileName, tx_hash: &str) -> String {
    let command = format!("{RECONCILE_VERB} {tx_hash}");
    if resolved.source.is_explicit() {
        format!("{command} --profile {}", shell_word(&resolved.name))
    } else {
        command
    }
}

/// The refusal for a transaction whose time bound is open.
fn open_bound_refusal(
    resolved: &ResolvedProfileName,
    tx_hash: &str,
    max_time: NonZeroU64,
) -> Envelope<()> {
    Envelope::<()>::err_raw(
        "submission.still_pending",
        format!(
            "transaction {} can still apply: its time bound (maxTime {}) has not passed on \
             this host's clock; wait for the bound to pass and run `{}`. \
             Accounting remains charged through each affected spending window",
            stellar_agent_network::redact_tx_hash(tx_hash),
            max_time,
            status_command(resolved, tx_hash),
        ),
    )
}

/// Refuses a second clear on a submission already cleared by an operator.
fn already_cleared_refusal(status: &ReceiptStatus) -> Envelope<()> {
    Envelope::<()>::err_raw(
        "submission.not_clearable",
        format!(
            "a submission recorded as '{}' is already cleared by an operator",
            status.label()
        ),
    )
}

/// Applies the decision table to the receipt as reconciliation left it.
///
/// `held_now` is the reservation the window holds for the submission after
/// reconciliation, and `now_ms` the host clock.
///
/// An untimed held reservation is decided on the operator's acknowledgements
/// alone once the receipt and its reconciliation agree: a reported success or
/// failure, an accounting observation, and a missing transaction all leave its
/// exposure open. A receipt that keeps its recorded outcome carries
/// the endpoint's unrecorded answer into the clear row as `evidence`.
///
/// An orphan's receipt restored under the retention rule is `Ambiguous`
/// without evidence, so it is cleared with an unknown outcome.
///
/// `verified_decision` is the accounting-expiry decision the verified window
/// state holds for the submission. Only that decision, projected onto the
/// receipt, makes the clear row's evidence `submission.accounting_expired`; a
/// release code on the receipt alone is display data and no evidence.
///
/// [`open_bound`] selects the time bound from the hold, the bound recorded when
/// the transaction was selected, and the receipt.
#[allow(
    clippy::too_many_arguments,
    reason = "the decision reads the receipt, its reconciliation, and the authenticated records"
)]
fn clear_decision(
    resolved: &ResolvedProfileName,
    receipt: &SubmissionReceipt,
    report: &ReconcileReport,
    held_now: Option<&SubmissionHold>,
    verified_decision: Option<&str>,
    now_ms: u64,
    protected: bool,
    recorded_max_time: Option<u64>,
    acknowledge_unbounded: bool,
) -> ClearDecision {
    // A terminal receipt report is not operator-clearable under a bounded hold,
    // and a receipt already cleared by an operator is never clearable again.
    if !clearable(&receipt.status, held_now) {
        return ClearDecision::Refuse(
            if matches!(receipt.status, ReceiptStatus::ClearedByOperator) {
                already_cleared_refusal(&receipt.status)
            } else {
                settled_by_reconciliation(
                    "reconciliation",
                    receipt.status.label(),
                    resolved,
                    &receipt.tx_hash,
                )
            },
        );
    }
    if let Some(error) = &report.receipt_write_error {
        return ClearDecision::Refuse(Envelope::<()>::err_raw(
            "submission.record_unavailable",
            format!(
                "the reconciled outcome of this submission could not be recorded on its receipt: \
                 {error}; run `{}` again",
                status_command(resolved, &receipt.tx_hash)
            ),
        ));
    }
    // The receipt must carry the projection of every authenticated decision:
    // the one this run committed and the one the verified window state holds.
    if report.settled.iter().any(|settled| {
        settled.envelope_hash == receipt.envelope_hash
            && (!carries_projection(receipt, &settled.decision_id)
                || verified_decision != Some(settled.decision_id.as_str()))
    }) || verified_decision.is_some_and(|decision_id| !carries_projection(receipt, decision_id))
        || report.unrecorded.iter().any(|unrecorded| {
            unrecorded.envelope_hash == receipt.envelope_hash
                && unrecorded.recorded != receipt.status
        })
    {
        return ClearDecision::Refuse(Envelope::<()>::err_raw(
            "submission.record_unavailable",
            format!(
                "the submission receipt disagrees with its reconciliation; \
                 run `{}` again",
                status_command(resolved, &receipt.tx_hash)
            ),
        ));
    }
    // The clear row records an accounting expiry as the disposition; it creates
    // no definitive chain outcome row.
    if ended_by_accounting_expiry(receipt, held_now, verified_decision) {
        return ClearDecision::Clear {
            evidence: Some(ClearEvidence::Disposition(
                ReleaseEvidence::AccountingExpired,
            )),
            unbounded_exposure: false,
        };
    }
    // A reservation the endpoint could not answer for stood: nothing about
    // the transaction was established, so nothing is cleared on it.
    if report.kept_pending > 0
        && let Some(failure) = &report.endpoint_failure
    {
        return ClearDecision::Refuse(Envelope::<()>::err(
            &stellar_agent_core::error::WalletError::Network(failure.to_network_error()),
        ));
    }
    match open_bound(
        Some(receipt),
        held_now,
        recorded_max_time,
        protected,
        now_ms,
    ) {
        Some(OpenBound::Untimed) if !acknowledge_unbounded => {
            ClearDecision::Refuse(unbounded_exposure_refusal(receipt))
        }
        Some(OpenBound::Untimed) => ClearDecision::Clear {
            evidence: report
                .unrecorded
                .iter()
                .find(|unrecorded| unrecorded.envelope_hash == receipt.envelope_hash)
                .map(|unrecorded| ClearEvidence::Answer(unrecorded.answer)),
            unbounded_exposure: true,
        },
        Some(OpenBound::Until(max_time)) => {
            ClearDecision::Refuse(open_bound_refusal(resolved, &receipt.tx_hash, max_time))
        }
        // The outcome is unknown and nothing more can establish it: the
        // operator's acknowledgement decides.
        None => ClearDecision::Clear {
            evidence: None,
            unbounded_exposure: false,
        },
    }
}

/// The oracle reports that refuse a clear, by the submission's
/// authenticated hold. The endpoint's own answer is refused on the same
/// terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OracleVeto {
    /// An untimed hold: no report settles its exposure.
    Nothing,
    /// No hold: a `FAILED` report is unauthenticated and settles nothing,
    /// so only `SUCCESS` refuses.
    Success,
    /// A bounded hold: `SUCCESS` and `FAILED` both refuse the clear.
    SuccessAndFailure,
}

impl OracleVeto {
    /// Whether the oracle's `status` refuses the clear.
    fn refuses(self, status: &str) -> bool {
        match self {
            Self::Nothing => false,
            Self::Success => status == "SUCCESS",
            Self::SuccessAndFailure => status == "SUCCESS" || status == "FAILED",
        }
    }
}

/// Checks that the oracle serves the actual chain of the selected exposure's
/// `requirements` under their protocol rule, and asks it what became of
/// `tx_hash`, both reads bounded by `deadline`. Only this check asks the
/// oracle: the legacy reconciliation pass that follows sends no chain request
/// for a protected exposure.
///
/// # Errors
///
/// The refusal of the clear. An oracle identity that is read and names
/// another network or an unsupported protocol gives evidence against the
/// clear: `submission.not_clearable`. So does a transaction status `veto`
/// refuses. An identity or transaction read that fails in transport or does
/// not answer by `deadline` is an unreachable endpoint and keeps its cause:
/// `network.rpc_unreachable`. An HTTP 401 or 403 answer to either read keeps
/// `network.rpc_credential_refused`. A `NOT_FOUND` from the oracle refuses
/// nothing: the acknowledgement and reconciliation decide.
async fn oracle_precheck(
    oracle: &stellar_agent_network::StellarRpcClient,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
    resolved: &ResolvedProfileName,
    tx_hash: &str,
    deadline: tokio::time::Instant,
    veto: OracleVeto,
) -> Result<(), Envelope<()>> {
    use stellar_agent_core::error::{NetworkError, WalletError, WitnessUnavailableReason};
    let client = oracle;
    let chain = if requirements.chain().is_mainnet() {
        "mainnet"
    } else {
        "testnet"
    };
    let oracle = match ReadOracle::verify(client, requirements, deadline).await {
        Ok(oracle) => oracle,
        Err(
            e @ WalletError::Network(NetworkError::WitnessUnavailable {
                reason:
                    WitnessUnavailableReason::IdentityNetworkMismatch { .. }
                    | WitnessUnavailableReason::IdentityProtocolUnsupported { .. },
            }),
        ) => {
            return Err(Envelope::<()>::err_raw(
                "submission.not_clearable",
                format!(
                    "the oracle did not establish that it serves {chain}, so its answer does \
                     not count and the submission cannot be cleared: {e}"
                ),
            ));
        }
        Err(
            e @ WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::IdentityUnavailable { .. },
            }),
        ) => {
            return Err(Envelope::<()>::err(&WalletError::Network(
                NetworkError::RpcUnreachable {
                    url: stellar_agent_network::redact_url_authority(client.url()),
                    reason: format!(
                        "the oracle's identity could not be read, so the submission cannot be \
                         cleared: {e}"
                    ),
                },
            )));
        }
        Err(e) => return Err(Envelope::<()>::err(&e)),
    };
    let answer =
        match tokio::time::timeout_at(deadline, oracle.client().get_transaction_status(tx_hash))
            .await
        {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => return Err(Envelope::<()>::err(&e)),
            Err(_) => {
                return Err(Envelope::<()>::err(
                    &stellar_agent_core::error::WalletError::Network(
                        stellar_agent_core::error::NetworkError::RpcUnreachable {
                            url: stellar_agent_network::redact_url_authority(oracle.client().url()),
                            reason: "getTransaction did not answer in time, before the \
                                     command's deadline, so the submission cannot be cleared"
                                .to_owned(),
                        },
                    ),
                ));
            }
        };
    if veto.refuses(&answer.status) {
        return Err(settled_by_reconciliation(
            "the oracle",
            &answer.status.to_lowercase(),
            resolved,
            tx_hash,
        ));
    }
    Ok(())
}

/// The refusal of a clear whose read of the primary endpoint failed.
///
/// A refused credential keeps `network.rpc_credential_refused`, as
/// [`oracle_precheck`] reports it. Every other failure is
/// `submission.not_clearable`, with `failure` before the cause.
fn primary_read_refusal(
    failure: &str,
    error: &stellar_agent_core::error::WalletError,
) -> Envelope<()> {
    use stellar_agent_core::error::{NetworkError, WalletError};
    match error {
        WalletError::Network(NetworkError::RpcCredentialRejected { .. }) => Envelope::err(error),
        _ => Envelope::err_raw("submission.not_clearable", format!("{failure}: {error}")),
    }
}

/// The refusal for a submission the chain answered for, as `source` (the
/// endpoint, the oracle, or the reconciliation that recorded the answer)
/// reported it.
fn settled_by_reconciliation(
    source: &str,
    answer: &str,
    resolved: &ResolvedProfileName,
    tx_hash: &str,
) -> Envelope<()> {
    Envelope::<()>::err_raw(
        "submission.not_clearable",
        format!(
            "{source} reports this transaction as {answer}, so the submission is not the \
             operator's to clear; run `{}`",
            status_command(resolved, tx_hash)
        ),
    )
}

/// The refusal without `--acknowledge`, naming the next step computed from
/// the record without reconciling.
///
/// [`open_bound`] and [`ended_by_accounting_expiry`] select the step, as they
/// do in [`clear_decision`]. An untimed exposure needs both acknowledgement
/// flags. A submission whose time bound is open on the host clock waits or goes
/// to `tx status`, whatever its receipt records and also without a receipt.
/// Every other record needs `--acknowledge`, and so does one whose hold a
/// verified accounting expiry ended. `verified_decision` is the accounting
/// expiry the verified window state holds. `releases` states whether
/// the clear would stop counting at least one window entry. An untimed
/// hold whose clear releases nothing, such as one of bound signed-intent
/// bookkeeping or total-budget rows alone, leaves retained charges: the
/// linked bookkeeping carries no charge, and the signed intent's charges and
/// total-budget debits remain.
#[allow(
    clippy::too_many_arguments,
    reason = "the next step reads the receipt, the hold, and the authenticated records"
)]
fn acknowledgement_required(
    existing: Option<&SubmissionReceipt>,
    held: Option<&SubmissionHold>,
    verified_decision: Option<&str>,
    resolved: &ResolvedProfileName,
    tx_hash: &str,
    now_ms: u64,
    protected: bool,
    recorded_max_time: Option<u64>,
    releases: bool,
) -> Envelope<()> {
    let label = existing.map_or("orphaned", |r| r.status.label());
    let redacted = stellar_agent_network::redact_tx_hash(tx_hash);
    let releasing = match held {
        Some(hold) if hold.max_time == 0 && releases => {
            ", releasing its spending-window reservation"
        }
        Some(hold) if hold.max_time == 0 => {
            ", whose retained charges keep counting after the clear"
        }
        Some(_) => {
            ", whose spending-window reservation keeps counting until its accounting horizon"
        }
        None => "",
    };
    let bound = if existing
        .is_some_and(|receipt| ended_by_accounting_expiry(receipt, held, verified_decision))
    {
        None
    } else {
        open_bound(existing, held, recorded_max_time, protected, now_ms)
    };
    let next = match bound {
        Some(OpenBound::Untimed) => {
            "pass --acknowledge --acknowledge-unbounded to state that this untimed transaction can \
             still apply after the clear"
                .to_owned()
        }
        Some(OpenBound::Until(max_time)) => format!(
            "its time bound (maxTime {max_time}) is still open, so it can still apply: wait \
             for the bound to pass, or run `{}`",
            status_command(resolved, tx_hash)
        ),
        None => "pass --acknowledge to record the decision to clear it; clearing establishes \
                 no chain outcome, and the clear reconciles the submission first"
            .to_owned(),
    };
    Envelope::<()>::err_raw(
        "submission.acknowledgement_required",
        format!(
            "this would clear the {label} submission for transaction {redacted}{releasing}; \
             {next}"
        ),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, reason = "test-only assertions")]

    use serial_test::serial;
    use stellar_agent_core::profile::ProfileNameSource;
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_network::keyring::{KeyringAuditBindingStore, rotate_keyring_secret_32};
    use stellar_agent_test_support::keyring_mock;

    use super::*;
    use crate::common::profile_access::ProfileOrigin;

    /// The profile name that a command without an explicit name resolves to.
    /// The option and the variable can name it too.
    const DEFAULT_PROFILE: &str = "default";

    /// The profile of a command that names none.
    fn unnamed_profile() -> ResolvedProfileName {
        ResolvedProfileName {
            name: DEFAULT_PROFILE.to_owned(),
            source: ProfileNameSource::Default,
        }
    }

    /// The endpoint of the mainnet profiles of the operation clear helpers,
    /// which send no request.
    const RPC_URL: &str = "https://rpc.example";

    /// The keyring services of those profiles. The helpers never sign.
    const SIGNER_SERVICE: &str = "signer-svc";
    const NONCE_SERVICE: &str = "nonce-svc";

    /// The spending-window file of an operation clear test in its directory.
    const WINDOW_FILE: &str = "ops.window";

    /// The redacted transaction hash of [`submitted_receipt_in`]. It is written
    /// out, so that a defect in the redactor fails the tests that expect it.
    const SUBMITTED_TX_HASH_REDACTED: &str = "9c9c9c9c...9c9c9c9c";

    /// The host clock of the clear decisions under test, 200 seconds after the
    /// epoch: later than a bound of 100 and earlier than one of 300.
    const NOW_MS: u64 = 200_000;

    /// Asserts that a clear delivered only its result: `table` as written, or
    /// an envelope with `data`.
    fn assert_rendered_clear(output: OutputFormat, table: &str, data: &serde_json::Value) {
        let rendered = crate::common::render::take_rendered_raw_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        if output == OutputFormat::Table {
            assert_eq!(rendered[0], table);
        } else {
            let envelope: serde_json::Value =
                serde_json::from_str(&rendered[0]).expect("a JSON envelope");
            assert_eq!(envelope["ok"], true, "{envelope}");
            assert_eq!(envelope["data"], *data);
        }
    }

    #[test]
    fn receipt_views_show_every_destination() {
        use stellar_agent_core::profile::receipt::PaymentDestinations;
        for destinations in super::super::status::destination_shapes() {
            let dir = tempfile::tempdir().expect("directory");
            let store = ReceiptStore::open_at(dir.path(), "view").expect("store");
            store
                .try_begin_to("a", "b", "", 1, 0, 1, &destinations)
                .expect("claim");
            let receipt = store.get("a").expect("read").expect("receipt");
            let data = record_and_mark_clear_with(
                "view",
                None,
                &store,
                &receipt,
                None,
                false,
                false,
                ClearMark::Unheld,
                "stellar:testnet",
                || Ok(()),
            )
            .expect("clear");
            let value = serde_json::to_value(data).expect("view");
            match destinations {
                PaymentDestinations::None => {
                    assert!(value.get("destination").is_none());
                    assert!(value.get("destinations").is_none());
                }
                PaymentDestinations::Single(destination) => {
                    assert_eq!(value["destination"], destination);
                    assert!(value.get("destinations").is_none());
                }
                PaymentDestinations::PerOperation(entries) => {
                    assert_eq!(value["destinations"], serde_json::json!(entries));
                    assert!(value.get("destination").is_none());
                }
            }
        }
    }

    /// Records the clear with no accounting transition, for the tests of the
    /// clear row and the mark; see [`record_and_mark_clear_with`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the clear records the submission, its evidence and the profile's audit context"
    )]
    fn record_and_mark_clear(
        profile_name: &str,
        audit_writer: Option<
            &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
        >,
        receipts: &ReceiptStore,
        receipt: &SubmissionReceipt,
        evidence: Option<ClearEvidence>,
        reservation_released: bool,
        unbounded_exposure: bool,
        chain_id: &str,
    ) -> Result<ClearData, Envelope<()>> {
        record_and_mark_clear_with(
            profile_name,
            audit_writer,
            receipts,
            receipt,
            evidence,
            reservation_released,
            unbounded_exposure,
            ClearMark::BoundedHold,
            chain_id,
            || Ok(()),
        )
    }

    /// A receipt store under `dir` holding one submitted receipt for
    /// `envelope_hash`, and that receipt.
    fn submitted_receipt_in(
        dir: &std::path::Path,
        name: &str,
        envelope_hash: &str,
    ) -> (ReceiptStore, SubmissionReceipt) {
        let receipts = ReceiptStore::open_at(dir, name).expect("store");
        receipts
            .try_begin(
                envelope_hash,
                &"9c".repeat(32),
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                1,
                0,
                100,
            )
            .expect("receipt");
        receipts.mark_submitted(envelope_hash).expect("sent");
        let receipt = receipts.get(envelope_hash).expect("read").expect("present");
        (receipts, receipt)
    }

    /// The clear's row is written through the writer acquired under the
    /// binding check of the profile's origin: a persisted profile records its
    /// binding and a synthesized one records none; both rows are written.
    #[test]
    #[serial]
    fn the_clear_row_applies_the_binding_check_of_the_origin() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        for (name, origin, recorded) in [
            ("receipt-synthesized", ProfileOrigin::Synthesized, false),
            ("receipt-persisted", ProfileOrigin::Persisted, true),
        ] {
            let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
            profile.audit_log_path = dir.path().join(format!("{name}.jsonl"));
            let coord = &profile.audit_log_hash_chain_key_id;
            rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed audit key");

            let writer =
                stellar_agent_network::audit_acquisition::for_origin(&profile, name, origin)
                    .expect("the writer")
                    .expect("a keyed writer");
            let (receipts, receipt) = submitted_receipt_in(
                &dir.path().join(format!("{name}-receipts")),
                name,
                &"7a".repeat(32),
            );
            record_and_mark_clear(
                name,
                Some(&writer),
                &receipts,
                &receipt,
                None,
                true,
                false,
                "stellar:testnet",
            )
            .expect("the clear is recorded");

            assert!(
                std::fs::read_to_string(&profile.audit_log_path)
                    .expect("read log")
                    .contains("submission_receipt_cleared"),
                "{name}: the row is written"
            );
            assert_eq!(
                KeyringAuditBindingStore::for_profile(name)
                    .load_raw()
                    .expect("read binding")
                    .is_some(),
                recorded,
                "{name}: a binding is recorded for a persisted profile only"
            );
        }
    }

    /// A clear row that cannot be appended refuses the clear before the mark,
    /// and the receipt keeps its disposition and stays clearable.
    ///
    /// The first writer cannot append while the profile's own log can. The
    /// retry through the profile's writer records the one clear row, carrying
    /// the disposition as `evidence`, and marks the receipt.
    #[test]
    #[serial]
    fn a_clear_row_that_cannot_be_appended_keeps_the_disposition_clearable() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::receipt::{ReceiptStatus, ReleaseEvidence};

        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "receipt-settled-first";
        let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
        profile.audit_log_path = dir.path().join("audit").join("log.jsonl");
        let coord = &profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed audit key");

        let envelope_hash = "1a".repeat(32);
        let receipts = ReceiptStore::open_at(&dir.path().join("receipts"), name).expect("store");
        receipts
            .try_begin(
                &envelope_hash,
                &"2b".repeat(32),
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                1,
                0,
                100,
            )
            .expect("receipt");
        receipts.mark_submitted(&envelope_hash).expect("sent");
        receipts
            .finalize_released(&envelope_hash, ReleaseEvidence::SequenceConsumed)
            .expect("released");
        let receipt = receipts
            .get(&envelope_hash)
            .expect("read")
            .expect("present");

        // A keyed writer, for a log of its own, that stops being appendable
        // after it was acquired.
        let broken_name = "receipt-settled-broken";
        let mut broken_profile =
            Profile::builder_testnet_named(broken_name, "s", broken_name, "n", broken_name).build();
        let broken_dir = dir.path().join("broken");
        broken_profile.audit_log_path = broken_dir.join("log.jsonl");
        let broken_coord = &broken_profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&broken_coord.service, &broken_coord.account)
            .expect("seed the second audit key");
        let broken =
            crate::commands::value_audit::require_value_audit_writer(&broken_profile, broken_name)
                .expect("the second writer");
        let _fault =
            stellar_agent_core::audit_log::reader::test_seam::fail_audit_dir_read(&broken_dir);

        let refused = record_and_mark_clear(
            name,
            Some(&broken),
            &receipts,
            &receipt,
            Some(ClearEvidence::Disposition(
                ReleaseEvidence::SequenceConsumed,
            )),
            false,
            false,
            "stellar:testnet",
        )
        .expect_err("a clear row that cannot be appended refuses the clear");
        let code = refused.error.as_ref().expect("error").code.clone();
        assert!(code.starts_with("audit."), "{code}");
        let kept = receipts
            .get(&envelope_hash)
            .expect("read")
            .expect("present");
        assert_eq!(
            kept.status,
            ReceiptStatus::Ambiguous,
            "the receipt stays clearable"
        );
        assert_eq!(kept.release_code, Some(ReleaseEvidence::SequenceConsumed));
        assert!(
            std::fs::read_to_string(&profile.audit_log_path)
                .unwrap_or_default()
                .is_empty(),
            "a refused clear writes nothing to the profile's log"
        );

        let writer = crate::commands::value_audit::require_value_audit_writer(&profile, name)
            .expect("the profile's writer");
        let cleared = record_and_mark_clear(
            name,
            Some(&writer),
            &receipts,
            &receipt,
            Some(ClearEvidence::Disposition(
                ReleaseEvidence::SequenceConsumed,
            )),
            false,
            false,
            "stellar:testnet",
        )
        .expect("the retry clears");
        assert_eq!(cleared.cleared_from, "ambiguous");
        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .expect("log")
            .lines()
            .map(|line| serde_json::from_str(line).expect("row"))
            .collect();
        let kinds: Vec<&str> = rows
            .iter()
            .map(|r| r["kind"].as_str().expect("kind"))
            .collect();
        assert_eq!(
            kinds,
            ["audit_entry_tags_started", "submission_receipt_cleared"]
        );
        assert_eq!(rows[1]["evidence"], "submission.sequence_consumed");
        assert_eq!(
            receipts
                .get(&envelope_hash)
                .expect("read")
                .expect("present")
                .status,
            ReceiptStatus::ClearedByOperator
        );
    }

    /// Keeps the active file valid while a lookup into its archive refuses.
    fn break_clear_history(
        path: &std::path::Path,
        writer: &mut stellar_agent_core::audit_log::AuditWriter,
    ) {
        use stellar_agent_core::audit_log::rotation::test_seam::set_rotation_threshold;
        use stellar_agent_core::audit_log::test_helpers::break_newest_archive_link;
        use stellar_agent_core::audit_log::{NewToolInvocation, PolicyDecision};

        let unrelated = |request_id: &str| {
            AuditEntry::new_tool_invocation(NewToolInvocation::new(
                "stellar_balance",
                "stellar:testnet",
                Vec::new(),
                PolicyDecision::Allow,
                request_id,
            ))
        };
        for request_id in ["first", "second"] {
            writer.write_entry(unrelated(request_id)).expect("row");
        }
        let size = std::fs::metadata(path).expect("log size").len();
        let threshold = set_rotation_threshold(path, size);
        writer.write_entry(unrelated("active")).expect("row");
        drop(threshold);
        break_newest_archive_link(path);
    }

    /// A clear lookup that cannot read the retained history refuses before the
    /// clear row and the mark, and the receipt stays as it was.
    ///
    /// No receipt status writes a settlement row, so the clear lookup is the
    /// only history read. The active file holds no
    /// clear row for the submission, so the clear lookup visits the archive,
    /// whose interior link is broken.
    #[test]
    #[serial]
    fn a_clear_lookup_that_cannot_read_the_history_refuses_and_keeps_the_receipt() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::receipt::ReceiptStatus;

        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "receipt-clear-unreadable";
        let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
        profile.audit_log_path = dir.path().join("audit").join("log.jsonl");
        let coord = &profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed audit key");
        let writer = crate::commands::value_audit::require_value_audit_writer(&profile, name)
            .expect("the profile's writer");
        break_clear_history(
            &profile.audit_log_path,
            &mut writer.lock().expect("writer lock"),
        );
        let active = std::fs::read(&profile.audit_log_path).expect("active file");

        let envelope_hash = "3c".repeat(32);
        let receipts = ReceiptStore::open_at(&dir.path().join("receipts"), name).expect("store");
        receipts
            .try_begin(
                &envelope_hash,
                &"4d".repeat(32),
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                1,
                0,
                100,
            )
            .expect("receipt");
        receipts.mark_submitted(&envelope_hash).expect("sent");
        let receipt = receipts
            .get(&envelope_hash)
            .expect("read")
            .expect("present");

        let refused = record_and_mark_clear(
            name,
            Some(&writer),
            &receipts,
            &receipt,
            None,
            false,
            false,
            "stellar:testnet",
        )
        .expect_err("a clear lookup that cannot read the history refuses the clear");
        let error = refused.error.as_ref().expect("error");
        assert_eq!(error.code, "audit.chain_broken", "{}", error.message);
        assert!(
            error.message.contains("audit.chain_broken"),
            "the refusal names the integrity error: {}",
            error.message
        );
        assert!(
            !error.message.contains("on open"),
            "a lookup failure is not a writer-open failure: {}",
            error.message
        );
        assert_eq!(
            receipts
                .get(&envelope_hash)
                .expect("read")
                .expect("present")
                .status,
            ReceiptStatus::Pending,
            "the receipt stays as it was"
        );
        assert_eq!(
            std::fs::read(&profile.audit_log_path).expect("active file"),
            active,
            "no clear row is written"
        );
    }

    /// A clear row appended past the writer's verified tip does not stand in
    /// for the clear's own row: the clear writes its row.
    #[test]
    #[serial_test::serial]
    fn a_forged_cleared_row_past_the_tip_does_not_suppress_the_clear_row() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::AuditWriter;

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "receipt-clear-forged";
        let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let writer = std::sync::Arc::new(std::sync::Mutex::new(
            AuditWriter::open(profile.audit_log_path.clone(), None).expect("writer"),
        ));
        let envelope_hash = "8b".repeat(32);
        stellar_agent_core::audit_log::test_helpers::append_forged_entry(
            &profile.audit_log_path,
            AuditEntry::new_submission_receipt_cleared(
                "tx receipt clear",
                "stellar:testnet",
                SUBMITTED_TX_HASH_REDACTED,
                "pending",
                false,
                false,
                None,
                Some(envelope_hash.clone()),
                "req-forged-clear",
            ),
            |_| None,
        );
        let (receipts, receipt) =
            submitted_receipt_in(&dir.path().join("receipts"), name, &envelope_hash);

        record_and_mark_clear(
            name,
            Some(&writer),
            &receipts,
            &receipt,
            None,
            false,
            false,
            "stellar:testnet",
        )
        .expect("the clear is recorded");

        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .expect("log")
            .lines()
            .map(|line| serde_json::from_str(line).expect("row"))
            .collect();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[1]["kind"], "submission_receipt_cleared");
        assert_ne!(rows[1]["request_id"], "req-forged-clear");
    }

    /// A synthesized profile without a writer clears its receipt even when
    /// retained audit history cannot be read, since it owes no audit row.
    #[test]
    #[serial_test::serial]
    fn a_synthesized_clear_without_a_writer_skips_broken_history() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditWriter, reader, verify::VerifyError};
        use stellar_agent_core::profile::receipt::ReceiptStatus;

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "receipt-clear-no-writer";
        let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let envelope_hash = "5e".repeat(32);
        {
            let mut writer =
                AuditWriter::open(profile.audit_log_path.clone(), None).expect("fixture writer");
            break_clear_history(&profile.audit_log_path, &mut writer);
            assert!(matches!(
                reader::try_submission_receipt_cleared_exists(&writer, &envelope_hash),
                Err(VerifyError::ChainBroken { .. })
            ));
        }
        let active = std::fs::read(&profile.audit_log_path).expect("active file");
        let receipts = ReceiptStore::open_at(&dir.path().join("receipts"), name).expect("store");
        receipts
            .try_begin(
                &envelope_hash,
                &"6f".repeat(32),
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                1,
                0,
                100,
            )
            .expect("receipt");
        receipts.mark_submitted(&envelope_hash).expect("sent");
        let receipt = receipts
            .get(&envelope_hash)
            .expect("read")
            .expect("present");
        let cleared = record_and_mark_clear(
            name,
            None,
            &receipts,
            &receipt,
            None,
            false,
            false,
            "stellar:testnet",
        )
        .expect("a clear without a writer skips the broken history");
        assert_eq!(cleared.cleared_from, "pending");
        assert_eq!(
            receipts
                .get(&envelope_hash)
                .expect("read")
                .expect("present")
                .status,
            ReceiptStatus::ClearedByOperator
        );
        assert_eq!(
            std::fs::read(&profile.audit_log_path).expect("active file"),
            active,
            "no clear row is written"
        );
    }

    /// A failed receipt projection or a disagreement with the verified
    /// accounting state prevents the operator clear.
    #[test]
    fn a_clear_refuses_an_unrecorded_reconciliation() {
        use stellar_agent_core::profile::receipt::ReleaseEvidence;
        use stellar_agent_network::policy_state::{ReconcileReport, SettledSubmission};

        let dir = tempfile::tempdir().expect("tmp dir");
        let receipts = ReceiptStore::open_at(dir.path(), "clear-checkpoint").expect("store");
        let id = "5a".repeat(32);
        receipts
            .try_begin(&id, &"6b".repeat(32), "GSOURCE", 7, 0, 100)
            .expect("receipt");
        let receipt = receipts.get(&id).expect("read").expect("present");
        let decision_id = "d1".repeat(32);
        let failed = ReconcileReport {
            receipt_write_failed: 1,
            receipt_write_error: Some("receipt store writer is locked".to_owned()),
            ..ReconcileReport::default()
        };
        let committed = ReconcileReport {
            released: 1,
            settled: vec![SettledSubmission {
                envelope_hash: id.clone(),
                tx_hash: receipt.tx_hash.clone(),
                decision_id: decision_id.clone(),
            }],
            ..ReconcileReport::default()
        };
        let mut projected = receipt.clone();
        projected.status = ReceiptStatus::Ambiguous;
        projected.release_code = Some(ReleaseEvidence::AccountingExpired);
        projected.settlement_decision_id = Some(decision_id.clone());
        let mut other = projected.clone();
        other.settlement_decision_id = Some("d2".repeat(32));
        // Projection keeps a failed receipt's status and code and adds only
        // the identifier.
        let mut failed_projected = receipt.clone();
        failed_projected.status = ReceiptStatus::Failed {
            code: "ledger.op_failed".to_owned(),
        };
        failed_projected.settlement_decision_id = Some(decision_id.clone());
        let mut failed_other = failed_projected.clone();
        failed_other.settlement_decision_id = Some("d2".repeat(32));
        let cases: [(&SubmissionReceipt, &ReconcileReport, Option<&str>); 7] = [
            // The receipt projection of this run's expiry failed.
            (&receipt, &failed, None),
            // This run committed an expiry the receipt does not carry.
            (&receipt, &committed, Some(decision_id.as_str())),
            // The receipt names another decision than the committed one.
            (&other, &committed, Some(decision_id.as_str())),
            // The verified state holds an expiry the receipt does not carry.
            (
                &receipt,
                &ReconcileReport::default(),
                Some(decision_id.as_str()),
            ),
            // This run's expiry is absent from the verified state.
            (&projected, &committed, None),
            // A failed receipt names another decision than the verified one.
            (
                &failed_other,
                &ReconcileReport::default(),
                Some(decision_id.as_str()),
            ),
            (&failed_other, &committed, Some(decision_id.as_str())),
        ];
        for (receipt, report, verified) in cases {
            let decision = clear_decision(
                &unnamed_profile(),
                receipt,
                report,
                None,
                verified,
                0,
                false,
                None,
                false,
            );
            let (code, message) = refusal_of(decision).expect("the clear is refused");
            assert_eq!(code, "submission.record_unavailable", "{message}");
            if let Some(error) = &report.receipt_write_error {
                assert!(message.contains(error), "{message}");
            }
        }
        assert!(matches!(
            clear_decision(
                &unnamed_profile(),
                &projected,
                &committed,
                None,
                Some(decision_id.as_str()),
                0,
                false,
                None,
                false
            ),
            ClearDecision::Clear {
                evidence: Some(ClearEvidence::Disposition(
                    ReleaseEvidence::AccountingExpired
                )),
                unbounded_exposure: false,
            }
        ));
        // An unheld failed receipt that carries the verified identifier
        // clears on the acknowledgement, whether this run or an earlier one
        // committed the expiry.
        for report in [&ReconcileReport::default(), &committed] {
            assert!(
                matches!(
                    clear_decision(
                        &unnamed_profile(),
                        &failed_projected,
                        report,
                        None,
                        Some(decision_id.as_str()),
                        0,
                        false,
                        None,
                        false
                    ),
                    ClearDecision::Clear {
                        evidence: None,
                        unbounded_exposure: false,
                    }
                ),
                "{report:?}"
            );
        }
    }

    /// An authenticated hold without a time bound needs the second flag on
    /// every network, whatever the receipt records, and the decision carries
    /// the exposure for the clear row. A receipt that records an outcome
    /// keeps it when the endpoint now answers otherwise, and that answer is
    /// the clear row's evidence; a receipt store that failed still refuses,
    /// and so does an answer reported against another recorded status. A
    /// bounded hold decides on its bound. Without a window record, only a sent
    /// untimed receipt of a protected exposure needs the flag.
    #[test]
    fn an_untimed_hold_needs_the_unbounded_acknowledgement_on_every_network() {
        use stellar_agent_network::policy_state::UnrecordedAnswer;

        let changed_answer =
            |receipt: &SubmissionReceipt, recorded: ReceiptStatus, answer| ReconcileReport {
                examined: 1,
                confirmed: usize::from(answer == ReportedAnswer::Success),
                retention_expired: usize::from(answer == ReportedAnswer::RetentionExpired),
                unrecorded: vec![UnrecordedAnswer {
                    envelope_hash: receipt.envelope_hash.clone(),
                    recorded,
                    answer,
                }],
                ..ReconcileReport::default()
            };
        let statuses = [
            ReceiptStatus::Pending,
            ReceiptStatus::Ambiguous,
            ReceiptStatus::Success,
            ReceiptStatus::Failed {
                code: "ledger.op_failed".to_owned(),
            },
        ];
        for mainnet in [true, false] {
            for status in &statuses {
                for (receipt_max, hold_max) in [(0, 0), (123, 0), (0, 123)] {
                    let mut receipt = submitted_receipt(receipt_max);
                    receipt.status = status.clone();
                    let mut held = held_for(&receipt);
                    held.max_time = hold_max;
                    // Under an untimed hold the endpoint now contradicts a
                    // recorded answer: absence beyond retention after a
                    // success, a success after a failure.
                    let (report, evidence) = match status {
                        ReceiptStatus::Success if hold_max == 0 => (
                            changed_answer(
                                &receipt,
                                status.clone(),
                                ReportedAnswer::RetentionExpired,
                            ),
                            Some(ClearEvidence::Answer(ReportedAnswer::RetentionExpired)),
                        ),
                        ReceiptStatus::Failed { .. } if hold_max == 0 => (
                            changed_answer(&receipt, status.clone(), ReportedAnswer::Success),
                            Some(ClearEvidence::Answer(ReportedAnswer::Success)),
                        ),
                        _ => (ReconcileReport::default(), None),
                    };
                    let refused = clear_decision(
                        &unnamed_profile(),
                        &receipt,
                        &report,
                        Some(&held),
                        None,
                        0,
                        mainnet,
                        None,
                        false,
                    );
                    if hold_max > 0 {
                        let expected = if status.is_operator_clearable() {
                            "submission.still_pending"
                        } else {
                            "submission.not_clearable"
                        };
                        assert_eq!(
                            refusal_of(refused).expect("bounded refusal").0,
                            expected,
                            "mainnet={mainnet} {status:?}"
                        );
                        continue;
                    }
                    let (code, message) = refusal_of(refused).expect("unbounded exposure refuses");
                    assert_eq!(
                        code, "submission.unbounded_exposure",
                        "mainnet={mainnet} {status:?}"
                    );
                    assert!(message.contains("--acknowledge --acknowledge-unbounded"));
                    assert!(message.contains("sequence 7"));
                    let decision = clear_decision(
                        &unnamed_profile(),
                        &receipt,
                        &report,
                        Some(&held),
                        None,
                        0,
                        mainnet,
                        None,
                        true,
                    );
                    assert!(
                        matches!(
                            decision,
                            ClearDecision::Clear {
                                evidence: recorded,
                                unbounded_exposure: true
                            } if recorded == evidence
                        ),
                        "mainnet={mainnet} {status:?}: {decision:?}"
                    );
                    let store_failed = ReconcileReport {
                        examined: 1,
                        receipt_write_failed: 1,
                        receipt_write_error: Some("the receipt store could not be read".to_owned()),
                        ..ReconcileReport::default()
                    };
                    assert_eq!(
                        refusal_of(clear_decision(
                            &unnamed_profile(),
                            &receipt,
                            &store_failed,
                            Some(&held),
                            None,
                            0,
                            mainnet,
                            None,
                            true
                        ))
                        .expect("a failed receipt store refuses")
                        .0,
                        "submission.record_unavailable",
                        "mainnet={mainnet} {status:?}"
                    );
                    let elsewhere =
                        changed_answer(&receipt, ReceiptStatus::Reorged, ReportedAnswer::Success);
                    assert_eq!(
                        refusal_of(clear_decision(
                            &unnamed_profile(),
                            &receipt,
                            &elsewhere,
                            Some(&held),
                            None,
                            0,
                            mainnet,
                            None,
                            true
                        ))
                        .expect("an answer against another recorded status refuses")
                        .0,
                        "submission.record_unavailable",
                        "mainnet={mainnet} {status:?}"
                    );
                    let hint = acknowledgement_required(
                        Some(&receipt),
                        Some(&held),
                        None,
                        &unnamed_profile(),
                        &receipt.tx_hash,
                        0,
                        mainnet,
                        Some(held.max_time),
                        true,
                    );
                    assert!(
                        hint.error
                            .expect("hint")
                            .message
                            .contains("--acknowledge-unbounded")
                    );
                }
            }
        }
        let receipt = submitted_receipt(0);
        let held = held_for(&receipt);
        for mainnet in [true, false] {
            let orphan_hint = acknowledgement_required(
                None,
                Some(&held),
                None,
                &unnamed_profile(),
                &receipt.tx_hash,
                0,
                mainnet,
                Some(held.max_time),
                true,
            );
            let orphan_message = orphan_hint.error.expect("hint").message;
            assert!(
                orphan_message.contains("--acknowledge --acknowledge-unbounded"),
                "an untimed orphan names the second flag, mainnet={mainnet}"
            );
            assert!(
                orphan_message.contains("releasing its spending-window reservation"),
                "{orphan_message}"
            );
            let linked_message = acknowledgement_required(
                None,
                Some(&held),
                None,
                &unnamed_profile(),
                &receipt.tx_hash,
                0,
                mainnet,
                Some(held.max_time),
                false,
            )
            .error
            .expect("hint")
            .message;
            assert!(
                linked_message.contains(", whose retained charges keep counting after the clear"),
                "{linked_message}"
            );
            assert!(!linked_message.contains("releasing"), "{linked_message}");
            assert!(
                !linked_message.contains("signed-intent"),
                "{linked_message}"
            );
        }
        assert_eq!(
            refusal_of(clear_decision(
                &unnamed_profile(),
                &receipt,
                &ReconcileReport::default(),
                None,
                None,
                0,
                true,
                None,
                false
            ))
            .expect("a sent untimed mainnet receipt refuses")
            .0,
            "submission.unbounded_exposure"
        );
        assert!(matches!(
            clear_decision(
                &unnamed_profile(),
                &receipt,
                &ReconcileReport::default(),
                None,
                None,
                0,
                false,
                None,
                false
            ),
            ClearDecision::Clear {
                evidence: None,
                unbounded_exposure: false
            }
        ));
    }

    #[test]
    fn edited_receipt_cannot_hide_authenticated_unbounded_exposure() {
        let mut receipt = submitted_receipt(0);
        let held = held_for(&receipt);
        receipt.max_time = 123;
        receipt.submitted = false;
        let report = ReconcileReport::default();
        let refusal = clear_decision(
            &unnamed_profile(),
            &receipt,
            &report,
            Some(&held),
            None,
            NOW_MS,
            true,
            None,
            false,
        );
        assert_eq!(
            refusal_of(refusal).expect("unbounded refusal").0,
            "submission.unbounded_exposure"
        );
        let decision = clear_decision(
            &unnamed_profile(),
            &receipt,
            &report,
            Some(&held),
            None,
            NOW_MS,
            true,
            None,
            true,
        );
        assert!(matches!(
            decision,
            ClearDecision::Clear {
                unbounded_exposure: true,
                ..
            }
        ));

        receipt.max_time = 0;
        receipt.submitted = true;
        let recorded = Some(300);
        let decision = clear_decision(
            &unnamed_profile(),
            &receipt,
            &report,
            None,
            None,
            NOW_MS,
            true,
            recorded,
            false,
        );
        assert_eq!(
            refusal_of(decision).expect("recorded bound is open").0,
            "submission.still_pending"
        );
        let hint = acknowledgement_required(
            Some(&receipt),
            None,
            None,
            &unnamed_profile(),
            &receipt.tx_hash,
            NOW_MS,
            true,
            recorded,
            false,
        );
        let message = hint.error.expect("hint").message;
        assert!(message.contains("maxTime 300"), "{message}");
    }

    /// A submitted receipt for `clear_decision`, read back from a store.
    fn submitted_receipt(max_time: u64) -> SubmissionReceipt {
        let dir = tempfile::tempdir().expect("tmp dir");
        let receipts = ReceiptStore::open_at(dir.path(), "clear-decision").expect("store");
        let id = "7c".repeat(32);
        receipts
            .try_begin(&id, &"8d".repeat(32), "GSOURCE", 7, max_time, 100)
            .expect("receipt");
        receipts.mark_submitted(&id).expect("submitted");
        receipts.get(&id).expect("read").expect("present")
    }

    /// The reservation the window holds for `receipt`.
    fn held_for(receipt: &SubmissionReceipt) -> SubmissionHold {
        SubmissionHold {
            destinations: Default::default(),
            chain_scope: stellar_agent_network::policy_state::ChainScope::for_chain(
                stellar_agent_core::profile::caip2::Caip2::Testnet,
            ),
            id: receipt.envelope_hash.clone(),
            tx_hash: receipt.tx_hash.clone(),
            source: receipt.source.clone(),
            sequence: 7,
            max_time: receipt.max_time,
            pending_since_ms: 0,
            submission_ledger: 100,
            submission_anchor: None,
            operator_required: false,
        }
    }

    /// The profile and the transaction hash of the `tx status` command that
    /// `message` names, read back through the parser of the binary.
    fn named_status_target(message: &str) -> (Option<String>, Option<String>) {
        use clap::Parser as _;
        let command = message
            .split('`')
            .find(|part| part.starts_with("stellar-agent "))
            .expect("the message names a command");
        let crate::Commands::Tx(args) = crate::Cli::try_parse_from(command.split(' '))
            .expect("the named command parses")
            .command
        else {
            unreachable!("a tx command: {message}")
        };
        let super::super::TxSubcommand::Status(status) = args.subcommand else {
            unreachable!("tx status: {message}")
        };
        (status.profile, status.tx_hash)
    }

    /// Each refusal that sends the operator to `tx status` names the command
    /// with the full transaction hash, which is the only form it accepts. The
    /// command carries a profile that the option or the variable named, also
    /// `default`, and no `--profile` without one.
    #[test]
    fn refusals_name_a_status_command_with_the_profile_and_the_full_hash() {
        /// A name that only the option or the variable can supply.
        const NAMED_PROFILE: &str = "treasury";

        let receipt = submitted_receipt(300);
        let tx_hash = &receipt.tx_hash;
        let decide =
            |profile: &ResolvedProfileName, report: &ReconcileReport, decision: Option<&str>| {
                match clear_decision(
                    profile, &receipt, report, None, decision, NOW_MS, false, None, false,
                ) {
                    ClearDecision::Refuse(refusal) => refusal,
                    ClearDecision::Clear { .. } => unreachable!("the clear is refused"),
                }
            };
        let unwritten = ReconcileReport {
            receipt_write_error: Some("the receipt store is locked".to_owned()),
            ..ReconcileReport::default()
        };
        for (name, source, named) in [
            (NAMED_PROFILE, ProfileNameSource::Flag, Some(NAMED_PROFILE)),
            (NAMED_PROFILE, ProfileNameSource::Env, Some(NAMED_PROFILE)),
            (
                DEFAULT_PROFILE,
                ProfileNameSource::Flag,
                Some(DEFAULT_PROFILE),
            ),
            (
                DEFAULT_PROFILE,
                ProfileNameSource::Env,
                Some(DEFAULT_PROFILE),
            ),
            (DEFAULT_PROFILE, ProfileNameSource::Default, None),
        ] {
            let profile = ResolvedProfileName {
                name: name.to_owned(),
                source,
            };
            for (refusal, code) in [
                (
                    settled_by_reconciliation("the endpoint", "success", &profile, tx_hash),
                    "submission.not_clearable",
                ),
                (
                    open_bound_refusal(&profile, tx_hash, NonZeroU64::new(300).expect("bound")),
                    "submission.still_pending",
                ),
                (
                    acknowledgement_required(
                        Some(&receipt),
                        None,
                        None,
                        &profile,
                        tx_hash,
                        NOW_MS,
                        false,
                        None,
                        false,
                    ),
                    "submission.acknowledgement_required",
                ),
                (
                    decide(&profile, &unwritten, None),
                    "submission.record_unavailable",
                ),
                (
                    decide(&profile, &ReconcileReport::default(), Some("unprojected")),
                    "submission.record_unavailable",
                ),
            ] {
                let error = refusal.error.expect("error");
                assert_eq!(error.code, code);
                assert_eq!(
                    named_status_target(&error.message),
                    (named.map(str::to_owned), Some(tx_hash.clone())),
                    "{}",
                    error.message
                );
            }
        }
    }

    /// A profile name that the shell would split or expand is quoted in the
    /// named command.
    #[test]
    fn a_refusal_quotes_the_profile_name_for_the_shell() {
        for (profile_name, command) in [
            (
                "team west",
                "`stellar-agent tx status 8d8d --profile 'team west'`",
            ),
            (
                "o'brien",
                r"`stellar-agent tx status 8d8d --profile 'o'\''brien'`",
            ),
        ] {
            let refusal = settled_by_reconciliation(
                "the endpoint",
                "success",
                &ResolvedProfileName::from_flag(profile_name),
                "8d8d",
            );
            let message = refusal.error.expect("error").message;
            assert!(message.ends_with(&format!("; run {command}")), "{message}");
        }
    }

    /// The code and message of a refusal, or `None` for a clear.
    fn refusal_of(decision: ClearDecision) -> Option<(String, String)> {
        match decision {
            ClearDecision::Refuse(refusal) => {
                refusal.error.map(|error| (error.code, error.message))
            }
            ClearDecision::Clear { .. } => None,
        }
    }

    /// A receipt's release code is display data: a fabricated code
    /// establishes no accounting decision, with or without a hold, and the
    /// clear proceeds on the operator's acknowledgement alone. A verified
    /// accounting expiry, projected onto the receipt, supplies
    /// `submission.accounting_expired` as the clear row's evidence.
    #[test]
    fn a_release_code_the_window_does_not_bear_out_is_no_evidence() {
        use stellar_agent_core::profile::receipt::ReleaseEvidence;
        use stellar_agent_network::policy_state::SettledSubmission;

        // A bound that passed before `NOW_MS`, so the hold's bound decides
        // nothing here.
        let mut receipt = submitted_receipt(100);
        receipt.status = ReceiptStatus::Ambiguous;
        receipt.release_code = Some(ReleaseEvidence::SequenceConsumed);
        let held = held_for(&receipt);
        let no_evidence = |decision: ClearDecision| {
            matches!(
                decision,
                ClearDecision::Clear {
                    evidence: None,
                    unbounded_exposure: false
                }
            )
        };

        for (code, hold) in [
            (ReleaseEvidence::SequenceConsumed, Some(&held)),
            (ReleaseEvidence::SequenceConsumed, None),
            (ReleaseEvidence::TimeBoundPassed, None),
            (ReleaseEvidence::AccountingExpired, None),
        ] {
            receipt.release_code = Some(code);
            let decision = clear_decision(
                &unnamed_profile(),
                &receipt,
                &ReconcileReport::default(),
                hold,
                None,
                NOW_MS,
                false,
                None,
                false,
            );
            assert!(no_evidence(decision), "{code:?}");
        }

        let decision_id = "e7".repeat(32);
        receipt.release_code = Some(ReleaseEvidence::AccountingExpired);
        receipt.settlement_decision_id = Some(decision_id.clone());
        let released_now = ReconcileReport {
            released: 1,
            settled: vec![SettledSubmission {
                envelope_hash: receipt.envelope_hash.clone(),
                tx_hash: receipt.tx_hash.clone(),
                decision_id: decision_id.clone(),
            }],
            ..ReconcileReport::default()
        };
        for report in [&released_now, &ReconcileReport::default()] {
            let decision = clear_decision(
                &unnamed_profile(),
                &receipt,
                report,
                None,
                Some(decision_id.as_str()),
                NOW_MS,
                false,
                None,
                false,
            );
            assert!(
                matches!(
                    decision,
                    ClearDecision::Clear {
                        evidence: Some(ClearEvidence::Disposition(
                            ReleaseEvidence::AccountingExpired
                        )),
                        unbounded_exposure: false
                    }
                ),
                "{decision:?}"
            );
        }

        // A copied identifier proves nothing without the verified record.
        let decision = clear_decision(
            &unnamed_profile(),
            &receipt,
            &ReconcileReport::default(),
            None,
            None,
            NOW_MS,
            false,
            None,
            false,
        );
        assert!(no_evidence(decision));
    }

    /// The step that the refusal without `--acknowledge` names is the one the
    /// clear then accepts, for the same receipt, hold and accounting expiry. A
    /// clear without a receipt decides on the one it restores from the hold.
    #[test]
    fn the_preview_names_the_step_that_the_clear_accepts() {
        /// What the clear answers to `--acknowledge` alone.
        #[derive(Debug, PartialEq)]
        enum Step {
            /// It clears the submission.
            Clears,
            /// It refuses until the bound passes.
            Waits(u64),
            /// It asks for the second flag.
            NeedsUnbounded,
        }

        let decision_id = "e7".repeat(32);
        let ambiguous = |max_time| {
            let mut receipt = submitted_receipt(max_time);
            receipt.status = ReceiptStatus::Ambiguous;
            receipt
        };
        let mut expired = ambiguous(300);
        expired.release_code = Some(ReleaseEvidence::AccountingExpired);
        expired.settlement_decision_id = Some(decision_id.clone());
        let verified = Some(decision_id.as_str());

        for (case, receipt, receipt_exists, held, verified_decision, step) in [
            (
                "an open receipt bound",
                ambiguous(300),
                true,
                None,
                None,
                Step::Waits(300),
            ),
            (
                "a passed receipt bound",
                ambiguous(100),
                true,
                None,
                None,
                Step::Clears,
            ),
            (
                "a hold with a later bound than the receipt",
                ambiguous(100),
                true,
                Some(held_for(&submitted_receipt(300))),
                None,
                Step::Waits(300),
            ),
            (
                "a hold with an earlier bound than the receipt",
                ambiguous(300),
                true,
                Some(held_for(&submitted_receipt(100))),
                None,
                Step::Clears,
            ),
            (
                "an open hold without a receipt",
                ambiguous(300),
                false,
                Some(held_for(&submitted_receipt(300))),
                None,
                Step::Waits(300),
            ),
            (
                "an untimed hold without a receipt",
                ambiguous(0),
                false,
                Some(held_for(&submitted_receipt(0))),
                None,
                Step::NeedsUnbounded,
            ),
            (
                "a verified expiry",
                expired.clone(),
                true,
                None,
                verified,
                Step::Clears,
            ),
            (
                "an expiry that only the receipt records",
                expired,
                true,
                None,
                None,
                Step::Waits(300),
            ),
        ] {
            let preview = acknowledgement_required(
                receipt_exists.then_some(&receipt),
                held.as_ref(),
                verified_decision,
                &unnamed_profile(),
                &receipt.tx_hash,
                NOW_MS,
                false,
                None,
                false,
            )
            .error
            .expect("preview")
            .message;
            let previewed = if preview.contains("--acknowledge-unbounded") {
                Step::NeedsUnbounded
            } else if preview.contains("pass --acknowledge ") {
                Step::Clears
            } else {
                assert!(preview.contains("(maxTime 300)"), "{case}: {preview}");
                Step::Waits(300)
            };
            assert_eq!(previewed, step, "{case}: {preview}");

            let cleared = match refusal_of(clear_decision(
                &unnamed_profile(),
                &receipt,
                &ReconcileReport::default(),
                held.as_ref(),
                verified_decision,
                NOW_MS,
                false,
                None,
                false,
            )) {
                None => Step::Clears,
                Some((code, _)) if code == "submission.unbounded_exposure" => Step::NeedsUnbounded,
                Some((code, message)) => {
                    assert_eq!(code, "submission.still_pending", "{case}");
                    assert!(message.contains("maxTime 300"), "{case}: {message}");
                    Step::Waits(300)
                }
            };
            assert_eq!(cleared, step, "{case}");
        }
    }

    /// An endpoint that could not answer refuses whatever the clock.
    #[test]
    fn an_unreachable_endpoint_refuses_the_clear_past_the_bound() {
        use stellar_agent_network::policy_state::{ReconcileFailure, ReconcileFailureKind};

        let max_time = 1_700_000_000;
        let receipt = submitted_receipt(max_time);
        let held = held_for(&receipt);
        let unreachable = ReconcileReport {
            examined: 1,
            kept_pending: 1,
            endpoint_failure: Some(ReconcileFailure {
                endpoint: String::new(),
                reason: "no witness".to_owned(),
                kind: ReconcileFailureKind::Unreachable,
            }),
            ..ReconcileReport::default()
        };
        let decision = clear_decision(
            &unnamed_profile(),
            &receipt,
            &unreachable,
            Some(&held),
            None,
            (max_time + 1) * 1_000,
            false,
            None,
            false,
        );
        let (code, _) = refusal_of(decision).expect("an endpoint that could not answer refuses");
        assert_eq!(code, "network.rpc_unreachable");
    }

    /// A mock oracle reporting `passphrase` and answering every
    /// `getTransaction` with `status`, and a client of it.
    async fn oracle_reporting(
        passphrase: &str,
        status: &str,
    ) -> (
        wiremock::MockServer,
        stellar_agent_network::StellarRpcClient,
    ) {
        oracle_reporting_after(passphrase, status, std::time::Duration::ZERO).await
    }

    /// [`oracle_reporting`] with every `getTransaction` answer arriving after
    /// `delay`.
    async fn oracle_reporting_after(
        passphrase: &str,
        status: &str,
        delay: std::time::Duration,
    ) -> (
        wiremock::MockServer,
        stellar_agent_network::StellarRpcClient,
    ) {
        use stellar_agent_test_support::EchoIdResponder;
        use wiremock::matchers::{body_partial_json, method};
        use wiremock::{Mock, MockServer};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "getNetwork" }),
            ))
            .respond_with(EchoIdResponder::new(
                stellar_agent_test_support::signed_envelope::get_network_result(passphrase),
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "getTransaction" }),
            ))
            .respond_with(DelayedResponder {
                inner: EchoIdResponder::new(serde_json::json!({
                    "status": status,
                    "latestLedger": 1006,
                    "oldestLedger": 1,
                    "ledger": 1005,
                    "createdAt": "1700000000"
                })),
                delay,
            })
            .mount(&server)
            .await;
        let oracle = stellar_agent_network::StellarRpcClient::new(&server.uri()).expect("client");
        (server, oracle)
    }

    /// Answers as `inner` does, after `delay`.
    struct DelayedResponder {
        inner: stellar_agent_test_support::EchoIdResponder,
        delay: std::time::Duration,
    }

    impl wiremock::Respond for DelayedResponder {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            wiremock::Respond::respond(&self.inner, request).set_delay(self.delay)
        }
    }

    /// The deadline the clear gives the oracle's reads in these tests.
    fn oracle_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + std::time::Duration::from_secs(10)
    }

    /// The code and message of the refusal `oracle_precheck` returned.
    fn oracle_refusal_error(checked: Result<(), Envelope<()>>) -> (String, String) {
        let error = checked
            .err()
            .and_then(|refusal| refusal.error)
            .expect("the clear is refused");
        (error.code, error.message)
    }

    /// The protected requirements of both chains, each with the passphrase
    /// its oracle must report.
    fn protected_chains() -> [(
        stellar_agent_core::profile::ProtectionRequirements,
        &'static str,
    ); 2] {
        use stellar_agent_core::profile::caip2::{Caip2, MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting};
        [
            (
                ProtectionRequirements::derive(Caip2::Mainnet, None).expect("mainnet"),
                MAINNET_PASSPHRASE,
            ),
            (
                ProtectionRequirements::derive(
                    Caip2::Testnet,
                    Some(ProtectionSetting::MainnetEquivalent),
                )
                .expect("protected testnet"),
                TESTNET_PASSPHRASE,
            ),
        ]
    }

    /// The oracle's `SUCCESS` and `FAILED` refuse a clear of a bounded hold,
    /// and so does an oracle that cannot answer; its `NOT_FOUND` refuses
    /// nothing. Without a hold only its `SUCCESS` refuses. For an untimed
    /// hold no oracle report refuses the clear. Each holds for an oracle that
    /// serves the exposure's chain, mainnet and protected testnet alike.
    #[tokio::test]
    async fn the_oracle_answer_decides_whether_a_clear_is_refused() {
        use stellar_agent_network::StellarRpcClient;

        let tx_hash = "af".repeat(32);
        for (requirements, passphrase) in protected_chains() {
            for status in ["SUCCESS", "FAILED", "NOT_FOUND"] {
                let (_server, oracle) = oracle_reporting(passphrase, status).await;
                assert!(
                    oracle_precheck(
                        &oracle,
                        requirements,
                        &unnamed_profile(),
                        &tx_hash,
                        oracle_deadline(),
                        OracleVeto::Nothing
                    )
                    .await
                    .is_ok(),
                    "{status}: an untimed hold's clear is not refused on an oracle report"
                );
            }
            for (veto, status, refused) in [
                (OracleVeto::SuccessAndFailure, "SUCCESS", true),
                (OracleVeto::SuccessAndFailure, "FAILED", true),
                (OracleVeto::SuccessAndFailure, "NOT_FOUND", false),
                (OracleVeto::Success, "SUCCESS", true),
                (OracleVeto::Success, "FAILED", false),
                (OracleVeto::Success, "NOT_FOUND", false),
            ] {
                let (_server, oracle) = oracle_reporting(passphrase, status).await;

                let checked = oracle_precheck(
                    &oracle,
                    requirements,
                    &unnamed_profile(),
                    &tx_hash,
                    oracle_deadline(),
                    veto,
                )
                .await;

                assert_eq!(checked.is_err(), refused, "{veto:?} {status}");
                if refused {
                    let (code, message) = oracle_refusal_error(checked);
                    assert_eq!(code, "submission.not_clearable", "{status}");
                    assert!(
                        message.starts_with(&format!(
                            "the oracle reports this transaction as {}",
                            status.to_lowercase()
                        )),
                        "{message}"
                    );
                }
            }

            let unreachable = StellarRpcClient::new("http://127.0.0.1:9").expect("client");
            let (code, message) = oracle_refusal_error(
                oracle_precheck(
                    &unreachable,
                    requirements,
                    &unnamed_profile(),
                    &tx_hash,
                    tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                    OracleVeto::Nothing,
                )
                .await,
            );
            assert_eq!(code, "network.rpc_unreachable");
            assert!(
                message.contains("the oracle's identity could not be read"),
                "{message}"
            );
        }
    }

    /// An oracle whose identity answer arrives after the deadline is an
    /// unreachable endpoint: the clear refuses with `network.rpc_unreachable`
    /// at the deadline, and its transaction is never asked.
    #[tokio::test]
    async fn an_identity_read_past_the_deadline_reports_the_unreachable_oracle() {
        use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
        use wiremock::matchers::{body_partial_json, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "getNetwork" }),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": stellar_agent_test_support::signed_envelope::get_network_result(
                            MAINNET_PASSPHRASE
                        ),
                    }))
                    .set_delay(std::time::Duration::from_secs(30)),
            )
            .mount(&server)
            .await;
        let oracle = stellar_agent_network::StellarRpcClient::new(&server.uri()).expect("client");

        let started = std::time::Instant::now();
        let (code, message) = oracle_refusal_error(
            oracle_precheck(
                &oracle,
                protected_chains()[0].0,
                &unnamed_profile(),
                &"af".repeat(32),
                tokio::time::Instant::now() + DEADLINE,
                OracleVeto::SuccessAndFailure,
            )
            .await,
        );
        let elapsed = started.elapsed();

        assert_eq!(code, "network.rpc_unreachable", "{message}");
        assert!(
            message.contains("the oracle's identity could not be read"),
            "{message}"
        );
        assert!(
            elapsed < DEADLINE + std::time::Duration::from_secs(2),
            "the deadline ends the identity read: {elapsed:?}"
        );
        let asked = server.received_requests().await.expect("recorded");
        assert!(
            asked.iter().all(|request| {
                !String::from_utf8_lossy(&request.body).contains("getTransaction")
            }),
            "the transaction is never asked"
        );
    }

    /// An oracle that reports another network refuses the clear whatever it
    /// answers about the transaction, and its transaction is never asked: a
    /// testnet oracle for a mainnet exposure, and a mainnet or custom-network
    /// oracle for a protected testnet exposure.
    #[tokio::test]
    async fn an_oracle_on_another_network_refuses_the_clear() {
        use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};

        let tx_hash = "af".repeat(32);
        let [mainnet, testnet] = protected_chains();
        for (requirements, reported, chain) in [
            (mainnet.0, TESTNET_PASSPHRASE, "mainnet"),
            (testnet.0, MAINNET_PASSPHRASE, "testnet"),
            (testnet.0, "Custom Network ; 2026", "testnet"),
        ] {
            let (server, oracle) = oracle_reporting(reported, "NOT_FOUND").await;

            let (code, message) = oracle_refusal_error(
                oracle_precheck(
                    &oracle,
                    requirements,
                    &unnamed_profile(),
                    &tx_hash,
                    oracle_deadline(),
                    OracleVeto::Nothing,
                )
                .await,
            );

            assert_eq!(code, "submission.not_clearable", "{reported}");
            assert!(
                message.starts_with(&format!(
                    "the oracle did not establish that it serves {chain}"
                )),
                "{message}"
            );
            let asked: Vec<String> = server
                .received_requests()
                .await
                .expect("recorded")
                .iter()
                .map(|request| {
                    serde_json::from_slice::<serde_json::Value>(&request.body).expect("json")
                        ["method"]
                        .as_str()
                        .expect("method")
                        .to_owned()
                })
                .collect();
            assert_eq!(asked, ["getNetwork"], "the transaction is never asked");
        }
    }

    /// An oracle whose transaction answer arrives after the deadline refuses
    /// the clear at the deadline, not when the late answer arrives.
    #[tokio::test]
    async fn an_oracle_answer_after_the_deadline_refuses_the_clear() {
        use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;

        const DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);
        let tx_hash = "af".repeat(32);
        let (_server, oracle) = oracle_reporting_after(
            MAINNET_PASSPHRASE,
            "NOT_FOUND",
            std::time::Duration::from_secs(30),
        )
        .await;

        let started = std::time::Instant::now();
        let checked = oracle_precheck(
            &oracle,
            protected_chains()[0].0,
            &unnamed_profile(),
            &tx_hash,
            tokio::time::Instant::now() + DEADLINE,
            OracleVeto::SuccessAndFailure,
        )
        .await;
        let elapsed = started.elapsed();

        let (code, message) = oracle_refusal_error(checked);
        assert_eq!(code, "network.rpc_unreachable");
        assert!(message.contains("in time"), "{message}");
        assert!(
            elapsed < DEADLINE + std::time::Duration::from_secs(1),
            "the deadline ends the wait: {elapsed:?}"
        );
    }

    /// An oracle that refuses the credential refuses the clear with the
    /// credential code.
    #[tokio::test]
    async fn an_oracle_that_refuses_the_credential_refuses_the_clear() {
        use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
        use wiremock::{Mock, ResponseTemplate, matchers::body_partial_json};

        for status in [401, 403] {
            let (server, oracle) = oracle_reporting(MAINNET_PASSPHRASE, "NOT_FOUND").await;
            Mock::given(body_partial_json(
                serde_json::json!({ "method": "getTransaction" }),
            ))
            .respond_with(ResponseTemplate::new(status))
            .with_priority(1)
            .mount(&server)
            .await;
            let checked = oracle_precheck(
                &oracle,
                protected_chains()[0].0,
                &unnamed_profile(),
                &"ae".repeat(32),
                oracle_deadline(),
                OracleVeto::SuccessAndFailure,
            )
            .await;
            let (code, message) = oracle_refusal_error(checked);
            assert_eq!(code, "network.rpc_credential_refused");
            assert!(message.contains(&format!("HTTP {status}")), "{message}");
        }
    }

    /// `clear_decision` refuses a `cleared_by_operator` receipt with the
    /// "already cleared by an operator" wording regardless of hold state,
    /// while other non-clearable statuses keep the reconciliation refusal.
    #[test]
    fn clear_decision_refuses_cleared_by_operator_with_already_cleared_text() {
        let mut cleared = submitted_receipt(0);
        cleared.status = ReceiptStatus::ClearedByOperator;
        let bounded_hold = SubmissionHold {
            max_time: 1_700_000_000,
            ..held_for(&cleared)
        };
        let untimed_hold = SubmissionHold {
            max_time: 0,
            ..held_for(&cleared)
        };
        for (label, held) in [
            ("unheld", None),
            ("bounded", Some(&bounded_hold)),
            ("untimed", Some(&untimed_hold)),
        ] {
            let decision = clear_decision(
                &unnamed_profile(),
                &cleared,
                &ReconcileReport::default(),
                held,
                None,
                0,
                false,
                None,
                true,
            );
            let (code, message) = refusal_of(decision).expect("cleared receipt must refuse");
            assert_eq!(code, "submission.not_clearable", "{label}");
            assert_eq!(
                message,
                "a submission recorded as 'cleared_by_operator' is already cleared by an operator",
                "{label}"
            );
        }

        let mut succeeded = submitted_receipt(1_700_000_000);
        succeeded.status = ReceiptStatus::Success;
        let decision = clear_decision(
            &unnamed_profile(),
            &succeeded,
            &ReconcileReport::default(),
            Some(&bounded_hold),
            None,
            0,
            false,
            None,
            false,
        );
        let (code, message) = refusal_of(decision).expect("succeeded receipt must refuse");
        assert_eq!(code, "submission.not_clearable");
        assert!(
            message.contains("reconciliation reports this transaction as success"),
            "{message}"
        );
    }

    /// A `cleared_by_operator` receipt without an operation resume refuses a second clear
    /// with the "already cleared by an operator" text whether or not a hold
    /// remains; other terminal receipts keep the "not cleared by an operator"
    /// wording.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn cleared_by_operator_refuses_second_clear_with_already_cleared_text() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::loader;

        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let source = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
        let now_s = now_ms / 1_000;

        for (label, hold_max_time, envelope_byte) in [
            ("unheld", None, "a1"),
            ("bounded", Some(now_s + 600), "b2"),
            ("untimed", Some(0), "c3"),
        ] {
            let name = format!("clear-already-{label}");
            let mut profile = Profile::builder_testnet_named(&name, "s", &name, "n", &name).build();
            profile.audit_log_path = storage_sandbox.path().join(format!("{name}.audit.jsonl"));
            let coord = &profile.audit_log_hash_chain_key_id;
            rotate_keyring_secret_32(&coord.service, &coord.account).expect("audit key");
            loader::save_to_dir(&name, &profile, &storage_sandbox.path().join("profiles"))
                .expect("save profile");

            let envelope_hash = envelope_byte.repeat(32);
            let tx_hash = "d2".repeat(32);
            let receipts = ReceiptStore::open(&name).expect("receipt store");
            receipts
                .try_begin(
                    &envelope_hash,
                    &tx_hash,
                    source,
                    7,
                    hold_max_time.unwrap_or(0),
                    1_000,
                )
                .expect("receipt");
            receipts.mark_submitted(&envelope_hash).expect("submitted");
            receipts
                .finalize(&envelope_hash, ReceiptStatus::ClearedByOperator, None)
                .expect("cleared");
            if let Some(max_time) = hold_max_time {
                PersistedWindowStore::for_profile(&name)
                    .record_pending(
                        &profile,
                        &[WindowEntry::new(
                            StateKey::new(&name, 1, "native", 86_400),
                            now_ms,
                            75,
                            WindowLimit::Amount {
                                asset: "native".to_owned(),
                                window: "1d".to_owned(),
                                max_stroops: 1_000_000,
                            },
                        )],
                        &SubmissionHold {
                            destinations: Default::default(),
                            chain_scope: stellar_agent_network::policy_state::ChainScope::for_chain(
                                profile.chain_id,
                            ),
                            id: envelope_hash.clone(),
                            tx_hash: tx_hash.clone(),
                            source: source.to_owned(),
                            sequence: 7,
                            max_time,
                            pending_since_ms: now_ms - 400_000,
                            submission_ledger: 1_000,
                            submission_anchor: None,
                            operator_required: false,
                        },
                    )
                    .expect("hold");
            }

            crate::common::render::take_rendered_for_test();
            let code = run_clear(&ClearArgs {
                envelope_hash,
                profile: Some(name),
                acknowledge: true,
                acknowledge_unbounded: hold_max_time == Some(0),
                output: OutputFormat::Json,
            })
            .await;
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(code, 1, "{label}: {rendered:?}");
            assert_eq!(rendered.len(), 1, "{label}");
            assert_eq!(rendered[0]["error"]["code"], "submission.not_clearable");
            assert_eq!(
                rendered[0]["error"]["message"],
                "a submission recorded as 'cleared_by_operator' is already cleared by an operator",
                "{label}: {}",
                rendered[0]
            );
        }

        // Control: an unheld `success` receipt keeps the "not cleared by an operator" message.
        let control_name = "clear-already-control-success";
        let mut control =
            Profile::builder_testnet_named(control_name, "s", control_name, "n", control_name)
                .build();
        control.audit_log_path = storage_sandbox.path().join("control.audit.jsonl");
        let coord = &control.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("audit key");
        loader::save_to_dir(
            control_name,
            &control,
            &storage_sandbox.path().join("profiles"),
        )
        .expect("save profile");
        let envelope_hash = "e5".repeat(32);
        let receipts = ReceiptStore::open(control_name).expect("receipt store");
        receipts
            .try_begin(
                &envelope_hash,
                &"f6".repeat(32),
                source,
                7,
                now_s + 600,
                1_000,
            )
            .expect("receipt");
        receipts.mark_submitted(&envelope_hash).expect("submitted");
        receipts
            .finalize(&envelope_hash, ReceiptStatus::Success, Some(1_005))
            .expect("success");

        crate::common::render::take_rendered_for_test();
        let code = run_clear(&ClearArgs {
            envelope_hash,
            profile: Some(control_name.to_owned()),
            acknowledge: true,
            acknowledge_unbounded: false,
            output: OutputFormat::Json,
        })
        .await;
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(code, 1, "{rendered:?}");
        assert_eq!(rendered[0]["error"]["code"], "submission.not_clearable");
        assert_eq!(
            rendered[0]["error"]["message"],
            "a submission recorded as 'success' is not cleared by an operator; only a submission \
             the endpoint cannot account for, one whose outcome is recorded as ambiguous, a \
             failed one without an authenticated hold, and one whose authenticated hold has no \
             time bound, are"
        );
    }

    /// Operation clear helpers skip testnet, refuse missing or poisoned writers, and reject corrupt windows without `mainnet-write`.
    #[test]
    #[serial]
    #[allow(
        clippy::panic,
        reason = "deliberate test thread panic to poison the mutex"
    )]
    fn operation_clear_helpers_without_mainnet_write() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring");
        let dir = tempfile::tempdir().expect("dir");

        // A corrupt testnet window refuses with its typed code, as on mainnet,
        // rather than skipping the operation lookup.
        let testnet = Profile::builder_testnet_named("op-tn", "s", "op-tn", "n", "op-tn").build();
        let tn_window = PersistedWindowStore::at_path(dir.path().join("tn.window"));
        assert_eq!(
            pending_operation_clear(&tn_window, &testnet, &"aa".repeat(32), &"ab".repeat(32))
                .expect("empty testnet window"),
            None
        );
        std::fs::write(tn_window.path(), b"corrupt-testnet-window").expect("corrupt tn");
        let tn_err =
            pending_operation_clear(&tn_window, &testnet, &"aa".repeat(32), &"ab".repeat(32))
                .expect_err("a corrupt testnet window refuses")
                .error
                .expect("error");
        assert_eq!(tn_err.code, "submission.record_unavailable");
        assert!(
            tn_err
                .message
                .contains("the spending-window file could not be read:"),
            "{}",
            tn_err.message
        );

        let name = "op-no-mw";
        let mainnet = Profile::builder_mainnet_named(
            name,
            RPC_URL,
            SIGNER_SERVICE,
            name,
            NONCE_SERVICE,
            name,
        )
        .build();
        let window = PersistedWindowStore::at_path(dir.path().join(WINDOW_FILE));
        assert_eq!(
            pending_operation_clear(&window, &mainnet, &"cc".repeat(32), &"cd".repeat(32))
                .expect("absent"),
            None
        );

        let ctx = OperationClearContext {
            window: &window,
            profile: &mainnet,
            tx_hash: &"cc".repeat(32),
            clear: OperationClear {
                operation_id: OperationId::random(),
                attempt_index: 1,
                max_time: 0,
            },
        };
        let missing_writer = apply_operation_clear(name, None, ctx).expect_err("needs writer");
        assert_eq!(
            missing_writer.error.expect("error").code,
            "audit.chain_key_unavailable"
        );
        let env_hex = "31".repeat(32);
        let (_receipts, record) =
            submitted_receipt_in(&dir.path().join("receipts"), name, &env_hex);
        let args = ClearArgs {
            envelope_hash: env_hex.clone(),
            profile: Some(name.to_owned()),
            acknowledge: true,
            acknowledge_unbounded: true,
            output: OutputFormat::Json,
        };
        assert_eq!(
            finish_recorded_operation_clear(&args, name, None, &record, ctx),
            None
        );

        // Poisoned audit writer mutex fails closed in both apply_operation_clear and clear_row_recorded.
        let poisoned = std::sync::Arc::new(std::sync::Mutex::new(
            stellar_agent_core::audit_log::AuditWriter::open(dir.path().join("p.jsonl"), None)
                .expect("writer"),
        ));
        let poisoned_clone = std::sync::Arc::clone(&poisoned);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned_clone.lock().expect("lock");
            panic!("poison mutex for test");
        })
        .join();
        assert_eq!(
            apply_operation_clear(name, Some(&poisoned), ctx)
                .expect_err("poisoned apply")
                .error
                .expect("error")
                .code,
            "audit.chain_key_unavailable"
        );
        assert_eq!(
            clear_row_recorded(name, &poisoned, &env_hex)
                .expect_err("poisoned lookup")
                .error
                .expect("error")
                .code,
            "audit.chain_key_unavailable"
        );
        assert_eq!(
            unbounded_clear_recorded(name, &poisoned, &env_hex)
                .expect_err("poisoned unbounded lookup")
                .error
                .expect("error")
                .code,
            "audit.chain_key_unavailable"
        );

        std::fs::write(window.path(), b"corrupt-window-file").expect("corrupt");
        assert_eq!(
            pending_operation_clear(&window, &mainnet, "not-a-hex-hash", &"cd".repeat(32))
                .expect("non-hex"),
            None
        );
        let err = pending_operation_clear(&window, &mainnet, &"12".repeat(32), &"22".repeat(32))
            .expect_err("corrupt window refuses")
            .error
            .expect("error");
        assert_eq!(err.code, "submission.record_unavailable");
        assert!(
            err.message
                .contains("the spending-window file could not be read:"),
            "{}",
            err.message
        );
    }

    /// `record_and_mark_clear_with` writes every required field of `submission_receipt_cleared` with a fresh UUID v4 request ID.
    #[test]
    #[serial]
    fn record_and_mark_clear_populates_all_audit_row_fields() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring");
        let dir = tempfile::tempdir().expect("dir");
        let name = "receipt-row-fields";
        let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
        profile.audit_log_path = dir.path().join("audit").join("log.jsonl");
        let coord = &profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("audit key");
        let writer =
            crate::commands::value_audit::require_value_audit_writer(&profile, name).expect("w");

        let receipts = ReceiptStore::open_at(&dir.path().join("receipts"), name).expect("store");
        let env_a = "1a".repeat(32);
        let tx_a = "2b".repeat(32);
        receipts
            .try_begin(
                &env_a,
                &tx_a,
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                1,
                0,
                100,
            )
            .expect("receipt a");
        receipts.mark_submitted(&env_a).expect("sent a");
        receipts
            .finalize_released(&env_a, ReleaseEvidence::SequenceConsumed)
            .expect("released a");
        let receipt_a = receipts.get(&env_a).expect("read a").expect("present a");

        let env_b = "3c".repeat(32);
        let tx_b = "4d".repeat(32);
        receipts
            .try_begin(
                &env_b,
                &tx_b,
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                2,
                0,
                101,
            )
            .expect("receipt b");
        let receipt_b = receipts.get(&env_b).expect("read b").expect("present b");

        record_and_mark_clear_with(
            name,
            Some(&writer),
            &receipts,
            &receipt_a,
            Some(ClearEvidence::Disposition(
                ReleaseEvidence::SequenceConsumed,
            )),
            true,
            true,
            ClearMark::UntimedHold,
            "stellar:testnet",
            || Ok(()),
        )
        .expect("clear a");
        record_and_mark_clear_with(
            name,
            Some(&writer),
            &receipts,
            &receipt_b,
            None,
            false,
            false,
            ClearMark::Unheld,
            "stellar:mainnet",
            || Ok(()),
        )
        .expect("clear b");

        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .expect("log")
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("json"))
            .filter(|row| row["kind"].as_str() == Some("submission_receipt_cleared"))
            .collect();
        assert_eq!(rows.len(), 2, "{rows:?}");

        assert_eq!(rows[0]["tool"], "tx receipt clear");
        assert_eq!(rows[0]["chain_id"], "stellar:testnet");
        assert_eq!(
            rows[0]["transaction_hash_redacted"],
            stellar_agent_network::redact_tx_hash(&tx_a)
        );
        assert_eq!(rows[0]["cleared_from"], "ambiguous");
        assert_eq!(rows[0]["reservation_released"], true);
        assert_eq!(rows[0]["unbounded_exposure"], true);
        assert_eq!(rows[0]["evidence"], "submission.sequence_consumed");
        assert_eq!(rows[0]["envelope_hash"], env_a);
        let req0 = rows[0]["request_id"].as_str().expect("request_id 0");
        assert_eq!(
            uuid::Uuid::parse_str(req0)
                .expect("valid uuid 0")
                .get_version(),
            Some(uuid::Version::Random),
            "{req0}"
        );

        assert_eq!(rows[1]["tool"], "tx receipt clear");
        assert_eq!(rows[1]["chain_id"], "stellar:mainnet");
        assert_eq!(
            rows[1]["transaction_hash_redacted"],
            stellar_agent_network::redact_tx_hash(&tx_b)
        );
        assert_eq!(rows[1]["cleared_from"], "pending");
        assert_eq!(rows[1]["reservation_released"], false);
        assert!(rows[1].get("unbounded_exposure").is_none());
        assert!(rows[1]["evidence"].is_null());
        assert_eq!(rows[1]["envelope_hash"], env_b);
        let req1 = rows[1]["request_id"].as_str().expect("request_id 1");
        assert_eq!(
            uuid::Uuid::parse_str(req1)
                .expect("valid uuid 1")
                .get_version(),
            Some(uuid::Version::Random),
            "{req1}"
        );
        assert_ne!(req0, req1);
    }

    /// `record_and_mark_clear_with` refuses without running `apply` or marking the receipt when appending the clear row fails after lookup succeeds.
    #[test]
    #[serial]
    fn record_and_mark_clear_refuses_when_append_fails_after_lookup() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{NewToolInvocation, PolicyDecision};
        use stellar_agent_core::profile::receipt::ReceiptStatus;

        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "receipt-clear-append-fail-after-lookup";
        let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
        profile.audit_log_path = dir.path().join("audit").join("log.jsonl");
        let coord = &profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed audit key");
        let writer =
            crate::commands::value_audit::require_value_audit_writer(&profile, name).expect("w");
        writer
            .lock()
            .expect("lock")
            .write_entry(AuditEntry::new_tool_invocation(NewToolInvocation::new(
                "stellar_balance",
                "stellar:testnet",
                Vec::new(),
                PolicyDecision::Allow,
                "req-seed-readable-log",
            )))
            .expect("seed readable audit log");

        let env_hash = "9a".repeat(32);
        let receipts = ReceiptStore::open_at(&dir.path().join("receipts"), name).expect("store");
        receipts
            .try_begin(
                &env_hash,
                &"9b".repeat(32),
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                1,
                0,
                100,
            )
            .expect("receipt");
        receipts.mark_submitted(&env_hash).expect("submitted");
        let receipt = receipts.get(&env_hash).expect("read").expect("present");

        // Replace the active log file with an identical copy at a new inode:
        // verified-history lookup reads the valid bytes and returns Ok(false),
        // then stellar_agent_network::audit_acquisition::append_strict refuses because the path moved.
        let copy_path = dir.path().join("audit").join("log.jsonl.replacement");
        std::fs::copy(&profile.audit_log_path, &copy_path).expect("copy audit log");
        std::fs::rename(&copy_path, &profile.audit_log_path).expect("swap audit log inode");

        let mut apply_ran = false;
        let refused = record_and_mark_clear_with(
            name,
            Some(&writer),
            &receipts,
            &receipt,
            None,
            false,
            false,
            ClearMark::Unheld,
            "stellar:testnet",
            || {
                apply_ran = true;
                Ok(())
            },
        )
        .expect_err("moved audit log must fail append after lookup");
        let code = refused.error.as_ref().expect("error").code.as_str();
        assert!(code.starts_with("audit."), "{code}");
        assert!(!apply_ran, "apply must not run when clear row append fails");
        assert_eq!(
            receipts
                .get(&env_hash)
                .expect("read")
                .expect("present")
                .status,
            ReceiptStatus::Pending
        );
    }

    /// `operation_clear_error` preserves the `UnexpectedState` detail and maps other store errors with their exact display text.
    #[test]
    fn operation_clear_error_preserves_codes_and_diagnostics() {
        use stellar_agent_network::policy_state::WindowStoreError;

        let unexpected = WindowStoreError::UnexpectedState {
            detail: "attempt index mismatch".to_owned(),
        };
        let mapped_unexpected = operation_clear_error(&unexpected)
            .error
            .expect("unexpected error");
        assert_eq!(mapped_unexpected.code, "submission.record_unavailable");
        assert_eq!(mapped_unexpected.message, "attempt index mismatch");

        let append_err = WindowStoreError::AuditAppendFailed {
            detail: "disk full".to_owned(),
        };
        let mapped_append = operation_clear_error(&append_err)
            .error
            .expect("append error");
        assert_eq!(mapped_append.code, append_err.submission_code());
        assert_eq!(mapped_append.code, "audit.append_failed");
        assert_eq!(mapped_append.message, append_err.to_string());

        let invalid_err = WindowStoreError::Invalid {
            detail: "corrupt header".to_owned(),
        };
        let mapped_invalid = operation_clear_error(&invalid_err)
            .error
            .expect("invalid error");
        assert_eq!(mapped_invalid.code, invalid_err.submission_code());
        assert_eq!(mapped_invalid.message, invalid_err.to_string());
    }

    /// `with_guarded_clear_history` holds one uninterrupted writer mutex guard across lookup and continuation and preserves lookup errors.
    #[test]
    #[serial]
    fn with_guarded_clear_history_holds_one_uninterrupted_guard() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring");
        let dir = tempfile::tempdir().expect("dir");
        let name = "guarded-clear-history";
        let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
        profile.audit_log_path = dir.path().join("audit").join("log.jsonl");
        let coord = &profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("audit key");
        let writer =
            crate::commands::value_audit::require_value_audit_writer(&profile, name).expect("w");

        let in_critical = Arc::new(AtomicBool::new(false));
        let saw_unlocked = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let probes = Arc::new(AtomicUsize::new(0));

        let observer = {
            let writer = Arc::clone(&writer);
            let in_critical = Arc::clone(&in_critical);
            let saw_unlocked = Arc::clone(&saw_unlocked);
            let stop = Arc::clone(&stop);
            let probes = Arc::clone(&probes);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(_stolen) = writer.try_lock()
                        && in_critical.load(Ordering::SeqCst)
                    {
                        saw_unlocked.store(true, Ordering::SeqCst);
                    }
                    probes.fetch_add(1, Ordering::Release);
                    std::hint::spin_loop();
                }
            })
        };

        for round in 0..256usize {
            let out = with_guarded_clear_history(
                name,
                &writer,
                |_guard| {
                    assert!(matches!(
                        writer.try_lock(),
                        Err(std::sync::TryLockError::WouldBlock)
                    ));
                    in_critical.store(true, Ordering::SeqCst);
                    let start = probes.load(Ordering::Acquire);
                    while probes.load(Ordering::Acquire) == start {
                        std::thread::yield_now();
                    }
                    Ok(round + 1)
                },
                |_guard, found| {
                    assert!(matches!(
                        writer.try_lock(),
                        Err(std::sync::TryLockError::WouldBlock)
                    ));
                    in_critical.store(false, Ordering::SeqCst);
                    Ok(found * 2)
                },
            )
            .expect("guarded step succeeds");
            assert_eq!(out, (round + 1) * 2);
            if saw_unlocked.load(Ordering::SeqCst) {
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        observer.join().expect("observer thread");
        assert!(
            !saw_unlocked.load(Ordering::SeqCst),
            "writer mutex must remain held uninterrupted between lookup and continuation"
        );

        // Lookup failure propagates the integrity error's code and display text without calling `after`.
        break_clear_history(&profile.audit_log_path, &mut writer.lock().expect("lock"));
        let env_hex = "ab".repeat(32);
        let expected_err = {
            let guard = writer.lock().expect("lock");
            stellar_agent_core::audit_log::reader::try_submission_receipt_cleared_exists(
                &guard, &env_hex,
            )
            .expect_err("broken history")
        };
        let mut after_called = false;
        let lookup_err = with_guarded_clear_history(
            name,
            &writer,
            |guard| {
                stellar_agent_core::audit_log::reader::try_submission_receipt_cleared_exists(
                    guard, &env_hex,
                )
            },
            |_, _| {
                after_called = true;
                Ok(())
            },
        )
        .expect_err("broken history must refuse")
        .error
        .expect("error");
        assert!(!after_called, "continuation must not run on lookup failure");
        assert_eq!(lookup_err.code, expected_err.wire_code());
        assert_eq!(lookup_err.message, expected_err.to_string());
    }

    /// A clear of an untimed hold of bound signed-intent bookkeeping that
    /// stopped after its accounting transition resumes on its unbounded clear
    /// row alone, after pruning removed the window entries it cleared, for a
    /// `success` and a `reorged` receipt. It reports the row's
    /// `reservation_released: false`, leaves the intent's charge and writes no
    /// second row. No row, a bounded row and another envelope's row resume
    /// nothing, and a missing second acknowledgement refuses.
    #[test]
    #[serial]
    fn a_linked_untimed_clear_resumes_on_its_row_after_pruning() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring");
        for (status, label) in [
            (ReceiptStatus::Success, "success"),
            (ReceiptStatus::Reorged, "reorged"),
        ] {
            for output in [OutputFormat::Table, OutputFormat::Json] {
                let name = format!("linked-resume-{label}-{output}");
                linked_untimed_clear_resumes_after_pruning(&name, &status, label, output);
            }
        }
    }

    /// One receipt status, printed as `label`, and one output format of
    /// [`a_linked_untimed_clear_resumes_on_its_row_after_pruning`].
    fn linked_untimed_clear_resumes_after_pruning(
        name: &str,
        status: &ReceiptStatus,
        label: &str,
        output: OutputFormat,
    ) {
        let dir = tempfile::tempdir().expect("dir");
        let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
        profile.audit_log_path = dir.path().join("audit").join("log.jsonl");
        let coord = &profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("audit key");
        let writer =
            crate::commands::value_audit::require_value_audit_writer(&profile, name).expect("w");
        let window = PersistedWindowStore::at_path(dir.path().join("linked.window"));

        let (plan, envelope) =
            stellar_agent_network::signed_intent::test_helpers::intent_fixture_plan(3, 60);
        let exposure = window
            .admit_signed_intent(&profile, &plan)
            .expect("admit")
            .expose();
        let intent_id = exposure.intent_id().expect("intent id").to_owned();
        let facts = stellar_agent_network::BindFacts::from_envelope(
            &envelope,
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
        )
        .expect("facts");
        window
            .bind_signed_intent(&profile, &intent_id, &facts, plan.legs())
            .expect("bind");
        let encoded = stellar_xdr::WriteXdr::to_xdr_base64(&envelope, stellar_xdr::Limits::none())
            .expect("envelope xdr");
        let hold = SubmissionHold {
            destinations: Default::default(),
            chain_scope: plan.chain_scope(),
            id: stellar_agent_network::envelope_hash_hex(&encoded),
            tx_hash: stellar_agent_network::submit::compute_local_tx_hash_hex(
                &envelope,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            )
            .expect("tx hash"),
            source: stellar_strkey::ed25519::PublicKey([0; 32])
                .to_string()
                .as_str()
                .to_owned(),
            sequence: 3,
            max_time: 0,
            pending_since_ms: 1_000,
            submission_ledger: 1_000,
            submission_anchor: None,
            operator_required: false,
        };
        window
            .record_pending_linked(&profile, plan.legs(), &hold, &intent_id)
            .expect("linked hold");
        let receipts = ReceiptStore::open_at(&dir.path().join("receipts"), name).expect("store");
        receipts
            .try_begin(&hold.id, &hold.tx_hash, &hold.source, 3, 0, 1_000)
            .expect("receipt");
        receipts.mark_submitted(&hold.id).expect("sent");
        if *status == ReceiptStatus::Reorged {
            receipts
                .finalize(&hold.id, ReceiptStatus::Success, Some(1_005))
                .expect("confirmed receipt");
            receipts.finalize_reorged(&hold.id).expect("re-org");
        } else {
            receipts
                .finalize(&hold.id, status.clone(), Some(1_005))
                .expect("terminal receipt");
        }
        let record = receipts.get(&hold.id).expect("read").expect("present");
        assert_eq!(&record.status, status);
        let args = |acknowledge_unbounded| ClearArgs {
            envelope_hash: hold.id.clone(),
            profile: Some(name.to_owned()),
            acknowledge: true,
            acknowledge_unbounded,
            output,
        };
        let append_row = |envelope_hash: &str, unbounded: bool| {
            let mut guard = writer.lock().expect("lock");
            stellar_agent_network::audit_acquisition::append_strict(
                &mut guard,
                name,
                AuditEntry::new_submission_receipt_cleared(
                    "tx receipt clear",
                    "stellar:testnet",
                    stellar_agent_network::redact_tx_hash(&hold.tx_hash),
                    status.label(),
                    false,
                    unbounded,
                    None,
                    Some(envelope_hash.to_owned()),
                    "req-linked-clear",
                ),
            )
            .expect("append clear row");
        };
        let finish = |args: &ClearArgs| {
            finish_recorded_unbounded_clear(
                args,
                &ResolvedProfileName::from_flag(name),
                Some(&writer),
                &receipts,
                &record,
                "stellar:testnet",
                None,
            )
        };

        // The interrupted clear's transition, then a later commit whose
        // pruning removes the cleared entries, which predate the retention.
        let decision = window
            .operator_clear_decision(&profile, &hold.id, true, true)
            .expect("decision");
        assert!(!decision.releases_capacity());
        window
            .apply_accounting_decision(&profile, decision)
            .expect("apply");
        let later = SubmissionHold {
            id: "6f".repeat(32),
            tx_hash: "7f".repeat(32),
            sequence: 9,
            pending_since_ms: stellar_agent_core::timefmt::now_unix_ms().expect("clock"),
            ..hold.clone()
        };
        window
            .record_pending(
                &profile,
                &[stellar_agent_core::policy::v1::criteria::state_store::WindowEntry::new(
                    stellar_agent_core::policy::v1::criteria::state_store::StateKey::new(
                        name, 1, "native", 86_400,
                    ),
                    later.pending_since_ms,
                    5,
                    stellar_agent_core::policy::v1::criteria::state_store::WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000_000,
                    },
                )],
                &later,
            )
            .expect("pruning commit");
        assert!(
            !window.holds_reservation(&profile, &hold.id).expect("read"),
            "pruning removed the cleared entries"
        );
        let intents = window.signed_intents(name, &profile).expect("intents");
        assert_eq!(intents.len(), 1, "the intent keeps its charge");
        assert_eq!(intents[0].intent_id, intent_id);
        assert_eq!(intents[0].expiry_observed_at_ms, None);

        // No row, a bounded row and another envelope's row resume nothing.
        assert_eq!(finish(&args(true)), None);
        append_row(&hold.id, false);
        assert_eq!(finish(&args(true)), None);
        append_row(&"5e".repeat(32), true);
        assert_eq!(finish(&args(true)), None);

        // The unbounded row resumes the mark, which needs the second
        // acknowledgement and reports the row's value.
        append_row(&hold.id, true);
        crate::common::render::take_rendered_raw_for_test();
        assert_eq!(finish(&args(false)), Some(1));
        let rendered = crate::common::render::take_rendered_raw_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        if output == OutputFormat::Table {
            assert!(
                rendered[0].starts_with("Error: submission.unbounded_exposure — "),
                "{rendered:?}"
            );
        } else {
            let refusal: serde_json::Value =
                serde_json::from_str(&rendered[0]).expect("a JSON envelope");
            assert_eq!(refusal["error"]["code"], "submission.unbounded_exposure");
        }
        assert_eq!(
            receipts
                .get(&hold.id)
                .expect("read")
                .expect("present")
                .status,
            *status
        );
        assert_eq!(finish(&args(true)), Some(0));
        assert_rendered_clear(
            output,
            &format!(
                "cleared_from: {label}\nenvelope_hash: {}\nreservation_released: false\n\
                 tx_hash_redacted: 7ea93b48...c3aa9ebc",
                hold.id
            ),
            &serde_json::json!({
                "cleared_from": label,
                "envelope_hash": hold.id,
                "reservation_released": false,
                "tx_hash_redacted": "7ea93b48...c3aa9ebc",
            }),
        );
        assert_eq!(
            receipts
                .get(&hold.id)
                .expect("read")
                .expect("present")
                .status,
            ReceiptStatus::ClearedByOperator
        );
        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .expect("log")
            .lines()
            .map(|line| serde_json::from_str(line).expect("row"))
            .filter(|row: &serde_json::Value| {
                row["kind"] == "submission_receipt_cleared" && row["envelope_hash"] == hold.id
            })
            .collect();
        assert_eq!(
            rows.len(),
            2,
            "the resume writes no clear row beside the two seeded"
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row["unbounded_exposure"] == true)
                .count(),
            1,
            "one unbounded clear row decides the clear"
        );
        let intents = window.signed_intents(name, &profile).expect("intents");
        assert_eq!(intents.len(), 1, "the resume leaves the intent's charge");
        assert_eq!(intents[0].expiry_observed_at_ms, None);
    }

    /// Clear-test views of the shared testnet selection fixture.
    impl crate::common::selection_fixture::TestnetFixture {
        /// Answers every `getTransaction` with `status`, ahead of the mock's
        /// own `SUCCESS`.
        async fn answer_transaction(&self, status: &str) {
            use wiremock::matchers::{body_partial_json, method};
            wiremock::Mock::given(method("POST"))
                .and(body_partial_json(
                    serde_json::json!({ "method": "getTransaction" }),
                ))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "status": status,
                        "latestLedger": 1006,
                        "oldestLedger": 1
                    }),
                ))
                .with_priority(1)
                .mount(&self.server)
                .await;
        }

        /// Whether the window still holds the hold of `envelope_hash`.
        fn held(&self, envelope_hash: &str) -> bool {
            self.window()
                .pending_reservations(&self.profile)
                .expect("window")
                .iter()
                .any(|hold| hold.id == envelope_hash)
        }

        /// The stored status of the receipt of `envelope_hash`.
        fn receipt_of(&self, envelope_hash: &str) -> Option<ReceiptStatus> {
            self.receipts()
                .get(envelope_hash)
                .expect("receipt store")
                .map(|receipt| receipt.status)
        }

        /// The stored state of the operation `seeded` names.
        fn state_of(&self, seeded: &crate::common::selection_fixture::Seeded) -> OperationState {
            OperationStatus::new(&self.window(), &self.profile)
                .projection(&seeded.operation_id.expect("operation"))
                .expect("window")
                .expect("retained")
                .state
        }

        /// The profile's audit rows of `kind` for `envelope_hash`.
        fn rows_of(&self, kind: &str, envelope_hash: &str) -> usize {
            std::fs::read_to_string(&self.profile.audit_log_path)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("row"))
                .filter(|row| row["kind"] == kind && row["envelope_hash"] == envelope_hash)
                .count()
        }

        /// Mints a transaction authorization for `[n; 32]` that names no
        /// operation, through the window store's own mint, under the policy
        /// pin a mint compares with; the pin is removed afterwards.
        fn mint_outside_an_operation(
            &self,
            n: u8,
        ) -> Result<
            stellar_agent_network::policy_state::MintedRecord,
            stellar_agent_network::policy_state::WindowStoreError,
        > {
            use stellar_agent_core::policy::pin::{self, Pin, PinScope};
            use stellar_agent_core::policy::state_lock::WindowStoreLock;
            use stellar_agent_network::policy_state::{
                DomainBinding, MintAuthority, MintRequest, PolicyAuthorityBinding,
            };
            let window = self.window();
            std::fs::create_dir_all(window.path().parent().expect("dir")).expect("dir");
            let scope = PinScope::for_profile(window.path(), &self.profile);
            {
                let lock = WindowStoreLock::acquire_for(
                    window.path(),
                    &self.profile.policy_window_state_key_id,
                )
                .expect("window lock");
                pin::write_for_test(&lock, &scope, &Pin::new(1, [7; 32], [9; 32]).expect("pin"))
                    .expect("write pin");
            }
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
            let minted = window.mint_authorization(
                &self.profile,
                &MintRequest {
                    pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                    intent_digest: None,
                    predecessor: None,
                    approval_operation: None,
                    chain: self.profile.chain_id,
                    consumer: stellar_agent_network::checked::CheckedConsumer::CliPay,
                    binding: DomainBinding::Transaction {
                        unsigned_envelope_sha256: [n ^ 0xff; 32],
                        tx_hash: [n; 32],
                        source: crate::common::selection_fixture::SOURCE.to_owned(),
                        sequence: crate::common::selection_fixture::SEQUENCE + 1,
                        max_time: None,
                    },
                    policy_sequence: 1,
                    policy_digest: [7; 32],
                    authority: MintAuthority::Policy(PolicyAuthorityBinding {
                        policy_digest: [7; 32],
                        policy_sequence: 1,
                        rule_index: 0,
                        evaluated_at_ms: now_ms,
                        governing_until_ms: now_ms + 600_000,
                        scope: stellar_agent_core::protected::decision::AuthorityScope::Classic,
                    }),
                    chain_deadline_ms: None,
                    restriction_end_ms: None,
                    authorization_ttl_ms: 60_000,
                    bindings: stellar_agent_network::checked::digest::BindingFacts {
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
                    holds: vec![],
                    parent: None,
                    operation: None,
                    floor: None,
                    native_reservation: None,
                },
            );
            let entry = scope.pin_entry_ref();
            keyring_core::Entry::new(&entry.service, &entry.account)
                .expect("pin entry")
                .delete_credential()
                .expect("remove pin");
            minted
        }

        /// Writes the stored profile as `self.profile` holds it.
        #[cfg(unix)]
        fn store_profile(&self) {
            stellar_agent_core::profile::loader::save_to_dir(
                &self.name,
                &self.profile,
                &self.profiles_dir(),
            )
            .expect("save profile");
        }
    }

    /// The code and message of a refusal envelope.
    fn refusal(envelope: &serde_json::Value) -> (&str, &str) {
        (
            envelope["error"]["code"].as_str().unwrap_or_default(),
            envelope["error"]["message"].as_str().unwrap_or_default(),
        )
    }

    fn edit_receipt(
        path: &std::path::Path,
        key: &str,
        fields: impl IntoIterator<Item = (&'static str, serde_json::Value)>,
    ) -> Vec<u8> {
        let original = std::fs::read(path).expect("read receipts");
        let mut stored: serde_json::Value =
            serde_json::from_slice(&original).expect("receipt JSON");
        for (field, value) in fields {
            stored[key][field] = value;
        }
        std::fs::write(path, serde_json::to_vec(&stored).expect("receipt JSON"))
            .expect("edit receipt");
        original
    }

    fn assert_transaction_message(envelope: &serde_json::Value, edited: &str, recorded: &str) {
        let (_, message) = refusal(envelope);
        for hash in [edited, recorded] {
            assert!(
                message.contains(&stellar_agent_network::redact_tx_hash(hash)),
                "{message}"
            );
        }
        assert!(message.contains("recorded"), "{message}");
    }

    /// An untimed hold that no operation links, recorded through
    /// `record_pending` under a protected testnet profile without any mint,
    /// is ambiguous: with or without its receipt, and with or without the
    /// acknowledgements, the clear refuses with `submission.not_clearable`
    /// before any request and changes no hold, receipt, audit row or window
    /// byte. The ordinary control, the same hold under a standard profile in
    /// a clean window, clears as before.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn protected_testnet_hold_outside_an_operation_cannot_clear() {
        use crate::common::selection_fixture::TestnetFixture;
        for with_receipt in [false, true] {
            let fixture =
                TestnetFixture::new(&format!("ld4-protected-hold-{with_receipt}"), true).await;
            let hold = TestnetFixture::unlinked(0x5a, 0);
            fixture.seed_hold(&hold, 400_000);
            if with_receipt {
                fixture.seed_receipt(&hold);
            }
            // The profile's audit log already exists, as a persisted
            // profile's does; the refusal adds no row to it.
            drop(
                crate::commands::value_audit::require_value_audit_writer(
                    &fixture.profile,
                    &fixture.name,
                )
                .expect("writer"),
            );
            let window = fixture.window_bytes();
            let audit = fixture.audit_rows();
            let receipt = fixture.receipt_of(&hold.envelope_hash);
            for (acknowledge, unbounded) in [(true, true), (true, false), (false, false)] {
                let (code, envelope) = fixture
                    .clear(&hold.envelope_hash, acknowledge, unbounded)
                    .await;
                assert_eq!(
                    code, 1,
                    "receipt={with_receipt} ack={acknowledge}: {envelope}"
                );
                let (code, message) = refusal(&envelope);
                assert_eq!(code, "submission.not_clearable", "{envelope}");
                assert!(
                    message.contains("the protection it opened under is unknown"),
                    "{message}"
                );
            }
            assert_eq!(fixture.requests().await, Vec::<String>::new(), "no request");
            assert_eq!(fixture.window_bytes(), window, "no window write");
            assert_eq!(
                fixture.audit_rows(),
                audit,
                "no audit row: {}",
                std::fs::read_to_string(&fixture.profile.audit_log_path).unwrap_or_default()
            );
            assert_eq!(
                fixture.rows_of("submission_receipt_cleared", &hold.envelope_hash),
                0
            );
            assert_eq!(fixture.receipt_of(&hold.envelope_hash), receipt);
            assert!(fixture.held(&hold.envelope_hash), "the hold stands");
        }

        // Without an audit log no clear row can exist, so the acknowledged
        // refusal acquires no writer and creates no log.
        let fresh = TestnetFixture::new("ld4-protected-hold-no-log", true).await;
        let hold = TestnetFixture::unlinked(0x5c, 0);
        fresh.seed_hold(&hold, 400_000);
        let (code, envelope) = fresh.clear(&hold.envelope_hash, true, true).await;
        assert_eq!(
            refusal(&envelope).0,
            "submission.not_clearable",
            "{envelope}"
        );
        assert_eq!(code, 1);
        assert!(
            !fresh.profile.audit_log_path.exists(),
            "the refusal opens no audit log"
        );
        assert_eq!(fresh.requests().await, Vec::<String>::new(), "no request");

        let control = TestnetFixture::new("ld4-ordinary-hold", false).await;
        let hold = TestnetFixture::unlinked(0x5b, 0);
        control.seed_hold(&hold, 400_000);
        let (code, envelope) = control.clear(&hold.envelope_hash, true, true).await;
        assert_eq!(code, 0, "{envelope}");
        assert_eq!(
            control.receipt_of(&hold.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
        assert!(!control.held(&hold.envelope_hash));
        assert_eq!(
            control.rows_of("submission_receipt_cleared", &hold.envelope_hash),
            1
        );
        assert!(
            control
                .requests()
                .await
                .iter()
                .any(|method| method == "getTransaction"),
            "the ordinary clear reconciles on the primary"
        );
    }

    /// A standard testnet profile's unlinked hold is ambiguous when its
    /// window retains a protected operation, and the clear refuses with
    /// `submission.not_clearable` before any request. A clear whose
    /// authenticated audit history already holds this envelope's unbounded
    /// clear row finishes it even so. The ordinary control, an unlinked hold
    /// in a clean window, clears.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn ambiguous_legacy_testnet_origin_cannot_clear() {
        use crate::common::selection_fixture::{Seeded, TestnetFixture};

        // Evidence (b): a retained operation that opened protected.
        let mut fixture = TestnetFixture::new("ld4-ambiguous-window", true).await;
        fixture.seed_exposed("protected-order", 0x61, 0);
        fixture.set_protected(false);
        let hold = TestnetFixture::unlinked(0x62, 0);
        fixture.seed_hold(&hold, 400_000);
        fixture.seed_receipt(&hold);
        drop(
            crate::commands::value_audit::require_value_audit_writer(
                &fixture.profile,
                &fixture.name,
            )
            .expect("writer"),
        );
        let window = fixture.window_bytes();
        let audit = fixture.audit_rows();
        let (code, envelope) = fixture.clear(&hold.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            refusal(&envelope).0,
            "submission.not_clearable",
            "{envelope}"
        );
        assert_eq!(fixture.requests().await, Vec::<String>::new(), "no request");
        assert_eq!(fixture.window_bytes(), window);
        assert_eq!(fixture.audit_rows(), audit);
        assert!(fixture.held(&hold.envelope_hash));
        assert_eq!(
            fixture.receipt_of(&hold.envelope_hash),
            Some(ReceiptStatus::Pending)
        );

        // Evidence (c): an authorization minted outside any operation.
        let minted = TestnetFixture::new("ld4-ambiguous-mint", false).await;
        minted
            .mint_outside_an_operation(0x66)
            .expect("a testnet mint may omit its operation");
        let hold = TestnetFixture::unlinked(0x67, 0);
        minted.seed_hold(&hold, 400_000);
        let (code, envelope) = minted.clear(&hold.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            refusal(&envelope).0,
            "submission.not_clearable",
            "{envelope}"
        );
        assert_eq!(minted.requests().await, Vec::<String>::new(), "no request");
        assert!(minted.held(&hold.envelope_hash));

        // A recorded clear finishes on its row: the window shows protection,
        // the unbounded clear row of an unlinked receipt is written and its
        // mark interrupted, and the re-run completes it.
        let mut resume = TestnetFixture::new("ld4-ambiguous-resume", true).await;
        resume.seed_exposed("evidence-order", 0x64, 0);
        resume.set_protected(false);
        resume.answer_transaction("NOT_FOUND").await;
        let receipt_only = Seeded {
            operation_id: None,
            tx_hash: stellar_agent_core::hex::encode(&[0x63; 32]),
            envelope_hash: stellar_agent_core::hex::encode(&[0x9c; 32]),
            max_time: 0,
        };
        resume.seed_receipt(&receipt_only);
        let writer =
            crate::commands::value_audit::require_value_audit_writer(&resume.profile, &resume.name)
                .expect("writer");
        let stored = resume
            .receipts()
            .get(&receipt_only.envelope_hash)
            .expect("store")
            .expect("receipt");
        record_and_mark_clear_with(
            &resume.name,
            Some(&writer),
            &resume.receipts(),
            &stored,
            None,
            false,
            true,
            ClearMark::UntimedHold,
            "stellar:testnet",
            || Err(Envelope::<()>::err_raw("test.interrupted", "interrupted")),
        )
        .expect_err("the interrupted clear refuses");
        drop(writer);
        assert_eq!(
            resume.rows_of("submission_receipt_cleared", &receipt_only.envelope_hash),
            1
        );
        let selection = stellar_agent_network::submission_flow::clear_requirements(
            &resume.profile,
            &resume.window(),
            &receipt_only.tx_hash,
            &receipt_only.envelope_hash,
        )
        .expect("selection");
        assert!(selection.ambiguous, "the window shows protection");
        let (code, envelope) = resume.clear(&receipt_only.envelope_hash, true, true).await;
        assert_eq!(code, 0, "{envelope}");
        assert_eq!(
            resume.receipt_of(&receipt_only.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
        assert_eq!(
            resume.rows_of("submission_receipt_cleared", &receipt_only.envelope_hash),
            1,
            "no second clear row"
        );

        // The ordinary control: an unlinked hold in a clean window.
        let control = TestnetFixture::new("ld4-ambiguous-control", false).await;
        let hold = TestnetFixture::unlinked(0x65, 0);
        control.seed_hold(&hold, 400_000);
        let (code, envelope) = control.clear(&hold.envelope_hash, true, true).await;
        assert_eq!(code, 0, "{envelope}");
        assert_eq!(
            control.receipt_of(&hold.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
    }

    /// A committed ambiguous clear resumes immediately after target selection,
    /// before any fresh endpoint check: an interrupted mark completes once
    /// with its recorded `reservation_released` value both when the primary
    /// endpoint is unavailable and when the primary now answers `SUCCESS`,
    /// with zero client constructions or endpoint requests.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn committed_ambiguous_clear_resumes_before_endpoint_checks() {
        use crate::common::selection_fixture::{PRIMARY_HOST, Seeded, TestnetFixture};
        use crate::test_rpc::clients_built_by;

        // Case 1: unavailable endpoint (`https://127.0.0.1:9`) with recorded
        // `reservation_released = true` and a still-pending receipt.
        let mut unavailable = TestnetFixture::new("ld4-resume-unavailable", true).await;
        unavailable.seed_exposed("resume-evidence-1", 0x68, 0);
        unavailable.set_protected(false);
        let _dead_route = crate::common::protected_write::set_test_routes(&[(
            PRIMARY_HOST,
            "https://127.0.0.1:9",
        )]);
        let receipt_pending = Seeded {
            operation_id: None,
            tx_hash: stellar_agent_core::hex::encode(&[0x69; 32]),
            envelope_hash: stellar_agent_core::hex::encode(&[0x96; 32]),
            max_time: 0,
        };
        unavailable.seed_receipt(&receipt_pending);
        let writer = crate::commands::value_audit::require_value_audit_writer(
            &unavailable.profile,
            &unavailable.name,
        )
        .expect("writer");
        let stored = unavailable
            .receipts()
            .get(&receipt_pending.envelope_hash)
            .expect("store")
            .expect("receipt");
        record_and_mark_clear_with(
            &unavailable.name,
            Some(&writer),
            &unavailable.receipts(),
            &stored,
            None,
            true,
            true,
            ClearMark::UntimedHold,
            "stellar:testnet",
            || Err(Envelope::<()>::err_raw("test.interrupted", "interrupted")),
        )
        .expect_err("interrupted clear refuses");
        drop(writer);
        let selection = stellar_agent_network::submission_flow::clear_requirements(
            &unavailable.profile,
            &unavailable.window(),
            &receipt_pending.tx_hash,
            &receipt_pending.envelope_hash,
        )
        .expect("selection");
        assert!(selection.ambiguous, "window shows protection");
        // Missing --acknowledge-unbounded refuses without hitting the endpoint.
        let ((code, envelope), built) =
            clients_built_by(unavailable.clear(&receipt_pending.envelope_hash, true, false)).await;
        assert_eq!((code, built), (1, 0), "{envelope}");
        assert_eq!(refusal(&envelope).0, "submission.unbounded_exposure");
        assert_eq!(
            unavailable.receipt_of(&receipt_pending.envelope_hash),
            Some(ReceiptStatus::Pending)
        );
        // With both acknowledgements the mark completes once with recorded
        // reservation_released = true and zero client constructions.
        let ((code, envelope), built) =
            clients_built_by(unavailable.clear(&receipt_pending.envelope_hash, true, true)).await;
        assert_eq!((code, built), (0, 0), "{envelope}");
        assert_eq!(envelope["data"]["reservation_released"], true, "{envelope}");
        assert_eq!(
            unavailable.receipt_of(&receipt_pending.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
        assert_eq!(
            unavailable.rows_of("submission_receipt_cleared", &receipt_pending.envelope_hash),
            1,
            "no second clear row"
        );
        // A repeat run refuses as already cleared with zero client constructions.
        let ((code, envelope), built) =
            clients_built_by(unavailable.clear(&receipt_pending.envelope_hash, true, true)).await;
        assert_eq!((code, built), (1, 0), "{envelope}");
        let (err_code, message) = refusal(&envelope);
        assert_eq!(err_code, "submission.not_clearable", "{envelope}");
        assert!(message.contains("already cleared"), "{message}");
        assert_eq!(
            unavailable.rows_of("submission_receipt_cleared", &receipt_pending.envelope_hash),
            1
        );
        drop(_dead_route);

        // Case 2: primary now answers SUCCESS, receipt is ambiguous, recorded
        // `reservation_released = false`; completes once with zero requests.
        let mut succeeded = TestnetFixture::new("ld4-resume-success", true).await;
        succeeded.seed_exposed("resume-evidence-2", 0x6a, 0);
        succeeded.set_protected(false);
        succeeded.answer_transaction("SUCCESS").await;
        let receipt_ambiguous = Seeded {
            operation_id: None,
            tx_hash: stellar_agent_core::hex::encode(&[0x6b; 32]),
            envelope_hash: stellar_agent_core::hex::encode(&[0x94; 32]),
            max_time: 0,
        };
        succeeded.seed_receipt(&receipt_ambiguous);
        succeeded
            .receipts()
            .finalize(
                &receipt_ambiguous.envelope_hash,
                ReceiptStatus::Ambiguous,
                None,
            )
            .expect("ambiguous");
        let writer = crate::commands::value_audit::require_value_audit_writer(
            &succeeded.profile,
            &succeeded.name,
        )
        .expect("writer");
        let stored = succeeded
            .receipts()
            .get(&receipt_ambiguous.envelope_hash)
            .expect("store")
            .expect("receipt");
        record_and_mark_clear_with(
            &succeeded.name,
            Some(&writer),
            &succeeded.receipts(),
            &stored,
            None,
            false,
            true,
            ClearMark::UntimedHold,
            "stellar:testnet",
            || Err(Envelope::<()>::err_raw("test.interrupted", "interrupted")),
        )
        .expect_err("interrupted clear refuses");
        drop(writer);
        let ((code, envelope), built) =
            clients_built_by(succeeded.clear(&receipt_ambiguous.envelope_hash, true, true)).await;
        assert_eq!((code, built), (0, 0), "{envelope}");
        assert_eq!(
            envelope["data"]["reservation_released"], false,
            "{envelope}"
        );
        assert_eq!(envelope["data"]["cleared_from"], "ambiguous", "{envelope}");
        assert_eq!(
            succeeded.requests().await,
            Vec::<String>::new(),
            "primary SUCCESS is never queried"
        );
        assert_eq!(
            succeeded.receipt_of(&receipt_ambiguous.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
        assert_eq!(
            succeeded.rows_of(
                "submission_receipt_cleared",
                &receipt_ambiguous.envelope_hash
            ),
            1,
            "no second clear row"
        );
    }

    /// Both audit-failure arms on an ambiguous clear refuse with their typed
    /// `audit.*` code before any endpoint request and leave window, receipt,
    /// hold, and audit log unchanged: writer-acquisition refusal and
    /// verified-history refusal.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn ambiguous_clear_audit_failures_refuse_unchanged() {
        use crate::common::selection_fixture::TestnetFixture;

        // Arm 1: writer-acquisition failure (audit key deleted after log exists).
        let mut acquire_fail = TestnetFixture::new("ld4-audit-acquire", true).await;
        acquire_fail.seed_exposed("audit-ev-1", 0x6c, 0);
        acquire_fail.set_protected(false);
        let hold = TestnetFixture::unlinked(0x6d, 0);
        acquire_fail.seed_hold(&hold, 400_000);
        acquire_fail.seed_receipt(&hold);
        drop(
            crate::commands::value_audit::require_value_audit_writer(
                &acquire_fail.profile,
                &acquire_fail.name,
            )
            .expect("writer"),
        );
        let key_ref = &acquire_fail.profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&key_ref.service, &key_ref.account)
            .expect("key entry")
            .delete_credential()
            .expect("delete audit key");
        let window_before = acquire_fail.window_bytes();
        let audit_before = std::fs::read(&acquire_fail.profile.audit_log_path).expect("log");
        let (code, envelope) = acquire_fail.clear(&hold.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            refusal(&envelope).0,
            "audit.chain_key_unavailable",
            "{envelope}"
        );
        assert_eq!(acquire_fail.requests().await, Vec::<String>::new());
        assert_eq!(acquire_fail.window_bytes(), window_before);
        assert_eq!(
            std::fs::read(&acquire_fail.profile.audit_log_path).expect("log"),
            audit_before
        );
        assert!(acquire_fail.held(&hold.envelope_hash));
        assert_eq!(
            acquire_fail.receipt_of(&hold.envelope_hash),
            Some(ReceiptStatus::Pending)
        );

        // Arm 2: verified-history failure.
        // 2a. Through public `clear`: a broken retained archive causes keyed
        // acquisition's retained-history verification to refuse before any
        // request or state change.
        let mut history_fail = TestnetFixture::new("ld4-audit-history", true).await;
        history_fail.seed_exposed("audit-ev-2", 0x6e, 0);
        history_fail.set_protected(false);
        let hold = TestnetFixture::unlinked(0x6f, 0);
        history_fail.seed_hold(&hold, 400_000);
        history_fail.seed_receipt(&hold);
        let writer = crate::commands::value_audit::require_value_audit_writer(
            &history_fail.profile,
            &history_fail.name,
        )
        .expect("writer");
        break_clear_history(
            &history_fail.profile.audit_log_path,
            &mut writer.lock().expect("writer lock"),
        );
        let log_path = &history_fail.profile.audit_log_path;
        let window_before = history_fail.window_bytes();
        let audit_before = std::fs::read(log_path).expect("log");
        let (code, envelope) = history_fail.clear(&hold.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        let (err_code, err_msg) = refusal(&envelope);
        assert_eq!(err_code, "audit.chain_key_unavailable", "{envelope}");
        assert!(
            err_msg.contains("audit.history_unverified"),
            "public clear surfaces retained-history refusal: {envelope}"
        );
        assert_eq!(history_fail.requests().await, Vec::<String>::new());
        assert_eq!(history_fail.window_bytes(), window_before);
        assert_eq!(std::fs::read(log_path).expect("log"), audit_before);
        assert!(history_fail.held(&hold.envelope_hash));
        assert_eq!(
            history_fail.receipt_of(&hold.envelope_hash),
            Some(ReceiptStatus::Pending)
        );

        // 2b. Once the writer is held, a broken retained archive during
        // `clear_row_recorded` refuses with the integrity error's own typed
        // `audit.chain_broken` code and leaves durable state unchanged.
        let receipts = history_fail.receipts();
        let stored_receipt = receipts
            .get(&hold.envelope_hash)
            .expect("store")
            .expect("receipt");
        let stored_hold = history_fail
            .window()
            .pending_reservations(&history_fail.profile)
            .expect("window")
            .into_iter()
            .find(|r| r.id == hold.envelope_hash)
            .expect("hold");
        crate::common::render::take_rendered_for_test();
        let code = resolve_ambiguous_with_writer(
            &ClearArgs {
                envelope_hash: hold.envelope_hash.clone(),
                profile: Some(history_fail.name.clone()),
                acknowledge: true,
                acknowledge_unbounded: true,
                output: OutputFormat::Json,
            },
            &ResolvedProfileName::from_flag(&history_fail.name),
            &history_fail.profile,
            &writer,
            &history_fail.window(),
            &receipts,
            Some(&stored_receipt),
            Some(&stored_hold),
            None,
        );
        let envelope = crate::test_rpc::last_rendered();
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            refusal(&envelope).0,
            "audit.chain_broken",
            "verified-history failure emits its typed audit integrity code: {envelope}"
        );
        assert_eq!(history_fail.requests().await, Vec::<String>::new());
        assert_eq!(history_fail.window_bytes(), window_before);
        assert_eq!(std::fs::read(log_path).expect("log"), audit_before);
        assert!(history_fail.held(&hold.envelope_hash));
        assert_eq!(
            history_fail.receipt_of(&hold.envelope_hash),
            Some(ReceiptStatus::Pending)
        );
        drop(writer);
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(&history_fail.name);
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(&acquire_fail.name);
    }

    /// The clear selects its target from authenticated testnet state on
    /// either setting. A linked standard `sent_outcome_unknown` operation,
    /// untimed under an edited receipt bound and timed, clears and becomes
    /// `cancelled`; an interrupted transition finishes once on a re-run; a
    /// repeat clear refuses as already cleared. A cross-wired receipt leaves
    /// the other operation untouched, and one that names another transaction
    /// than its hold refuses unchanged. A protected linked operation refuses
    /// with `profile.protections_enablement_invalid` before any request, also
    /// after the profile is switched to standard. A missing target refuses
    /// before that check, and a corrupt window with its typed code.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn retained_protected_clear_uses_authenticated_target() {
        use crate::common::selection_fixture::{Seeded, TestnetFixture};
        let now_s = stellar_agent_core::timefmt::now_unix_ms().expect("clock") / 1_000;

        let fixture = TestnetFixture::new("r5-standard", false).await;
        fixture.answer_transaction("NOT_FOUND").await;

        // An untimed operation outranks the receipt's edited open bound.
        let untimed = fixture.seed_exposed("r5-untimed", 0x71, 0);
        fixture.seed_receipt(&Seeded {
            max_time: now_s + 3_600,
            ..untimed.clone()
        });
        let (code, envelope) = fixture.clear(&untimed.envelope_hash, true, false).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(refusal(&envelope).0, "submission.unbounded_exposure");
        assert_eq!(
            fixture.state_of(&untimed),
            OperationState::SentOutcomeUnknown
        );
        let (code, envelope) = fixture.clear(&untimed.envelope_hash, true, true).await;
        assert_eq!(code, 0, "{envelope}");
        assert_eq!(fixture.state_of(&untimed), OperationState::Cancelled);
        assert_eq!(
            fixture.receipt_of(&untimed.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
        let (code, envelope) = fixture.clear(&untimed.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        let (code, message) = refusal(&envelope);
        assert_eq!(code, "submission.not_clearable");
        assert!(message.contains("already cleared"), "{message}");

        // A timed operation past its bound clears; an interrupted transition
        // leaves the operation unknown until the re-run finishes it once.
        // Each fixture holds one exposure of its source and sequence.
        let fixture = TestnetFixture::new("r5-standard-timed", false).await;
        fixture.answer_transaction("NOT_FOUND").await;
        let timed = fixture.seed_exposed("r5-timed", 0x72, now_s - 600);
        fixture.seed_receipt(&timed);
        let path = fixture.window().path().to_path_buf();
        let key_id = fixture.profile.policy_window_state_key_id.clone();
        BEFORE_OPERATION_TRANSITION.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let lock = stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
                    &path, &key_id,
                )
                .expect("test window lock");
                Some(Box::new(lock) as TransitionHookGuard)
            }));
        });
        let (code, envelope) = fixture.clear(&timed.envelope_hash, true, false).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(refusal(&envelope).0, "submission.record_unavailable");
        assert_eq!(
            fixture.receipt_of(&timed.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
        assert_eq!(fixture.state_of(&timed), OperationState::SentOutcomeUnknown);
        let (code, envelope) = fixture.clear(&timed.envelope_hash, true, false).await;
        assert_eq!(code, 0, "{envelope}");
        assert_eq!(fixture.state_of(&timed), OperationState::Cancelled);
        assert_eq!(
            fixture.rows_of("submission_receipt_cleared", &timed.envelope_hash),
            1
        );

        // A receipt carrying another envelope's transaction hash selects no
        // operation; the other operation stays unknown.
        let fixture = TestnetFixture::new("r5-standard-cross", false).await;
        fixture.answer_transaction("NOT_FOUND").await;
        let other = fixture.seed_exposed("r5-other", 0x73, 0);
        let cross = Seeded {
            operation_id: None,
            tx_hash: other.tx_hash.clone(),
            envelope_hash: stellar_agent_core::hex::encode(&[0x74; 32]),
            max_time: 0,
        };
        fixture.seed_receipt(&cross);
        let _ = fixture.clear(&cross.envelope_hash, true, true).await;
        assert_eq!(fixture.state_of(&other), OperationState::SentOutcomeUnknown);
        assert_eq!(
            fixture.receipt_of(&other.envelope_hash),
            None,
            "the other operation's receipt key is untouched"
        );

        // A receipt keyed by one envelope cannot write a clear row for another.
        let fixture = TestnetFixture::new("r5-wrong-key", false).await;
        fixture.answer_transaction("NOT_FOUND").await;
        let exposed = fixture.seed_exposed("r5-exposed", 0x75, 0);
        let entry = TestnetFixture::unlinked(0x76, 0);
        fixture.seed_receipt(&entry);
        edit_receipt(
            &fixture.receipts().file_path().expect("receipt file"),
            &entry.envelope_hash,
            [("envelope_hash", serde_json::json!(exposed.envelope_hash))],
        );
        let (code, envelope) = fixture.clear(&entry.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(refusal(&envelope).0, "submission.record_unavailable");
        assert!(fixture.requests().await.is_empty());
        for hash in [&entry.envelope_hash, &exposed.envelope_hash] {
            assert_eq!(fixture.rows_of("submission_receipt_cleared", hash), 0);
        }
        assert_eq!(
            fixture.state_of(&exposed),
            OperationState::SentOutcomeUnknown
        );

        // A receipt that names another transaction than its authenticated hold
        // refuses before any request and changes nothing.
        let fixture = TestnetFixture::new("r5-standard-mismatch", false).await;
        let held = fixture.seed_exposed("r5-held", 0x78, 0);
        fixture.seed_hold(&held, 400_000);
        let edited = Seeded {
            tx_hash: stellar_agent_core::hex::encode(&[0x79; 32]),
            ..held.clone()
        };
        fixture.seed_receipt(&edited);
        let receipt = fixture.receipts().get(&held.envelope_hash).expect("store");
        let window = fixture.window_bytes();
        let audit = fixture.audit_rows();
        let (code, envelope) = fixture.clear(&held.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            refusal(&envelope).0,
            "submission.record_unavailable",
            "{envelope}"
        );
        assert_transaction_message(&envelope, &edited.tx_hash, &held.tx_hash);
        assert_eq!(fixture.requests().await, Vec::<String>::new());
        assert_eq!(fixture.window_bytes(), window, "hold and operation");
        assert_eq!(fixture.audit_rows(), audit);
        assert_eq!(
            fixture.receipts().get(&held.envelope_hash).expect("store"),
            receipt
        );

        // A corrupt window refuses with its typed code before any request.
        let corrupt = TestnetFixture::new("r5-corrupt", false).await;
        let receipt_only = TestnetFixture::unlinked(0x75, 0);
        corrupt.seed_receipt(&receipt_only);
        std::fs::create_dir_all(corrupt.window().path().parent().expect("dir")).expect("dir");
        std::fs::write(corrupt.window().path(), b"corrupt-testnet-window").expect("corrupt");
        let expected = corrupt
            .window()
            .require_chain_scope(
                &corrupt.profile,
                &stellar_agent_network::policy_state::ChainScope::for_chain(
                    corrupt.profile.chain_id,
                ),
            )
            .expect_err("corrupt")
            .submission_code();
        let (code, envelope) = corrupt.clear(&receipt_only.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(refusal(&envelope).0, expected, "{envelope}");
        assert_eq!(corrupt.requests().await, Vec::<String>::new());
        assert_eq!(
            corrupt.receipt_of(&receipt_only.envelope_hash),
            Some(ReceiptStatus::Pending)
        );

        // A protected linked operation needs the protected enablement, which
        // this profile cannot pass, before and after it is switched to
        // standard; a missing target refuses before that check.
        let mut protected = TestnetFixture::new("r5-protected", true).await;
        let linked = protected.seed_exposed("r5-protected-order", 0x76, 0);
        protected.seed_receipt(&linked);
        let missing = stellar_agent_core::hex::encode(&[0x77; 32]);
        for current in [true, false] {
            protected.set_protected(current);
            let window = protected.window_bytes();
            let audit = protected.audit_rows();
            let (code, envelope) = protected.clear(&missing, true, true).await;
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(refusal(&envelope).0, "submission.record_unavailable");
            let (code, envelope) = protected.clear(&linked.envelope_hash, true, true).await;
            assert_eq!(code, 1, "current={current}: {envelope}");
            let (code, message) = refusal(&envelope);
            assert_eq!(code, "profile.protections_enablement_invalid", "{envelope}");
            assert!(message.contains("mainnet_table"), "{message}");
            assert_eq!(protected.requests().await, Vec::<String>::new());
            assert_eq!(protected.window_bytes(), window);
            assert_eq!(protected.audit_rows(), audit);
            assert_eq!(
                protected.state_of(&linked),
                OperationState::SentOutcomeUnknown
            );
            assert_eq!(
                protected.receipt_of(&linked.envelope_hash),
                Some(ReceiptStatus::Pending)
            );
        }
    }

    /// The oracle a clear asks is chosen by the selected exposure's
    /// authenticated requirements, never by the profile's chain alone: a
    /// protected testnet operation selects protected testnet requirements,
    /// under which a testnet oracle answers and a mainnet, custom-network or
    /// unsupported-protocol oracle refuses before its transaction is read. A
    /// standard testnet operation selects standard requirements, so no
    /// oracle is asked. A protected exposure whose profile has no
    /// enablement never falls back to a primary-only clear. A mainnet
    /// oracle read stays usable in this build.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn receipt_oracle_follows_retained_chain() {
        use crate::common::selection_fixture::TestnetFixture;
        use stellar_agent_core::profile::caip2::{Caip2, MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        use wiremock::matchers::{body_partial_json, method};

        let fixture = TestnetFixture::new("r6-protected", true).await;
        let linked = fixture.seed_exposed("r6-protected-order", 0x81, 0);
        fixture.seed_receipt(&linked);
        let selection = stellar_agent_network::submission_flow::clear_requirements(
            &fixture.profile,
            &fixture.window(),
            &linked.tx_hash,
            &linked.envelope_hash,
        )
        .expect("selection");
        assert!(!selection.ambiguous);
        assert_eq!(selection.requirements.chain(), Caip2::Testnet);
        assert!(selection.requirements.is_protected());

        let (_testnet_server, testnet_oracle) =
            oracle_reporting(TESTNET_PASSPHRASE, "NOT_FOUND").await;
        oracle_precheck(
            &testnet_oracle,
            selection.requirements,
            &unnamed_profile(),
            &linked.tx_hash,
            oracle_deadline(),
            OracleVeto::SuccessAndFailure,
        )
        .await
        .expect("a testnet oracle serves the selected chain");

        for reported in [MAINNET_PASSPHRASE, "Custom Network ; 2026"] {
            let (server, oracle) = oracle_reporting(reported, "NOT_FOUND").await;
            let (code, message) = oracle_refusal_error(
                oracle_precheck(
                    &oracle,
                    selection.requirements,
                    &unnamed_profile(),
                    &linked.tx_hash,
                    oracle_deadline(),
                    OracleVeto::Nothing,
                )
                .await,
            );
            assert_eq!(code, "submission.not_clearable", "{reported}");
            assert!(
                message.starts_with("the oracle did not establish that it serves testnet"),
                "{message}"
            );
            assert_eq!(
                crate::test_rpc::methods(&server).await,
                ["getNetwork"],
                "the transaction is never asked"
            );
        }

        let unsupported = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "getNetwork" }),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({ "passphrase": TESTNET_PASSPHRASE, "protocolVersion": 999 }),
            ))
            .mount(&unsupported)
            .await;
        let oracle =
            stellar_agent_network::StellarRpcClient::new(&unsupported.uri()).expect("client");
        let (code, _) = oracle_refusal_error(
            oracle_precheck(
                &oracle,
                selection.requirements,
                &unnamed_profile(),
                &linked.tx_hash,
                oracle_deadline(),
                OracleVeto::Nothing,
            )
            .await,
        );
        assert_eq!(
            code, "submission.not_clearable",
            "protected testnet is strict"
        );
        assert_eq!(crate::test_rpc::methods(&unsupported).await, ["getNetwork"]);

        // The public clear of the protected exposure never downgrades to an
        // ordinary primary-only clear without its enablement.
        let (code, envelope) = fixture.clear(&linked.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            refusal(&envelope).0,
            "profile.protections_enablement_invalid"
        );
        assert_eq!(fixture.requests().await, Vec::<String>::new());

        // A standard operation selects standard requirements: no oracle.
        let standard = TestnetFixture::new("r6-standard", false).await;
        let ordinary = standard.seed_exposed("r6-standard-order", 0x82, 0);
        let selection = stellar_agent_network::submission_flow::clear_requirements(
            &standard.profile,
            &standard.window(),
            &ordinary.tx_hash,
            &ordinary.envelope_hash,
        )
        .expect("selection");
        assert!(!selection.ambiguous);
        assert!(!selection.requirements.is_protected());

        // A mainnet read stays usable whatever the build.
        let (_mainnet_server, mainnet_oracle) =
            oracle_reporting(MAINNET_PASSPHRASE, "NOT_FOUND").await;
        let checked = oracle_precheck(
            &mainnet_oracle,
            protected_chains()[0].0,
            &unnamed_profile(),
            &linked.tx_hash,
            oracle_deadline(),
            OracleVeto::SuccessAndFailure,
        )
        .await;
        assert!(
            checked.is_ok(),
            "mainnet-write={}",
            stellar_agent_core::build_info::MAINNET_WRITE
        );
    }

    /// Runs public `tx receipt clear` on an enabled protected-testnet fixture
    /// in both feature builds, exercising the public oracle-selection branch
    /// end-to-end: valid testnet oracle clears, wrong chain or unsupported
    /// protocol refuses before `getTransaction`, independent host/provider
    /// bindings refuse before any request, `submit_timeout_seconds` deadlines
    /// bound both `getNetwork` and `getTransaction`, and oracle veto rules
    /// hold for bounded-hold, unheld-timed and untimed-hold exposures with
    /// unchanged durable state on every refusal.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn public_protected_testnet_clear_enforces_oracle_rules() {
        use crate::common::selection_fixture::{ORACLE_HOST, PRIMARY_HOST, TestnetFixture};
        use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        use wiremock::matchers::{body_partial_json, method};

        let now_s = stellar_agent_core::timefmt::now_unix_ms().expect("clock") / 1_000;
        let supported_protocol =
            *stellar_agent_network::endpoint_identity::SUPPORTED_PROTOCOL_VERSIONS.start();

        // 1. Valid testnet oracle + supported protocol + NOT_FOUND clears.
        let (ok_oracle, _) = oracle_reporting(TESTNET_PASSPHRASE, "NOT_FOUND").await;
        let mut valid = TestnetFixture::new("r6-pub-valid", true).await;
        valid.answer_transaction("NOT_FOUND").await;
        let linked = valid.seed_exposed("r6-pub-valid-op", 0x83, 0);
        valid.seed_receipt(&linked);
        valid.seed_hold(&linked, 400_000);
        valid.enable_protected(&ok_oracle.uri());
        let (code, envelope) = valid.clear(&linked.envelope_hash, true, true).await;
        assert_eq!(code, 0, "{envelope}");
        assert_eq!(
            valid.receipt_of(&linked.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
        assert_eq!(valid.state_of(&linked), OperationState::Cancelled);
        assert!(!valid.held(&linked.envelope_hash));
        assert_eq!(
            valid.rows_of("submission_receipt_cleared", &linked.envelope_hash),
            1
        );
        assert_eq!(
            crate::test_rpc::methods(&ok_oracle).await,
            ["getNetwork", "getTransaction"]
        );

        // 2. Wrong chain (mainnet, custom) and unsupported protocol (999)
        // refuse before `getTransaction` with no durable effects.
        let mut wrong = TestnetFixture::new("r6-pub-wrong-oracle", true).await;
        wrong.answer_transaction("NOT_FOUND").await;
        let linked = wrong.seed_exposed("r6-pub-wrong-op", 0x84, 0);
        wrong.seed_receipt(&linked);
        wrong.seed_hold(&linked, 400_000);
        let (seed_oracle, _) = oracle_reporting(TESTNET_PASSPHRASE, "NOT_FOUND").await;
        wrong.enable_protected(&seed_oracle.uri());
        let window_before = wrong.window_bytes();
        let audit_before = wrong.audit_rows();

        for reported in [MAINNET_PASSPHRASE, "Custom Network ; 2026"] {
            let (bad_oracle, _) = oracle_reporting(reported, "NOT_FOUND").await;
            wrong.route_oracle(&bad_oracle.uri());
            let (code, envelope) = wrong.clear(&linked.envelope_hash, true, true).await;
            assert_eq!(code, 1, "{reported}: {envelope}");
            let (err_code, err_msg) = refusal(&envelope);
            assert_eq!(err_code, "submission.not_clearable", "{envelope}");
            assert!(
                err_msg.starts_with("the oracle did not establish that it serves testnet"),
                "{err_msg}"
            );
            assert_eq!(
                crate::test_rpc::methods(&bad_oracle).await,
                ["getNetwork"],
                "{reported}: wrong-chain oracle never receives getTransaction"
            );
            assert_eq!(wrong.window_bytes(), window_before);
            assert_eq!(wrong.audit_rows(), audit_before);
            assert_eq!(
                wrong.receipt_of(&linked.envelope_hash),
                Some(ReceiptStatus::Pending)
            );
            assert_eq!(wrong.state_of(&linked), OperationState::SentOutcomeUnknown);
            assert!(wrong.held(&linked.envelope_hash));
        }

        let bad_proto = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "getNetwork" }),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({ "passphrase": TESTNET_PASSPHRASE, "protocolVersion": 999 }),
            ))
            .mount(&bad_proto)
            .await;
        wrong.route_oracle(&bad_proto.uri());
        let (code, envelope) = wrong.clear(&linked.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(refusal(&envelope).0, "submission.not_clearable");
        assert_eq!(crate::test_rpc::methods(&bad_proto).await, ["getNetwork"]);
        assert_eq!(wrong.window_bytes(), window_before);
        assert_eq!(wrong.audit_rows(), audit_before);
        assert_eq!(
            wrong.receipt_of(&linked.envelope_hash),
            Some(ReceiptStatus::Pending)
        );
        assert_eq!(wrong.state_of(&linked), OperationState::SentOutcomeUnknown);
        assert!(wrong.held(&linked.envelope_hash));

        // 3. Independent host/provider binding refuses before any request
        // and leaves durable state untouched.
        let profile_path = wrong.profiles_dir().join(format!("{}.toml", wrong.name));
        let good_toml = std::fs::read_to_string(&profile_path).expect("profile toml");
        let (idle_oracle, _) = oracle_reporting(TESTNET_PASSPHRASE, "NOT_FOUND").await;
        wrong.route_oracle(&idle_oracle.uri());
        let primary_before = wrong.requests().await.len();

        // 3a. Moved oracle host (both URL and oracle record host moved).
        let moved_toml = good_toml.replace(ORACLE_HOST, "moved-oracle.example.invalid");
        assert_ne!(moved_toml, good_toml);
        std::fs::write(&profile_path, &moved_toml).expect("write moved oracle");
        let (code, envelope) = wrong.clear(&linked.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        let (err_code, err_msg) = refusal(&envelope);
        assert_eq!(
            err_code, "profile.protections_enablement_invalid",
            "{envelope}"
        );
        assert!(err_msg.contains("on_disk_oracle_host"), "{err_msg}");
        assert_eq!(wrong.requests().await.len(), primary_before);
        assert_eq!(
            crate::test_rpc::methods(&idle_oracle).await,
            Vec::<String>::new()
        );
        assert_eq!(wrong.window_bytes(), window_before);
        assert_eq!(wrong.audit_rows(), audit_before);
        assert!(wrong.held(&linked.envelope_hash));

        // 3b. Same operator as primary, same host as primary, and
        // non-independent declaration each refuse before any request.
        for (label, mutated) in [
            (
                "same-operator",
                good_toml.replace("Fixture oracle operator", "Fixture primary operator"),
            ),
            ("same-host", good_toml.replace(ORACLE_HOST, PRIMARY_HOST)),
            (
                "not-independent",
                good_toml.replace(
                    "independent_of_primary = true",
                    "independent_of_primary = false",
                ),
            ),
        ] {
            assert_ne!(mutated, good_toml, "{label}");
            std::fs::write(&profile_path, &mutated).expect("write mutated profile");
            let (code, envelope) = wrong.clear(&linked.envelope_hash, true, true).await;
            assert_eq!(code, 1, "{label}: {envelope}");
            assert_eq!(
                refusal(&envelope).0,
                "validation.provider_attestation_invalid",
                "{label}: {envelope}"
            );
            assert_eq!(wrong.requests().await.len(), primary_before, "{label}");
            assert_eq!(
                crate::test_rpc::methods(&idle_oracle).await,
                Vec::<String>::new(),
                "{label}"
            );
            assert_eq!(wrong.window_bytes(), window_before, "{label}");
            assert_eq!(wrong.audit_rows(), audit_before, "{label}");
            assert_eq!(
                wrong.receipt_of(&linked.envelope_hash),
                Some(ReceiptStatus::Pending),
                "{label}"
            );
            assert_eq!(
                wrong.state_of(&linked),
                OperationState::SentOutcomeUnknown,
                "{label}"
            );
            assert!(wrong.held(&linked.envelope_hash), "{label}");
        }
        std::fs::write(&profile_path, &good_toml).expect("restore profile");

        // 4. Deadlines: `submit_timeout_seconds = Some(1)` bounds both
        // `getNetwork` and `getTransaction`, leaving durable state untouched.
        wrong.profile.submit_timeout_seconds = Some(1);
        wrong.save();

        let slow_net = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "getNetwork" }),
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(2_500)),
            )
            .mount(&slow_net)
            .await;
        wrong.route_oracle(&slow_net.uri());
        let (code, envelope) = wrong.clear(&linked.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            refusal(&envelope).0,
            "network.rpc_unreachable",
            "{envelope}"
        );
        assert_eq!(crate::test_rpc::methods(&slow_net).await, ["getNetwork"]);
        assert_eq!(wrong.window_bytes(), window_before);
        assert_eq!(wrong.audit_rows(), audit_before);
        assert!(wrong.held(&linked.envelope_hash));

        let slow_tx = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "getNetwork" }),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "passphrase": TESTNET_PASSPHRASE,
                    "protocolVersion": supported_protocol,
                }),
            ))
            .mount(&slow_tx)
            .await;
        wiremock::Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "getTransaction" }),
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(2_500)),
            )
            .mount(&slow_tx)
            .await;
        wrong.route_oracle(&slow_tx.uri());
        let (code, envelope) = wrong.clear(&linked.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            refusal(&envelope).0,
            "network.rpc_unreachable",
            "{envelope}"
        );
        assert_eq!(
            crate::test_rpc::methods(&slow_tx).await,
            ["getNetwork", "getTransaction"]
        );
        assert_eq!(wrong.window_bytes(), window_before);
        assert_eq!(wrong.audit_rows(), audit_before);
        assert_eq!(
            wrong.receipt_of(&linked.envelope_hash),
            Some(ReceiptStatus::Pending)
        );
        assert_eq!(wrong.state_of(&linked), OperationState::SentOutcomeUnknown);
        assert!(wrong.held(&linked.envelope_hash));

        // 5a. Bounded hold: oracle SUCCESS and FAILED both veto the clear.
        let mut bounded = TestnetFixture::new("r6-pub-bounded", true).await;
        bounded.answer_transaction("NOT_FOUND").await;
        let linked = bounded.seed_exposed("r6-pub-bounded-op", 0x85, now_s - 600);
        bounded.seed_receipt(&linked);
        bounded.seed_hold(&linked, 400_000);
        let (oracle_success, _) = oracle_reporting(TESTNET_PASSPHRASE, "SUCCESS").await;
        bounded.enable_protected(&oracle_success.uri());
        let window_before = bounded.window_bytes();
        let audit_before = bounded.audit_rows();
        let (code, envelope) = bounded.clear(&linked.envelope_hash, true, false).await;
        assert_eq!(code, 1, "{envelope}");
        let (err_code, err_msg) = refusal(&envelope);
        assert_eq!(err_code, "submission.not_clearable", "{envelope}");
        assert!(err_msg.contains("the oracle"), "{err_msg}");
        assert_eq!(
            crate::test_rpc::methods(&oracle_success).await,
            ["getNetwork", "getTransaction"]
        );
        assert_eq!(bounded.window_bytes(), window_before);
        assert_eq!(bounded.audit_rows(), audit_before);
        assert!(bounded.held(&linked.envelope_hash));

        let (oracle_failed, _) = oracle_reporting(TESTNET_PASSPHRASE, "FAILED").await;
        bounded.route_oracle(&oracle_failed.uri());
        let (code, envelope) = bounded.clear(&linked.envelope_hash, true, false).await;
        assert_eq!(code, 1, "{envelope}");
        let (err_code, err_msg) = refusal(&envelope);
        assert_eq!(err_code, "submission.not_clearable", "{envelope}");
        assert!(err_msg.contains("the oracle"), "{err_msg}");
        assert_eq!(
            crate::test_rpc::methods(&oracle_failed).await,
            ["getNetwork", "getTransaction"]
        );
        assert_eq!(bounded.window_bytes(), window_before);
        assert_eq!(bounded.audit_rows(), audit_before);
        assert!(bounded.held(&linked.envelope_hash));

        // 5b. Unheld timed op: oracle SUCCESS vetoes; oracle FAILED clears.
        let mut unheld = TestnetFixture::new("r6-pub-unheld", true).await;
        unheld.answer_transaction("NOT_FOUND").await;
        let linked = unheld.seed_exposed("r6-pub-unheld-op", 0x86, now_s - 600);
        unheld.seed_receipt(&linked);
        let (oracle_success, _) = oracle_reporting(TESTNET_PASSPHRASE, "SUCCESS").await;
        unheld.enable_protected(&oracle_success.uri());
        let window_before = unheld.window_bytes();
        let audit_before = unheld.audit_rows();
        let (code, envelope) = unheld.clear(&linked.envelope_hash, true, false).await;
        assert_eq!(code, 1, "{envelope}");
        let (err_code, err_msg) = refusal(&envelope);
        assert_eq!(err_code, "submission.not_clearable", "{envelope}");
        assert!(err_msg.contains("the oracle"), "{err_msg}");
        assert_eq!(unheld.window_bytes(), window_before);
        assert_eq!(unheld.audit_rows(), audit_before);

        let (oracle_failed, _) = oracle_reporting(TESTNET_PASSPHRASE, "FAILED").await;
        unheld.route_oracle(&oracle_failed.uri());
        let (code, envelope) = unheld.clear(&linked.envelope_hash, true, false).await;
        assert_eq!(code, 0, "{envelope}");
        assert_eq!(
            unheld.receipt_of(&linked.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
        assert_eq!(unheld.state_of(&linked), OperationState::Cancelled);
        assert_eq!(
            crate::test_rpc::methods(&oracle_failed).await,
            ["getNetwork", "getTransaction"]
        );

        // 5c. Untimed hold: oracle SUCCESS does not veto once both
        // acknowledgements are supplied, and missing `--acknowledge-unbounded`
        // refuses with unchanged durable state.
        let mut untimed = TestnetFixture::new("r6-pub-untimed", true).await;
        untimed.answer_transaction("NOT_FOUND").await;
        let linked = untimed.seed_exposed("r6-pub-untimed-op", 0x87, 0);
        untimed.seed_receipt(&linked);
        untimed.seed_hold(&linked, 400_000);
        let (oracle_success, _) = oracle_reporting(TESTNET_PASSPHRASE, "SUCCESS").await;
        untimed.enable_protected(&oracle_success.uri());
        drop(
            crate::commands::value_audit::require_value_audit_writer(
                &untimed.profile,
                &untimed.name,
            )
            .expect("writer"),
        );
        let window_before = untimed.window_bytes();
        let audit_before = untimed.audit_rows();
        let (code, envelope) = untimed.clear(&linked.envelope_hash, true, false).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            refusal(&envelope).0,
            "submission.unbounded_exposure",
            "{envelope}"
        );
        assert_eq!(untimed.window_bytes(), window_before);
        assert_eq!(untimed.audit_rows(), audit_before);
        assert_eq!(
            untimed.rows_of("submission_receipt_cleared", &linked.envelope_hash),
            0
        );
        assert!(untimed.held(&linked.envelope_hash));

        let (code, envelope) = untimed.clear(&linked.envelope_hash, true, true).await;
        assert_eq!(code, 0, "{envelope}");
        assert_eq!(
            untimed.receipt_of(&linked.envelope_hash),
            Some(ReceiptStatus::ClearedByOperator)
        );
        assert_eq!(untimed.state_of(&linked), OperationState::Cancelled);
        assert!(!untimed.held(&linked.envelope_hash));
        assert_eq!(
            untimed.rows_of("submission_receipt_cleared", &linked.envelope_hash),
            1
        );
    }

    /// A submit timeout no deadline can represent refuses the clear with
    /// `validation.config_invalid` naming `submit_timeout_seconds`, before
    /// the receipt store is opened and any request, and with nothing changed.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn an_unrepresentable_oracle_deadline_refuses_before_any_request() {
        // Windows `Instant` represents `u64` seconds, so `i64::MAX` succeeds there.
        #[cfg(unix)]
        {
            use crate::common::selection_fixture::TestnetFixture;
            let mut fixture = TestnetFixture::new("carry-deadline", false).await;
            fixture.profile.submit_timeout_seconds = Some(u64::try_from(i64::MAX).expect("max"));
            fixture.store_profile();
            let window = fixture.window_bytes();
            let (code, envelope) = fixture
                .clear(
                    &TestnetFixture::unlinked(0x91, 0).envelope_hash,
                    true,
                    false,
                )
                .await;
            assert_eq!(code, 1, "{envelope}");
            let (code, message) = refusal(&envelope);
            assert_eq!(code, "validation.config_invalid", "{envelope}");
            assert!(message.contains(SUBMIT_TIMEOUT_FIELD), "{message}");
            assert_eq!(fixture.requests().await, Vec::<String>::new(), "no request");
            assert_eq!(fixture.window_bytes(), window);
            assert!(!fixture.root().join("receipts").exists(), "no folder");
            assert!(!fixture.profile.audit_log_path.exists(), "no audit log");
        }
    }

    /// Mainnet clear tests: the operation clear helpers on seeded exposed
    /// operations, and `run_clear` on a stored mainnet profile whose primary
    /// and oracle hosts are routed to mocked endpoints.
    #[cfg(feature = "mainnet-write")]
    mod mainnet_clear {
        use serde_json::{Value, json};
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;

        use super::*;
        use crate::common::protected_write_fixture::{AGENT_SEED, ProtectedWriteFixture, Spec};
        use crate::test_rpc::{ClassicRpc, last_rendered};

        /// Seeds a mainnet exposed operation in `SentOutcomeUnknown` for unit tests of clear helpers.
        #[allow(
            clippy::too_many_arguments,
            reason = "test helper seeding operation fixture fields"
        )]
        fn seed_unit_operation(
            window: &PersistedWindowStore,
            profile: &Profile,
            writer: &std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
            business_id: &str,
            tx_hash: [u8; 32],
            envelope_hash: [u8; 32],
            sequence: i64,
            max_time: u64,
        ) -> OperationId {
            use stellar_agent_core::policy::pin::{self, Pin, PinScope};
            use stellar_agent_core::policy::state_lock::WindowStoreLock;
            use stellar_agent_core::profile::caip2::Caip2;
            use stellar_agent_core::protected::decision::AuthorityScope;
            use stellar_agent_network::checked::CheckedConsumer;
            use stellar_agent_network::checked::digest::BindingFacts;
            use stellar_agent_network::policy_state::{
                AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, ChainScope,
                ConsumptionBinding, DomainBinding, ExposureIdentity, IntentSlot, MintAuthority,
                MintRequest, NativeReservation, OpenOutcome, OpenRequest, OperationKind,
                OperationLink, OperationTool, PolicyAuthorityBinding, SubmissionBinding,
            };

            let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
            let lock =
                WindowStoreLock::acquire_for(window.path(), &profile.policy_window_state_key_id)
                    .expect("window lock");
            let scope = PinScope::for_profile(window.path(), profile);
            if matches!(
                pin::read(&lock, &scope).expect("pin"),
                pin::PinState::Absent
            ) {
                pin::write_for_test(&lock, &scope, &Pin::new(1, [7; 32], [9; 32]).expect("pin"))
                    .expect("write pin");
            }
            drop(lock);

            let source = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
            let open_req = OpenRequest {
                business_id: Some(BusinessId::parse(business_id).expect("business id")),
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                envelope_xdr: Some("AAAASTORED".to_owned()),
                intent: IntentSlot::Canonical {
                    intent_digest: tx_hash,
                    intent: serde_json::json!({ "op": "pay" }),
                },
                prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
                rule_ttl_ms: None,
            };
            let handle = {
                let mut guard = writer.lock().expect("writer");
                let mut recorder = OperationRecorder::new(window, profile, &mut *guard, "req-open");
                let open_outcome = recorder.open(&open_req).expect("open");
                match open_outcome {
                    OpenOutcome::New(handle) => Some(handle),
                    _ => None,
                }
                .expect("fresh business_id must open a new operation")
            };
            let mint = MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                intent_digest: Some(tx_hash),
                predecessor: None,
                approval_operation: None,
                chain: Caip2::Mainnet,
                consumer: CheckedConsumer::CliPay,
                binding: DomainBinding::Transaction {
                    unsigned_envelope_sha256: envelope_hash,
                    tx_hash,
                    source: source.to_owned(),
                    sequence,
                    max_time: (max_time > 0).then_some(max_time),
                },
                policy_sequence: 1,
                policy_digest: [7; 32],
                authority: MintAuthority::Policy(PolicyAuthorityBinding {
                    policy_digest: [7; 32],
                    policy_sequence: 1,
                    rule_index: 0,
                    evaluated_at_ms: now_ms,
                    governing_until_ms: now_ms + 600_000,
                    scope: AuthorityScope::Classic,
                }),
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: 60_000,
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
                holds: vec![],
                parent: None,
                operation: Some(OperationLink {
                    operation_id: handle.id(),
                    attempt_index: 1,
                }),
                floor: None,
                native_reservation: Some(NativeReservation {
                    debit_stroops: 10_000_000,
                    fee_stroops: 100,
                }),
            };
            let started = {
                let mut guard = writer.lock().expect("writer");
                let mut recorder =
                    OperationRecorder::new(window, profile, &mut *guard, "req-begin");
                recorder
                    .begin_attempt(
                        &handle,
                        &AttemptRequest {
                            envelope: Some(AttemptEnvelope {
                                xdr: "AAAAENVELOPE".to_owned(),
                                unsigned_envelope_sha256: envelope_hash,
                            }),
                            authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                            send_by_ms: u64::MAX,
                        },
                    )
                    .expect("begin")
            };
            let minted = started.minted.as_ref().expect("minted");
            stellar_agent_network::checked::test_support::consume_minted(
                window,
                profile,
                &mint,
                minted,
                &ConsumptionBinding::Transaction(SubmissionBinding {
                    destinations: Default::default(),
                    chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
                    fee_bump: None,
                    envelope_hash,
                    tx_hash,
                    source: source.to_owned(),
                    sequence,
                    max_time,
                    pending_since_ms: now_ms,
                    submission_ledger: 1_000,
                    submission_anchor: None,
                }),
            )
            .expect("consume");
            let exposure = ExposureIdentity::Classic {
                envelope_sha256: envelope_hash,
                tx_hash,
                sequence,
                max_time,
                receipt: stellar_agent_core::hex::encode(&envelope_hash),
            };
            {
                let mut guard = writer.lock().expect("writer");
                let mut recorder =
                    OperationRecorder::new(window, profile, &mut *guard, "req-expose");
                recorder
                    .expose(handle.id(), started.attempt_index, &exposure, Some(1_000))
                    .expect("expose");
                recorder
                    .transition(
                        handle.id(),
                        Some(started.attempt_index),
                        OperationState::SentOutcomeUnknown,
                        &TransitionEvidence::default(),
                    )
                    .expect("unknown");
            }
            handle.id()
        }

        /// `pending_operation_clear` resolves authenticated classic
        /// `SentOutcomeUnknown` exposures and their bounds on both chains.
        /// An empty window or cross-wired envelope selects nothing.
        /// Corrupt storage refuses the lookup.
        #[tokio::test(flavor = "current_thread")]
        #[serial]
        async fn pending_operation_clear_resolves_authenticated_classic_unknown_operations() {
            {
                use crate::common::selection_fixture::TestnetFixture;
                let bound =
                    stellar_agent_core::timefmt::now_unix_ms().expect("clock") / 1_000 + 3_600;
                // Each fixture holds one exposure of its source and sequence.
                for (n, max_time) in [(0x13, bound), (0x14, 0)] {
                    let fixture = TestnetFixture::new(&format!("op-unit-testnet-{n}"), false).await;
                    let window = fixture.window();
                    assert_eq!(
                        pending_operation_clear(
                            &window,
                            &fixture.profile,
                            &"aa".repeat(32),
                            &"ab".repeat(32)
                        )
                        .expect("empty testnet window"),
                        None
                    );
                    let seeded = fixture.seed_exposed(&format!("tn-{n}"), n, max_time);
                    assert_eq!(
                        pending_operation_clear(
                            &window,
                            &fixture.profile,
                            &seeded.tx_hash,
                            &seeded.envelope_hash
                        )
                        .expect("testnet target"),
                        Some(OperationClear {
                            operation_id: seeded.operation_id.expect("operation"),
                            attempt_index: 1,
                            max_time,
                        })
                    );
                    assert_eq!(
                        pending_operation_clear(
                            &window,
                            &fixture.profile,
                            &seeded.tx_hash,
                            &"ee".repeat(32)
                        )
                        .expect("cross-wired"),
                        None,
                        "a testnet hash whose exposure names another envelope selects nothing"
                    );
                    std::fs::write(window.path(), b"corrupt-testnet-window").expect("corrupt");
                    let err = pending_operation_clear(
                        &window,
                        &fixture.profile,
                        &seeded.tx_hash,
                        &seeded.envelope_hash,
                    )
                    .expect_err("a corrupt testnet window refuses")
                    .error
                    .expect("error");
                    assert_eq!(err.code, "submission.record_unavailable");
                }
            }

            let storage_sandbox =
                stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            keyring_mock::install().expect("mock keyring");
            let dir = tempfile::tempdir().expect("dir");

            let name = "op-unit-lookup";
            let mut mainnet = Profile::builder_mainnet_named(
                name,
                RPC_URL,
                SIGNER_SERVICE,
                name,
                NONCE_SERVICE,
                name,
            )
            .build();
            mainnet.audit_log_path = dir.path().join("audit.jsonl");
            let coord = &mainnet.audit_log_hash_chain_key_id;
            rotate_keyring_secret_32(&coord.service, &coord.account).expect("audit key");
            let writer = crate::commands::value_audit::require_value_audit_writer(&mainnet, name)
                .expect("w");
            let window = PersistedWindowStore::at_path(dir.path().join(WINDOW_FILE));

            assert_eq!(
                pending_operation_clear(&window, &mainnet, "not-a-hex-hash", &"cd".repeat(32))
                    .expect("non-hex"),
                None
            );
            assert_eq!(
                pending_operation_clear(&window, &mainnet, &"cc".repeat(32), &"cd".repeat(32))
                    .expect("absent"),
                None
            );

            let timed_id = seed_unit_operation(
                &window,
                &mainnet,
                &writer,
                "op-timed",
                [0x11; 32],
                [0x21; 32],
                7,
                1_700_000_000,
            );
            let untimed_id = seed_unit_operation(
                &window,
                &mainnet,
                &writer,
                "op-untimed",
                [0x12; 32],
                [0x22; 32],
                8,
                0,
            );

            assert_eq!(
                pending_operation_clear(&window, &mainnet, &"11".repeat(32), &"21".repeat(32))
                    .expect("timed"),
                Some(OperationClear {
                    operation_id: timed_id,
                    attempt_index: 1,
                    max_time: 1_700_000_000,
                })
            );
            assert_eq!(
                pending_operation_clear(&window, &mainnet, &"11".repeat(32), &"22".repeat(32))
                    .expect("cross-wired"),
                None,
                "a transaction hash whose exposure names another envelope selects nothing"
            );
            assert_eq!(
                pending_operation_clear(&window, &mainnet, &"12".repeat(32), &"22".repeat(32))
                    .expect("untimed"),
                Some(OperationClear {
                    operation_id: untimed_id,
                    attempt_index: 1,
                    max_time: 0,
                })
            );

            apply_operation_clear(
                name,
                Some(&writer),
                OperationClearContext {
                    window: &window,
                    profile: &mainnet,
                    tx_hash: &"11".repeat(32),
                    clear: OperationClear {
                        operation_id: timed_id,
                        attempt_index: 1,
                        max_time: 1_700_000_000,
                    },
                },
            )
            .expect("cancel timed");
            assert_eq!(
                pending_operation_clear(&window, &mainnet, &"11".repeat(32), &"21".repeat(32))
                    .expect("cancelled"),
                None
            );

            std::fs::write(window.path(), b"corrupt-window-file").expect("corrupt");
            let err =
                pending_operation_clear(&window, &mainnet, &"12".repeat(32), &"22".repeat(32))
                    .expect_err("corrupt window refuses");
            assert_eq!(
                err.error.expect("error").code,
                "submission.record_unavailable"
            );
        }

        /// A mainnet profile with one untimed operation in `SentOutcomeUnknown`
        /// and its stored receipt, which a clear has marked, in a wallet home of
        /// its own.
        struct UnitOperationClear {
            // Dropped in this order: the home is restored before its directory
            // is removed.
            _home: stellar_agent_test_support::StellarAgentHomeGuard,
            sandbox: stellar_agent_test_support::sandbox::StateSandbox,
            name: String,
            profile: Profile,
            writer: std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>,
            window: PersistedWindowStore,
            operation_id: OperationId,
            receipts: ReceiptStore,
            record: SubmissionReceipt,
        }

        impl UnitOperationClear {
            const BUSINESS_ID: &str = "op-helper";
            /// A made-up digest that differs from the transaction hash.
            const ENVELOPE_SHA256: [u8; 32] = [0x31; 32];

            /// Seeds the state in a new sandbox. The audit writer of a profile
            /// name stays open for the whole process, so each `name` serves once.
            fn new(name: String) -> Self {
                let sandbox =
                    stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
                let home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
                keyring_mock::install().expect("mock keyring");
                let dir = sandbox.path();
                let mut profile = Profile::builder_mainnet_named(
                    &name,
                    RPC_URL,
                    SIGNER_SERVICE,
                    &name,
                    NONCE_SERVICE,
                    &name,
                )
                .build();
                profile.audit_log_path = dir.join("audit").join("log.jsonl");
                let coord = &profile.audit_log_hash_chain_key_id;
                rotate_keyring_secret_32(&coord.service, &coord.account).expect("audit key");
                let writer =
                    crate::commands::value_audit::require_value_audit_writer(&profile, &name)
                        .expect("open the audit writer of the fixture profile");
                let window = PersistedWindowStore::at_path(dir.join(WINDOW_FILE));
                let (receipts, submitted) = submitted_receipt_in(
                    &dir.join("receipts"),
                    &name,
                    &stellar_agent_core::hex::encode(&Self::ENVELOPE_SHA256),
                );
                let record = receipts
                    .clear_unbounded_by_operator(&submitted.envelope_hash)
                    .expect("mark cleared");
                let operation_id = seed_unit_operation(
                    &window,
                    &profile,
                    &writer,
                    Self::BUSINESS_ID,
                    stellar_agent_core::hex::decode_hex32(&record.tx_hash).expect("tx hash"),
                    Self::ENVELOPE_SHA256,
                    record.sequence,
                    record.max_time,
                );
                Self {
                    _home: home,
                    sandbox,
                    name,
                    profile,
                    writer,
                    window,
                    operation_id,
                    receipts,
                    record,
                }
            }

            fn context(&self) -> OperationClearContext<'_> {
                OperationClearContext {
                    window: &self.window,
                    profile: &self.profile,
                    tx_hash: &self.record.tx_hash,
                    clear: OperationClear {
                        operation_id: self.operation_id,
                        attempt_index: 1,
                        max_time: self.record.max_time,
                    },
                }
            }

            /// The arguments that finish the recorded clear, with both
            /// acknowledgements.
            fn args(&self, output: OutputFormat) -> ClearArgs {
                ClearArgs {
                    envelope_hash: self.record.envelope_hash.clone(),
                    profile: Some(self.name.clone()),
                    acknowledge: true,
                    acknowledge_unbounded: true,
                    output,
                }
            }

            /// Appends the clear row that a resume requires.
            fn record_clear_row(&self) {
                let mut guard = self.writer.lock().expect("lock");
                stellar_agent_network::audit_acquisition::append_strict(
                    &mut guard,
                    &self.name,
                    AuditEntry::new_submission_receipt_cleared(
                        "tx receipt clear",
                        stellar_agent_core::approval::presence::MAINNET_CHAIN_ID,
                        stellar_agent_network::redact_tx_hash(&self.record.tx_hash),
                        "pending",
                        true,
                        true,
                        None,
                        Some(self.record.envelope_hash.clone()),
                        "req-recorded-clear",
                    ),
                )
                .expect("append clear row");
            }

            fn state(&self) -> OperationState {
                OperationStatus::new(&self.window, &self.profile)
                    .view(
                        &stellar_agent_network::policy_state::BusinessId::parse(Self::BUSINESS_ID)
                            .expect("id"),
                    )
                    .expect("view")
                    .expect("present")
                    .state
            }
        }

        /// Operation clear helpers map state refusals to
        /// `submission.record_unavailable`, preserve `audit.append_failed`, and
        /// leave the operation pending.
        #[test]
        #[serial]
        fn operation_clear_helpers_cover_error_branches() {
            let fixture = UnitOperationClear::new("op-unit-helpers".to_owned());
            let UnitOperationClear {
                name,
                writer,
                receipts,
                record,
                ..
            } = &fixture;
            let dir = fixture.sandbox.path();
            let env_hex = record.envelope_hash.clone();
            let ctx = fixture.context();

            // Missing writer refuses apply_operation_clear.
            let missing_writer = apply_operation_clear(name, None, ctx).expect_err("needs writer");
            assert_eq!(
                missing_writer.error.expect("error").code,
                "audit.chain_key_unavailable"
            );

            // Wrong attempt refuses apply_operation_clear.
            let stale_ctx = OperationClearContext {
                clear: OperationClear {
                    attempt_index: 2,
                    ..ctx.clear
                },
                ..ctx
            };
            let stale_err =
                apply_operation_clear(name, Some(writer), stale_ctx).expect_err("stale");
            assert_eq!(
                stale_err.error.expect("error").code,
                "submission.record_unavailable"
            );

            let args_unbounded = fixture.args(OutputFormat::Json);
            let args_plain = ClearArgs {
                acknowledge_unbounded: false,
                ..fixture.args(OutputFormat::Json)
            };

            // No writer returns None.
            assert_eq!(
                finish_recorded_operation_clear(&args_unbounded, name, None, record, ctx),
                None
            );

            // No clear row in audit log returns None.
            assert_eq!(
                finish_recorded_operation_clear(&args_unbounded, name, Some(writer), record, ctx),
                None
            );

            // Broken audit history returns Some(1) with audit.chain_broken.
            let broken_name = "op-unit-broken-history";
            let mut broken_profile = Profile::builder_mainnet_named(
                broken_name,
                RPC_URL,
                SIGNER_SERVICE,
                broken_name,
                NONCE_SERVICE,
                broken_name,
            )
            .build();
            broken_profile.audit_log_path = dir.join("broken-audit").join("log.jsonl");
            let broken_coord = &broken_profile.audit_log_hash_chain_key_id;
            rotate_keyring_secret_32(&broken_coord.service, &broken_coord.account)
                .expect("broken audit key");
            let broken_writer = crate::commands::value_audit::require_value_audit_writer(
                &broken_profile,
                broken_name,
            )
            .expect("broken writer");
            break_clear_history(
                &broken_profile.audit_log_path,
                &mut broken_writer.lock().expect("lock"),
            );
            crate::common::render::take_rendered_for_test();
            assert_eq!(
                finish_recorded_operation_clear(
                    &args_unbounded,
                    broken_name,
                    Some(&broken_writer),
                    record,
                    ctx
                ),
                Some(1)
            );
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(rendered[0]["error"]["code"], "audit.chain_broken");
            assert_eq!(
                unbounded_clear_recorded(broken_name, &broken_writer, &env_hex)
                    .expect_err("broken history refuses unbounded lookup")
                    .error
                    .expect("error")
                    .code,
                "audit.chain_broken"
            );
            crate::common::render::take_rendered_for_test();
            assert_eq!(
                finish_recorded_unbounded_clear(
                    &args_unbounded,
                    &ResolvedProfileName::from_flag(broken_name),
                    Some(&broken_writer),
                    receipts,
                    record,
                    "stellar:mainnet",
                    None,
                ),
                Some(1),
                "a resume on an unreadable history refuses"
            );
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(rendered[0]["error"]["code"], "audit.chain_broken");

            fixture.record_clear_row();

            // Untimed without --acknowledge-unbounded refuses.
            crate::common::render::take_rendered_for_test();
            assert_eq!(
                finish_recorded_operation_clear(&args_plain, name, Some(writer), record, ctx),
                Some(1)
            );
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(
                rendered[0]["error"]["code"],
                "submission.unbounded_exposure"
            );
            let unbounded_msg = rendered[0]["error"]["message"].as_str().expect("message");
            assert!(
                unbounded_msg.contains(&stellar_agent_network::redact_tx_hash(&record.tx_hash)),
                "{unbounded_msg}"
            );
            assert!(
                unbounded_msg.contains("finish cancelling its operation"),
                "{unbounded_msg}"
            );

            // Stale attempt refuses at apply_operation_clear with submission.record_unavailable.
            crate::common::render::take_rendered_for_test();
            assert_eq!(
                finish_recorded_operation_clear(
                    &args_unbounded,
                    name,
                    Some(writer),
                    record,
                    stale_ctx
                ),
                Some(1)
            );
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(
                rendered[0]["error"]["code"],
                "submission.record_unavailable"
            );

            // Direct finish_recorded_unbounded_clear refuses a stale transition before marking the receipt.
            receipts
                .finalize(&env_hex, ReceiptStatus::Success, Some(1_005))
                .expect("mark success");
            let success_record = receipts.get(&env_hex).expect("read").expect("present");
            crate::common::render::take_rendered_for_test();
            assert_eq!(
                finish_recorded_unbounded_clear(
                    &args_unbounded,
                    &ResolvedProfileName::from_flag(name),
                    Some(writer),
                    receipts,
                    &success_record,
                    "stellar:mainnet",
                    Some(stale_ctx),
                ),
                Some(1)
            );
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(
                rendered[0]["error"]["code"],
                "submission.record_unavailable"
            );
            assert_eq!(
                receipts
                    .get(&env_hex)
                    .expect("read")
                    .expect("present")
                    .status,
                ReceiptStatus::Success
            );

            // Audit append failure during apply_operation_clear keeps audit.append_failed.
            let append_fail_name = "op-unit-append-fail";
            let mut append_fail_profile = Profile::builder_mainnet_named(
                append_fail_name,
                RPC_URL,
                SIGNER_SERVICE,
                append_fail_name,
                NONCE_SERVICE,
                append_fail_name,
            )
            .build();
            append_fail_profile.audit_log_path = dir.join("append-fail").join("log.jsonl");
            let append_fail_coord = &append_fail_profile.audit_log_hash_chain_key_id;
            rotate_keyring_secret_32(&append_fail_coord.service, &append_fail_coord.account)
                .expect("append fail audit key");
            let append_fail_writer = crate::commands::value_audit::require_value_audit_writer(
                &append_fail_profile,
                append_fail_name,
            )
            .expect("append fail writer");
            let append_fail_window = PersistedWindowStore::at_path(dir.join("append-fail.win"));
            let append_fail_op = seed_unit_operation(
                &append_fail_window,
                &append_fail_profile,
                &append_fail_writer,
                "op-append-fail",
                [0x51; 32],
                [0x61; 32],
                7,
                0,
            );
            std::fs::write(&append_fail_profile.audit_log_path, b"").expect("truncate audit log");
            let append_fail_err = apply_operation_clear(
                append_fail_name,
                Some(&append_fail_writer),
                OperationClearContext {
                    window: &append_fail_window,
                    profile: &append_fail_profile,
                    tx_hash: &"51".repeat(32),
                    clear: OperationClear {
                        operation_id: append_fail_op,
                        attempt_index: 1,
                        max_time: 0,
                    },
                },
            )
            .expect_err("truncated audit log refuses append");
            assert_eq!(
                append_fail_err.error.expect("error").code,
                "audit.append_failed"
            );
            assert_eq!(
                OperationStatus::new(&append_fail_window, &append_fail_profile)
                    .view(
                        &stellar_agent_network::policy_state::BusinessId::parse("op-append-fail")
                            .expect("id")
                    )
                    .expect("view")
                    .expect("present")
                    .state,
                OperationState::SentOutcomeUnknown
            );

            assert_eq!(fixture.state(), OperationState::SentOutcomeUnknown);
        }

        /// A recorded operation clear resumes to `Cancelled` and prints its
        /// result in each format.
        #[test]
        #[serial]
        fn a_recorded_operation_clear_resumes_in_each_format() {
            let dest = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
            for output in [OutputFormat::Table, OutputFormat::Json] {
                let mut fixture = UnitOperationClear::new(format!("op-unit-resume-{output}"));
                fixture.record.destinations =
                    stellar_agent_core::profile::receipt::PaymentDestinations::Single(
                        dest.to_owned(),
                    );
                fixture.record_clear_row();
                let env_hex = &fixture.record.envelope_hash;
                crate::common::render::take_rendered_raw_for_test();
                assert_eq!(
                    finish_recorded_operation_clear(
                        &fixture.args(output),
                        &fixture.name,
                        Some(&fixture.writer),
                        &fixture.record,
                        fixture.context(),
                    ),
                    Some(0)
                );
                assert_rendered_clear(
                    output,
                    &format!(
                        "cleared_from: cleared_by_operator\ndestination: {dest}\n\
                         envelope_hash: {env_hex}\nreservation_released: false\n\
                         tx_hash_redacted: {SUBMITTED_TX_HASH_REDACTED}"
                    ),
                    &serde_json::json!({
                        "cleared_from": "cleared_by_operator",
                        "destination": dest,
                        "envelope_hash": env_hex,
                        "reservation_released": false,
                        "tx_hash_redacted": SUBMITTED_TX_HASH_REDACTED,
                    }),
                );
                assert_eq!(fixture.state(), OperationState::Cancelled);
            }
        }

        const ENVELOPE_HASH: &str =
            "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
        const TX_HASH: &str = "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2";

        /// A mainnet endpoint funding the agent that answers every
        /// `getTransaction` with `status`.
        fn answering(status: &'static str) -> ClassicRpc {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            scripted(ClassicRpc::mainnet(&[&agent]), status)
        }

        /// `rpc` answering every `getTransaction` with `status`.
        fn scripted(rpc: ClassicRpc, status: &'static str) -> ClassicRpc {
            rpc.with_script(move |method, _, _| {
                (method == "getTransaction").then(|| transaction_answer(status))
            })
        }

        fn transaction_answer(status: &str) -> Value {
            match status {
                "FAILED" => json!({
                    "status": "FAILED",
                    "latestLedger": 1006,
                    "oldestLedger": 1,
                    "resultXdr": "AAAAAAAAAGT////7AAAAAA=="
                }),
                "SUCCESS" => json!({
                    "status": "SUCCESS",
                    "latestLedger": 1006,
                    "oldestLedger": 1,
                    "ledger": 1005,
                    "createdAt": "1700000000"
                }),
                other => json!({ "status": other, "latestLedger": 1006, "oldestLedger": 1 }),
            }
        }

        /// The current time in unix seconds.
        fn now_secs() -> u64 {
            stellar_agent_core::timefmt::now_unix_ms().expect("clock") / 1_000
        }

        /// Records a sent submission with time bound `max_time`: its receipt
        /// and its reservation in the spending window.
        fn seed_submission(fixture: &ProtectedWriteFixture, max_time: u64) {
            seed_submission_to(fixture, max_time, Default::default());
        }

        fn seed_submission_to(
            fixture: &ProtectedWriteFixture,
            max_time: u64,
            destinations: stellar_agent_core::profile::receipt::PaymentDestinations,
        ) {
            let profile = fixture.profile();
            let source =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let receipts = ReceiptStore::open(fixture.name).expect("receipt store");
            receipts
                .try_begin(ENVELOPE_HASH, TX_HASH, &source, 7, max_time, 1_000)
                .expect("receipt");
            receipts.mark_submitted(ENVELOPE_HASH).expect("sent");
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
            PersistedWindowStore::for_profile(fixture.name)
                .record_pending(
                    &profile,
                    &[WindowEntry::new(
                        StateKey::new(fixture.name, 1, "native", 86_400),
                        now_ms,
                        75,
                        WindowLimit::Amount {
                            asset: "native".to_owned(),
                            window: "1d".to_owned(),
                            max_stroops: 1_000_000,
                        },
                    )],
                    &SubmissionHold {
                        destinations,
                        chain_scope: stellar_agent_network::policy_state::ChainScope::for_chain(
                            profile.chain_id,
                        ),
                        id: ENVELOPE_HASH.to_owned(),
                        tx_hash: TX_HASH.to_owned(),
                        source,
                        sequence: 7,
                        max_time,
                        pending_since_ms: now_ms - 400_000,
                        submission_ledger: 1_000,
                        submission_anchor: None,
                        operator_required: false,
                    },
                )
                .expect("reservation");
        }

        /// Runs `tx receipt clear --acknowledge` on the seeded submission,
        /// with `--acknowledge-unbounded` when `acknowledge_unbounded` is set.
        async fn clear(
            fixture: &ProtectedWriteFixture,
            acknowledge_unbounded: bool,
        ) -> (i32, Value) {
            crate::common::render::take_rendered_for_test();
            let code = run_clear(&ClearArgs {
                envelope_hash: ENVELOPE_HASH.to_owned(),
                profile: Some(fixture.name.to_owned()),
                acknowledge: true,
                acknowledge_unbounded,
                output: OutputFormat::Json,
            })
            .await;
            (code, last_rendered())
        }

        /// A mainnet endpoint funding the agent that answers every
        /// `getTransaction` with `NOT_FOUND` and whose retention floor lies
        /// above the seeded submission's ledger.
        fn past_retention() -> ClassicRpc {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            past_retention_on(ClassicRpc::mainnet(&[&agent]))
        }

        /// A testnet endpoint funding the agent, otherwise as
        /// [`past_retention`].
        fn testnet_past_retention() -> ClassicRpc {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            past_retention_on(ClassicRpc::testnet(&[&agent]))
        }

        /// `rpc` answering every `getTransaction` with `NOT_FOUND`, with a
        /// retention floor above the seeded submission's ledger.
        fn past_retention_on(rpc: ClassicRpc) -> ClassicRpc {
            rpc.with_script(|method, _, _| match method {
                "getTransaction" => Some(json!({
                    "status": "NOT_FOUND",
                    "latestLedger": 2000,
                    "oldestLedger": 1500
                })),
                "getHealth" => Some(json!({
                    "status": "healthy",
                    "latestLedger": 2000,
                    "oldestLedger": 1500,
                    "ledgerRetentionWindow": 500
                })),
                _ => None,
            })
        }

        /// The profile's audit log as it stands, empty while it is absent.
        fn audit_log(fixture: &ProtectedWriteFixture) -> String {
            std::fs::read_to_string(&fixture.profile().audit_log_path).unwrap_or_default()
        }

        /// Runs the clear on the seeded untimed submission twice: without
        /// `--acknowledge-unbounded` it refuses with
        /// `submission.unbounded_exposure` and leaves the receipt in `status`,
        /// the reservation and the audit log as they were; with it the
        /// reservation is released, the receipt cleared and the clear row
        /// records the exposure and `evidence`.
        async fn assert_clear_needs_the_unbounded_acknowledgement(
            fixture: &ProtectedWriteFixture,
            status: ReceiptStatus,
            evidence: Option<&str>,
        ) {
            let log_before = audit_log(fixture);

            let (code, envelope) = clear(fixture, false).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.unbounded_exposure",
                "{envelope}"
            );
            assert_eq!(fixture.pending_reservations(), 1, "the reservation stands");
            assert_eq!(receipt_status(fixture), status);
            assert_eq!(audit_log(fixture), log_before, "the audit log is untouched");

            let (code, envelope) = clear(fixture, true).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(
                envelope["data"]["cleared_from"],
                status.label(),
                "{envelope}"
            );
            assert_eq!(
                fixture.pending_reservations(),
                0,
                "the reservation is released"
            );
            assert_eq!(receipt_status(fixture), ReceiptStatus::ClearedByOperator);
            assert_eq!(envelope["data"]["reservation_released"], true, "{envelope}");
            let rows = fixture.audit_rows("submission_receipt_cleared");
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["envelope_hash"], ENVELOPE_HASH, "{}", rows[0]);
            assert_eq!(rows[0]["unbounded_exposure"], true, "{}", rows[0]);
            assert_eq!(rows[0]["reservation_released"], true, "{}", rows[0]);
            assert_eq!(rows[0]["evidence"].as_str(), evidence, "{}", rows[0]);
        }

        /// Records `status` on the seeded submission's receipt.
        fn record_receipt_status(fixture: &ProtectedWriteFixture, status: ReceiptStatus) {
            ReceiptStore::open(fixture.name)
                .expect("receipt store")
                .finalize(ENVELOPE_HASH, status, Some(1_005))
                .expect("record the answer");
        }

        /// Holds the receipt store's writer lock until the returned file drops.
        fn hold_receipt_writer(fixture: &ProtectedWriteFixture) -> std::fs::File {
            let held = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(
                    ReceiptStore::open(fixture.name)
                        .expect("receipt store")
                        .lock_file_path()
                        .expect("lock path"),
                )
                .expect("lock file");
            held.try_lock().expect("the receipt writer lock");
            held
        }

        /// The profile's spending-window file as it stands.
        fn window_bytes(fixture: &ProtectedWriteFixture) -> Vec<u8> {
            std::fs::read(PersistedWindowStore::for_profile(fixture.name).path())
                .expect("window file")
        }

        /// The profile's submission-receipt file as it stands.
        fn receipt_bytes(fixture: &ProtectedWriteFixture) -> Vec<u8> {
            let file = ReceiptStore::open(fixture.name)
                .expect("receipt store")
                .file_path()
                .expect("receipt file");
            std::fs::read(file).expect("receipt file")
        }

        /// The seeded submission's receipt status.
        fn receipt_status(fixture: &ProtectedWriteFixture) -> ReceiptStatus {
            ReceiptStore::open(fixture.name)
                .expect("receipt store")
                .get(ENVELOPE_HASH)
                .expect("read")
                .expect("present")
                .status
        }

        /// Asserts that the clear was refused with `code` and left the
        /// submission as it was.
        fn assert_refused_untouched(
            fixture: &ProtectedWriteFixture,
            run: &(i32, Value),
            code: &str,
        ) {
            assert_eq!(run.0, 1, "{}", run.1);
            assert_eq!(run.1["error"]["code"], code, "{}", run.1);
            assert_eq!(fixture.pending_reservations(), 1, "the reservation stands");
            assert_eq!(receipt_status(fixture), ReceiptStatus::Pending);
            assert!(fixture.audit_rows("submission_receipt_cleared").is_empty());
        }

        /// Runs the clear, with `--acknowledge-unbounded` when
        /// `acknowledge_unbounded` is set, on a profile whose stored
        /// endpoints no longer match the hosts its enablement binds, and
        /// asserts the enablement refusal naming `binding`. No endpoint
        /// receives a request, the hold stays, and the receipt, the window
        /// file and the audit log stay as they were.
        async fn assert_enablement_refused(
            fixture: &ProtectedWriteFixture,
            acknowledge_unbounded: bool,
            binding: &str,
        ) {
            let envelope = assert_refused_before_any_request(
                fixture,
                acknowledge_unbounded,
                "profile.protections_enablement_invalid",
                1,
            )
            .await;
            let message = envelope["error"]["message"].as_str().expect("message");
            assert!(message.ends_with(binding), "{message}");
        }

        /// Runs the clear as [`assert_enablement_refused`] does and asserts
        /// the refusal `code` with the same untouched state, returning the
        /// rendered envelope.
        async fn assert_refused_before_any_request(
            fixture: &ProtectedWriteFixture,
            acknowledge_unbounded: bool,
            refusal_code: &str,
            expected_holds: usize,
        ) -> Value {
            let status = receipt_status(fixture);
            let window = window_bytes(fixture);
            let log_before = audit_log(fixture);
            let primary_before = fixture.primary_methods().await.len();
            let oracle_before = fixture.oracle_methods().await.len();

            let (code, envelope) = clear(fixture, acknowledge_unbounded).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(envelope["error"]["code"], refusal_code, "{envelope}");
            assert_eq!(fixture.pending_reservations(), expected_holds);
            assert_eq!(receipt_status(fixture), status);
            assert_eq!(window_bytes(fixture), window, "the window is untouched");
            assert_eq!(audit_log(fixture), log_before, "the audit log is untouched");
            assert_eq!(
                fixture.primary_methods().await.len(),
                primary_before,
                "the primary receives no request"
            );
            assert_eq!(
                fixture.oracle_methods().await.len(),
                oracle_before,
                "the oracle receives no request"
            );
            envelope
        }

        /// A profile whose oracle URL was removed after the enablement
        /// ceremony no longer verifies: a timed submission the primary would
        /// report `FAILED` refuses with the enablement refusal before any
        /// endpoint is asked, and nothing is released.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_removed_oracle_refuses_an_open_bound_clear_with_the_enablement_refusal() {
            let fixture = Spec::new("clear-mainnet-failed-open-bound")
                .without_oracle()
                .primary(answering("FAILED"))
                .build()
                .await;
            seed_submission(&fixture, now_secs() + 600);

            assert_enablement_refused(&fixture, false, "on_disk_oracle_host").await;
        }

        /// A removed oracle URL refuses the clear of a timed submission whose
        /// bound has passed with the enablement refusal; the bounded
        /// reservation stays and no clear row is written.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_removed_oracle_refuses_a_passed_bound_clear_with_the_enablement_refusal() {
            let fixture = Spec::new("clear-mainnet-failed-passed-bound")
                .without_oracle()
                .primary(answering("FAILED"))
                .build()
                .await;
            seed_submission(&fixture, now_secs() - 10);

            assert_enablement_refused(&fixture, false, "on_disk_oracle_host").await;
        }

        /// A removed oracle URL refuses the clear with the enablement refusal
        /// before the primary's `SUCCESS` is read.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_removed_oracle_refuses_before_a_success_is_read() {
            let fixture = Spec::new("clear-mainnet-success-no-oracle")
                .without_oracle()
                .primary(answering("SUCCESS"))
                .build()
                .await;
            seed_submission(&fixture, now_secs() - 10);

            assert_enablement_refused(&fixture, false, "on_disk_oracle_host").await;
        }

        /// A mainnet profile whose signed policy has no `[mainnet]` table
        /// holds no enablement record, so the clear refuses with the
        /// enablement refusal before any endpoint is asked.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_profile_without_an_enablement_record_refuses_the_clear() {
            let fixture = Spec::new("clear-mainnet-no-record")
                .pre_enable()
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            seed_submission(&fixture, 0);

            assert_enablement_refused(&fixture, true, "mainnet_table").await;
        }

        /// On an enabled profile, a signed policy that no longer verifies, and
        /// separately a missing owner key, refuse the clear with that load's
        /// own code before any client is built: no endpoint is asked and the
        /// hold stays.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unloadable_policy_or_owner_key_refuses_the_clear_with_its_load_code() {
            for (name, owner_removed, load_code) in [
                (
                    "clear-mainnet-tampered-policy",
                    false,
                    "policy.owner_signature_invalid",
                ),
                ("clear-mainnet-no-owner", true, "policy.engine_unavailable"),
            ] {
                let fixture = Spec::new(name)
                    .primary(answering("NOT_FOUND"))
                    .oracle(answering("NOT_FOUND"))
                    .build()
                    .await;
                seed_submission(&fixture, 0);
                if owner_removed {
                    fixture.delete_keyring_entry(&fixture.profile().policy_owner_key_id);
                } else {
                    fixture.tamper_policy_signature();
                }

                assert_refused_before_any_request(&fixture, true, load_code, 1).await;
            }
        }

        /// On an installation that holds no enablement nonce, a signed policy
        /// that no longer verifies, and separately a missing owner key, leave
        /// the profile without an enablement record: the clear refuses with
        /// `mainnet_table` before any endpoint is asked.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unloadable_policy_without_an_enablement_nonce_refuses_as_no_record() {
            for (name, owner_removed) in [
                ("clear-mainnet-no-nonce-tampered", false),
                ("clear-mainnet-no-nonce-no-owner", true),
            ] {
                let fixture = Spec::new(name)
                    .pre_enable()
                    .primary(answering("NOT_FOUND"))
                    .oracle(answering("NOT_FOUND"))
                    .build()
                    .await;
                seed_submission(&fixture, 0);
                if owner_removed {
                    fixture.delete_keyring_entry(&fixture.profile().policy_owner_key_id);
                } else {
                    fixture.tamper_policy_signature();
                }

                assert_enablement_refused(&fixture, true, "mainnet_table").await;
            }
        }

        /// A primary URL moved to another host after the enablement ceremony
        /// refuses the clear with the enablement refusal; neither the moved
        /// primary nor the oracle is asked, and the hold stays.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_moved_primary_refuses_the_clear_with_the_enablement_refusal() {
            let fixture = Spec::new("clear-mainnet-moved-primary")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            seed_submission(&fixture, now_secs() - 10);
            fixture.set_stored_rpc_url("https://moved-primary.example.invalid");

            assert_enablement_refused(&fixture, true, "on_disk_host").await;
        }

        /// An oracle URL moved to another host after the enablement ceremony
        /// refuses the clear of an untimed hold, which both acknowledgements
        /// would otherwise release, with the enablement refusal.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_moved_oracle_refuses_the_clear_with_the_enablement_refusal() {
            let fixture = Spec::new("clear-mainnet-moved-oracle")
                .primary(answering("FAILED"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            seed_submission(&fixture, 0);
            fixture.set_stored_oracle_url("https://moved-oracle.example.invalid");

            assert_enablement_refused(&fixture, true, "on_disk_oracle_host").await;
        }

        /// A primary `FAILED` refuses this bounded hold's clear at the precheck, before any oracle request or reconciliation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_failure_refuses_the_clear_with_an_oracle() {
            let fixture = Spec::new("clear-mainnet-failed-oracle")
                .primary(answering("FAILED"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            seed_submission(&fixture, now_secs() - 10);

            let run = clear(&fixture, false).await;

            assert_refused_untouched(&fixture, &run, "submission.not_clearable");
            let message = run.1["error"]["message"].as_str().expect("message");
            assert!(
                message.starts_with("the endpoint reports this transaction as failed"),
                "{message}"
            );
        }

        /// An oracle `FAILED` report refuses a bounded hold's clear before
        /// reconciliation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_oracle_failure_refuses_the_clear_of_a_held_submission() {
            let fixture = Spec::new("clear-mainnet-oracle-failed-held")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            seed_submission(&fixture, now_secs() - 10);

            let run = clear(&fixture, false).await;

            assert_refused_untouched(&fixture, &run, "submission.not_clearable");
            let message = run.1["error"]["message"].as_str().expect("message");
            assert!(
                message.starts_with("the oracle reports this transaction as failed"),
                "{message}"
            );
        }

        /// A sent untimed mainnet receipt without a hold is an unbounded
        /// exposure of a protected chain: the prompt without `--acknowledge`
        /// names `--acknowledge-unbounded`, and the acknowledged clear without
        /// it refuses with `submission.unbounded_exposure` and leaves the
        /// receipt pending.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unheld_untimed_receipt_needs_the_unbounded_acknowledgement() {
            let fixture = Spec::new("clear-mainnet-unheld-untimed")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            let source =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let receipts = ReceiptStore::open(fixture.name).expect("receipt store");
            receipts
                .try_begin(ENVELOPE_HASH, TX_HASH, &source, 7, 0, 1_000)
                .expect("receipt");
            receipts.mark_submitted(ENVELOPE_HASH).expect("sent");

            crate::common::render::take_rendered_for_test();
            let code = run_clear(&ClearArgs {
                envelope_hash: ENVELOPE_HASH.to_owned(),
                profile: Some(fixture.name.to_owned()),
                acknowledge: false,
                acknowledge_unbounded: false,
                output: OutputFormat::Json,
            })
            .await;
            let prompt = last_rendered();
            assert_eq!(code, 1, "{prompt}");
            assert_eq!(
                prompt["error"]["code"],
                "submission.acknowledgement_required"
            );
            assert!(
                prompt["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("--acknowledge-unbounded")),
                "{prompt}"
            );

            let (code, envelope) = clear(&fixture, false).await;
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.unbounded_exposure",
                "{envelope}"
            );
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Pending);
        }

        /// A `failed` receipt without a hold clears on the acknowledgement
        /// while the endpoint and the oracle both report `FAILED`: the reports
        /// are unauthenticated, and no counted exposure stands.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unheld_failure_clears_while_endpoint_and_oracle_report_it() {
            let fixture = Spec::new("clear-mainnet-unheld-failed")
                .primary(answering("FAILED"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            let source =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let receipts = ReceiptStore::open(fixture.name).expect("receipt store");
            receipts
                .try_begin(ENVELOPE_HASH, TX_HASH, &source, 7, now_secs() - 10, 1_000)
                .expect("receipt");
            receipts.mark_submitted(ENVELOPE_HASH).expect("sent");
            record_receipt_status(&fixture, failed_on_chain());

            let (code, envelope) = clear(&fixture, false).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(envelope["data"]["cleared_from"], "failed", "{envelope}");
            assert_eq!(envelope["data"]["reservation_released"], false);
            assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
            assert_eq!(fixture.pending_reservations(), 0);
            let rows = fixture.audit_rows("submission_receipt_cleared");
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["envelope_hash"], ENVELOPE_HASH, "{}", rows[0]);
            assert_eq!(rows[0]["reservation_released"], false, "{}", rows[0]);
        }

        /// An oracle that reports the testnet passphrase refuses the clear:
        /// its answer cannot count for a mainnet submission, and its
        /// transaction is never asked.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_oracle_on_another_network_refuses_the_clear() {
            let oracle = answering("NOT_FOUND");
            let fixture = Spec::new("clear-mainnet-oracle-testnet")
                .primary(answering("NOT_FOUND"))
                .oracle(oracle.clone())
                .build()
                .await;
            oracle.report(TESTNET_PASSPHRASE);
            seed_submission(&fixture, 0);
            let asked_before = fixture.oracle_methods().await.len();

            let run = clear(&fixture, false).await;

            assert_refused_untouched(&fixture, &run, "submission.not_clearable");
            let message = run.1["error"]["message"].as_str().expect("message");
            assert!(
                message.starts_with("the oracle did not establish that it serves mainnet"),
                "{message}"
            );
            assert_eq!(
                fixture.oracle_methods().await[asked_before..],
                ["getNetwork"],
                "the oracle's transaction is never asked"
            );
        }

        /// A mainnet `tx status` whose primary reports a valid success while
        /// the oracle reports no inclusion decides nothing. The record stays
        /// pending, the reservation stays open, and no settlement or release
        /// code is recorded.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_status_keeps_pending_before_recovery_integration() {
            let fixture = Spec::new("status-mainnet-primary-success")
                .primary(answering("SUCCESS"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            seed_submission(&fixture, now_secs() - 10);
            crate::common::render::take_rendered_for_test();

            let code = crate::commands::tx::status::run(&crate::commands::tx::status::StatusArgs {
                tx_hash: Some(TX_HASH.to_owned()),
                business_id: None,
                profile: Some(fixture.name.to_owned()),
                output: OutputFormat::Json,
                retry_recovery: false,
            })
            .await;
            let envelope = last_rendered();

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(
                envelope["data"]["record"]["status"], "pending",
                "{envelope}"
            );
            assert!(
                envelope["data"]["record"]["release_code"].is_null(),
                "{envelope}"
            );
            assert!(envelope["data"]["settled"].is_null(), "{envelope}");
            assert_eq!(
                fixture.pending_reservations(),
                1,
                "the reservation stays open"
            );
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Pending);
            assert!(fixture.audit_rows("value_action_submitted").is_empty());
            assert!(
                fixture
                    .audit_rows("submission_accounting_expired")
                    .is_empty()
            );
            assert!(
                fixture
                    .primary_methods()
                    .await
                    .iter()
                    .any(|method| method == "getTransaction"),
                "the diagnostic read reaches the primary"
            );
        }

        /// The clear ends its oracle reads by the command's deadline. The
        /// pre-check's transaction answer, the last oracle request, stalls
        /// past a one-second submit timeout. The clear refuses by then; the
        /// submission stays as it is and the audit writer is free. The
        /// oracle's identity is read once.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_stalled_oracle_does_not_hold_the_audit_writer_past_the_deadline() {
            const SUBMIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
            let oracle = answering("NOT_FOUND");
            let fixture = Spec::new("clear-mainnet-oracle-stalls")
                .submit_timeout_seconds(SUBMIT_TIMEOUT.as_secs())
                .primary(answering("NOT_FOUND"))
                .oracle(oracle.clone())
                .build()
                .await;
            seed_submission(&fixture, 0);
            oracle.stall_after("getTransaction", 0, std::time::Duration::from_secs(30));
            let asked_before = fixture.oracle_methods().await.len();

            let started = std::time::Instant::now();
            let run = clear(&fixture, false).await;
            let elapsed = started.elapsed();

            assert_refused_untouched(&fixture, &run, "network.rpc_unreachable");
            assert!(
                elapsed < SUBMIT_TIMEOUT + std::time::Duration::from_millis(1500),
                "the deadline ends the oracle's reads: {elapsed:?}"
            );
            assert_eq!(
                fixture.oracle_methods().await[asked_before..],
                ["getNetwork", "getTransaction"],
                "one identity read and the pre-check's question"
            );
            let writer = stellar_agent_network::audit_acquisition::for_origin(
                &fixture.profile(),
                fixture.name,
                crate::common::profile_access::ProfileOrigin::Persisted,
            )
            .expect("the audit writer is acquirable")
            .expect("a persisted profile has a writer");
            assert!(writer.try_lock().is_ok(), "the audit writer is free");
        }

        /// A removed oracle URL refuses the clear of a sent untimed
        /// submission with the enablement refusal, with and without the
        /// unbounded acknowledgement; the hold is not released.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_removed_oracle_refuses_an_untimed_clear_with_the_enablement_refusal() {
            let fixture = Spec::new("clear-mainnet-untimed-pending")
                .without_oracle()
                .primary(answering("FAILED"))
                .build()
                .await;
            seed_submission(&fixture, 0);

            assert_enablement_refused(&fixture, false, "on_disk_oracle_host").await;
            assert_enablement_refused(&fixture, true, "on_disk_oracle_host").await;
        }

        /// An untimed hold whose primary and oracle both keep reporting
        /// `FAILED` stays eligible for the clear: with both acknowledgements
        /// it is cleared and its hold released, and with `--acknowledge`
        /// alone it is refused.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_untimed_hold_with_a_continuing_oracle_failure_is_cleared() {
            let fixture = Spec::new("clear-mainnet-untimed-oracle-failed")
                .primary(answering("FAILED"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            seed_submission(&fixture, 0);

            assert_clear_needs_the_unbounded_acknowledgement(
                &fixture,
                ReceiptStatus::Pending,
                None,
            )
            .await;
        }

        /// A receipt edited to carry a passed time bound and an unsent state
        /// does not hide the exposure of its untimed authenticated hold: the
        /// clear row `run_clear` writes records the unbounded exposure.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_edited_receipt_bound_does_not_hide_the_exposure_in_the_clear_row() {
            let fixture = Spec::new("clear-mainnet-edited-receipt")
                .primary(answering("FAILED"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            seed_submission(&fixture, 0);
            let path = ReceiptStore::open(fixture.name)
                .expect("receipt store")
                .file_path()
                .expect("receipt path");
            let bound = now_secs() - 10;
            edit_receipt(
                &path,
                ENVELOPE_HASH,
                [("max_time", json!(bound)), ("submitted", json!(false))],
            );
            let edited = ReceiptStore::open(fixture.name)
                .expect("receipt store")
                .get(ENVELOPE_HASH)
                .expect("read")
                .expect("present");
            assert_eq!(edited.max_time, bound, "the edit is read back");
            assert!(!edited.submitted);

            assert_clear_needs_the_unbounded_acknowledgement(
                &fixture,
                ReceiptStatus::Pending,
                None,
            )
            .await;
        }

        /// A sent untimed submission below the oracle's retention floor stays
        /// `pending` with its reservation kept, because the mainnet pass runs
        /// no chain settlement. Its bytes can still apply, so its clear needs
        /// the unbounded acknowledgement.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_untimed_submission_past_retention_needs_the_unbounded_acknowledgement() {
            let fixture = Spec::new("clear-mainnet-untimed-ambiguous")
                .primary(answering("NOT_FOUND"))
                .oracle(past_retention())
                .build()
                .await;
            seed_submission(&fixture, 0);

            assert_clear_needs_the_unbounded_acknowledgement(
                &fixture,
                ReceiptStatus::Pending,
                None,
            )
            .await;
        }

        /// An untimed hold whose receipt records a success that the endpoint
        /// now reports missing beyond its retention floor keeps the recorded
        /// success through reconciliation: the clear needs both
        /// acknowledgements, ends `cleared_by_operator` with the hold
        /// released, and its row carries the endpoint's answer as evidence.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_untimed_success_outside_endpoint_retention_is_cleared() {
            let fixture = Spec::new("clear-untimed-success-retention")
                .testnet()
                .primary(testnet_past_retention())
                .build()
                .await;
            seed_submission(&fixture, 0);
            record_receipt_status(&fixture, ReceiptStatus::Success);

            assert_clear_needs_the_unbounded_acknowledgement(
                &fixture,
                ReceiptStatus::Success,
                Some("submission.retention_expired"),
            )
            .await;
        }

        /// A removed oracle URL refuses the clear of an untimed hold whose
        /// receipt records a failure with the enablement refusal; the
        /// recorded failure and the hold stay.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_removed_oracle_refuses_an_untimed_failure_clear_with_the_enablement_refusal() {
            let fixture = Spec::new("clear-untimed-failed-success")
                .without_oracle()
                .primary(answering("SUCCESS"))
                .build()
                .await;
            seed_submission(&fixture, 0);
            let failed = ReceiptStatus::Failed {
                code: "submission.on_chain_failed".to_owned(),
            };
            record_receipt_status(&fixture, failed.clone());

            assert_enablement_refused(&fixture, true, "on_disk_oracle_host").await;
            assert_eq!(receipt_status(&fixture), failed);
        }

        /// A clear of an untimed hold interrupted after its row, before the
        /// accounting transition, keeps the hold; the re-run applies the
        /// transition and marks the receipt through the ordinary path and
        /// writes no second row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_clear_interrupted_after_its_row_completes_on_a_re_run() {
            let fixture = Spec::new("clear-untimed-resume-row")
                .testnet()
                .primary(testnet_past_retention())
                .build()
                .await;
            seed_submission(&fixture, 0);
            record_receipt_status(&fixture, ReceiptStatus::Success);
            let profile = fixture.profile();
            let window_lock = stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
                PersistedWindowStore::for_profile(fixture.name).path(),
                &profile.policy_window_state_key_id,
            )
            .expect("the window lock");

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(fixture.audit_rows("submission_receipt_cleared").len(), 1);
            assert_eq!(fixture.pending_reservations(), 1, "the hold stands");
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Success);
            drop(window_lock);

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(envelope["data"]["cleared_from"], "success", "{envelope}");
            assert_eq!(envelope["data"]["reservation_released"], true, "{envelope}");
            assert_eq!(fixture.pending_reservations(), 0, "the hold is released");
            assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
            let rows = fixture.audit_rows("submission_receipt_cleared");
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["envelope_hash"], ENVELOPE_HASH, "{}", rows[0]);
            assert_eq!(rows[0]["reservation_released"], true, "{}", rows[0]);
        }

        /// A clear of an untimed hold interrupted after the accounting
        /// transition released the hold, before the mark, leaves a receipt
        /// that records a network answer and no hold. The re-run resumes from
        /// the clear row: with both acknowledgements it marks the receipt,
        /// reports the release, writes no second row and leaves the window
        /// as the first run left it; with `--acknowledge` alone it refuses.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_clear_interrupted_after_its_release_resumes_from_its_row() {
            let fixture = Spec::new("clear-untimed-resume-release")
                .testnet()
                .primary(testnet_past_retention())
                .build()
                .await;
            seed_submission(&fixture, 0);
            record_receipt_status(&fixture, ReceiptStatus::Success);
            let receipt_lock = hold_receipt_writer(&fixture);

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.record_unavailable",
                "{envelope}"
            );
            assert_eq!(fixture.pending_reservations(), 0, "the hold is released");
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Success);
            assert_eq!(fixture.audit_rows("submission_receipt_cleared").len(), 1);
            drop(receipt_lock);
            let window = window_bytes(&fixture);

            let (code, envelope) = clear(&fixture, false).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.unbounded_exposure",
                "{envelope}"
            );
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Success);

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(envelope["data"]["cleared_from"], "success", "{envelope}");
            assert_eq!(envelope["data"]["reservation_released"], true, "{envelope}");
            assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
            let rows = fixture.audit_rows("submission_receipt_cleared");
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["unbounded_exposure"], true, "{}", rows[0]);
            assert_eq!(rows[0]["reservation_released"], true, "{}", rows[0]);
            assert_eq!(
                window_bytes(&fixture),
                window,
                "the re-run releases nothing again"
            );
        }

        /// Runs a clear of the seeded untimed hold whose receipt records
        /// `status`, or stays `pending` for `None`, stopped after the release
        /// and before the mark, then re-runs it: the re-run resumes from its
        /// clear row, reports the release the row records, writes no second
        /// row and releases nothing again.
        async fn assert_open_clear_resumes_from_its_row(
            name: &'static str,
            status: Option<ReceiptStatus>,
        ) {
            let fixture = Spec::new(name)
                .primary(answering("FAILED"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            seed_submission(&fixture, 0);
            if let Some(status) = &status {
                record_receipt_status(&fixture, status.clone());
            }
            let status = status.unwrap_or(ReceiptStatus::Pending);
            let receipt_lock = hold_receipt_writer(&fixture);

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.record_unavailable",
                "{envelope}"
            );
            assert_eq!(fixture.pending_reservations(), 0, "the hold is released");
            assert_eq!(receipt_status(&fixture), status);
            drop(receipt_lock);
            let window = window_bytes(&fixture);

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(
                envelope["data"]["cleared_from"],
                status.label(),
                "{envelope}"
            );
            assert_eq!(envelope["data"]["reservation_released"], true, "{envelope}");
            assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
            assert_eq!(fixture.audit_rows("submission_receipt_cleared").len(), 1);
            assert_eq!(
                window_bytes(&fixture),
                window,
                "the re-run releases nothing again"
            );
        }

        /// A clear of an untimed hold whose receipt is still `pending`,
        /// stopped after the release and before the mark, resumes from its
        /// clear row as well: the re-run reports the release the row records
        /// and writes no second row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_pending_clear_interrupted_after_its_release_resumes_from_its_row() {
            assert_open_clear_resumes_from_its_row("clear-untimed-resume-pending", None).await;
        }

        /// A clear of an untimed hold whose receipt is `ambiguous`, stopped
        /// after the release and before the mark, resumes from its clear row
        /// the same way.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_ambiguous_clear_interrupted_after_its_release_resumes_from_its_row() {
            assert_open_clear_resumes_from_its_row(
                "clear-untimed-resume-ambiguous",
                Some(ReceiptStatus::Ambiguous),
            )
            .await;
        }

        /// The bytes that make a receipt store unreadable.
        const UNREADABLE_RECEIPTS: &[u8] = b"{ not a receipt store";

        /// The failure the seeded receipt carries in the read-failure tests.
        fn failed_on_chain() -> ReceiptStatus {
            ReceiptStatus::Failed {
                code: "submission.on_chain_failed".to_owned(),
            }
        }

        /// Runs the legacy pass on the seeded submission with `receipts`, as
        /// the clear does. This mainnet pass sends no chain request.
        async fn reconcile(
            fixture: &ProtectedWriteFixture,
            receipts: &ReceiptStore,
        ) -> ReconcileReport {
            let profile = fixture.profile();
            let client = crate::common::network::profile_network_context(&profile)
                .primary_client()
                .expect("the primary client");
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
            PersistedWindowStore::for_profile(fixture.name)
                .reconcile_one(&profile, &client, Some(receipts), ENVELOPE_HASH, now_ms)
                .await
                .expect("the pass runs")
        }

        /// Asserts that `report` carries the read error of the unreadable
        /// receipt store at `receipt_file` and left the window file at
        /// `window`; then makes the store readable again with `readable` and
        /// asserts that the clear decision on the receipt read from it, with
        /// both acknowledgements, still refuses with
        /// `submission.record_unavailable` naming that error.
        fn assert_read_failure_refuses_the_clear(
            fixture: &ProtectedWriteFixture,
            receipts: &ReceiptStore,
            report: &ReconcileReport,
            window: &[u8],
            receipt_file: &std::path::Path,
            readable: &[u8],
        ) {
            let read_error = receipts
                .get(ENVELOPE_HASH)
                .expect_err("the store is unreadable")
                .to_string();
            assert_eq!(report.receipt_write_failed, 1, "{report:?}");
            assert_eq!(
                report.receipt_write_error.as_deref(),
                Some(read_error.as_str()),
                "{report:?}"
            );
            assert_eq!(window_bytes(fixture), window, "the window is unchanged");

            std::fs::write(receipt_file, readable).expect("restore the receipt store");
            let receipt = receipts
                .get(ENVELOPE_HASH)
                .expect("the store reads again")
                .expect("the receipt");
            assert_eq!(receipt.status, failed_on_chain());
            let profile = fixture.profile();
            let held = PersistedWindowStore::for_profile(fixture.name)
                .pending_reservations(&profile)
                .expect("the window")
                .into_iter()
                .find(|hold| hold.id == ENVELOPE_HASH);
            assert!(held.is_some(), "the hold stands");
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");

            let refusal = refusal_of(clear_decision(
                &unnamed_profile(),
                &receipt,
                report,
                held.as_ref(),
                None,
                now_ms,
                profile.chain_id.is_mainnet(),
                None,
                true,
            ));

            let (code, message) = refusal.expect("the clear is refused");
            assert_eq!(code, "submission.record_unavailable", "{message}");
            assert!(message.contains(&read_error), "{message}");
        }

        /// A receipt store that cannot be read when reconciliation asks about
        /// an untimed hold refuses the clear on the report's error, even once
        /// the store reads again.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_receipt_read_failure_on_the_chain_answer_path_refuses_the_clear() {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new("clear-untimed-unreadable-answer")
                .testnet()
                .primary(scripted(ClassicRpc::testnet(&[&agent]), "SUCCESS"))
                .build()
                .await;
            seed_submission(&fixture, 0);
            record_receipt_status(&fixture, failed_on_chain());
            let receipts = ReceiptStore::open(fixture.name).expect("receipt store");
            let receipt_file = receipts.file_path().expect("receipt file");
            let readable = std::fs::read(&receipt_file).expect("receipt bytes");
            let window = window_bytes(&fixture);
            std::fs::write(&receipt_file, UNREADABLE_RECEIPTS).expect("corrupt the store");

            let report = reconcile(&fixture, &receipts).await;

            assert_read_failure_refuses_the_clear(
                &fixture,
                &receipts,
                &report,
                &window,
                &receipt_file,
                &readable,
            );
        }

        /// A receipt store that becomes unreadable after the endpoint's
        /// `NOT_FOUND`, with the submission ledger below the retention floor,
        /// refuses the clear on the report's error, even once the store reads
        /// again.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_receipt_read_failure_on_the_retention_branch_refuses_the_clear() {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let corrupt_at = std::sync::Arc::new(std::sync::Mutex::new(None::<std::path::PathBuf>));
            let rpc = ClassicRpc::testnet(&[&agent]).with_script({
                let corrupt_at = std::sync::Arc::clone(&corrupt_at);
                move |method, _, _| match method {
                    "getTransaction" => {
                        if let Some(path) = corrupt_at.lock().expect("path").as_ref() {
                            std::fs::write(path, UNREADABLE_RECEIPTS).expect("corrupt the store");
                        }
                        Some(json!({
                            "status": "NOT_FOUND",
                            "latestLedger": 2000,
                            "oldestLedger": 1500
                        }))
                    }
                    "getHealth" => Some(json!({
                        "status": "healthy",
                        "latestLedger": 2000,
                        "oldestLedger": 1500,
                        "ledgerRetentionWindow": 500
                    })),
                    _ => None,
                }
            });
            let fixture = Spec::new("clear-untimed-unreadable-retention")
                .testnet()
                .primary(rpc)
                .build()
                .await;
            seed_submission(&fixture, 0);
            record_receipt_status(&fixture, failed_on_chain());
            let receipts = ReceiptStore::open(fixture.name).expect("receipt store");
            let receipt_file = receipts.file_path().expect("receipt file");
            let readable = std::fs::read(&receipt_file).expect("receipt bytes");
            let window = window_bytes(&fixture);
            *corrupt_at.lock().expect("path") = Some(receipt_file.clone());

            let report = reconcile(&fixture, &receipts).await;

            *corrupt_at.lock().expect("path") = None;
            assert_eq!(report.retention_expired, 0, "{report:?}");
            assert_read_failure_refuses_the_clear(
                &fixture,
                &receipts,
                &report,
                &window,
                &receipt_file,
                &readable,
            );
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn receipt_hash_changed_during_reconciliation_keeps_the_untimed_hold() {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let path = std::sync::Arc::new(std::sync::OnceLock::<std::path::PathBuf>::new());
            let edited = "ab".repeat(32);
            let rpc = ClassicRpc::testnet(&[&agent]).with_script({
                let path = path.clone();
                let edited = edited.clone();
                move |method, _, _| {
                    if method == "getTransaction"
                        && let Some(file) = path.get()
                    {
                        edit_receipt(file, ENVELOPE_HASH, [("tx_hash", json!(edited))]);
                        return Some(transaction_answer("NOT_FOUND"));
                    }
                    None
                }
            });
            let fixture = Spec::new("clear-edited-during-read")
                .testnet()
                .primary(rpc)
                .build()
                .await;
            seed_submission(&fixture, 0);
            let receipts = ReceiptStore::open(fixture.name).expect("receipt store");
            path.set(receipts.file_path().expect("receipt file"))
                .expect("arm edit");

            let run = clear(&fixture, true).await;
            assert_refused_untouched(&fixture, &run, "submission.record_unavailable");
            assert_transaction_message(&run.1, &edited, TX_HASH);
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unheld_attempt_waits_for_its_recorded_bound() {
            for state in [OperationState::Sending, OperationState::SentOutcomeUnknown] {
                for receipt_bound in [now_secs() - 10, 0] {
                    let fixture = Spec::new("clear-unheld-bound")
                        .primary(answering("NOT_FOUND"))
                        .oracle(answering("NOT_FOUND"))
                        .build()
                        .await;
                    let seeded = seed_exposed_operation(
                        &fixture.profile(),
                        fixture.name,
                        "unheld-bound",
                        now_secs() + 600,
                        receipt_bound,
                        false,
                        false,
                        state == OperationState::SentOutcomeUnknown,
                    );
                    let (code, envelope) = clear(&fixture, true).await;
                    assert_eq!(code, 1, "{state:?} bound={receipt_bound} {envelope}");
                    assert_eq!(envelope["error"]["code"], "submission.still_pending");
                    assert!(fixture.audit_rows("submission_receipt_cleared").is_empty());
                    assert_eq!(operation_state(&fixture, &seeded.business_id), state);
                }
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_exposure_recorded_during_clear_leaves_no_clear_row() {
            use std::sync::{Arc, OnceLock};

            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let target = Arc::new(OnceLock::<(Profile, &'static str)>::new());
            let bound = now_secs() + 600;
            let rpc = ClassicRpc::mainnet(&[&agent]).with_script({
                let target = target.clone();
                move |method, index, _| {
                    if method != "getTransaction" {
                        return None;
                    }
                    if index == 0 {
                        let (profile, name) = target.get().expect("armed profile");
                        seed_exposed_operation(
                            profile, name, name, bound, bound, false, false, true,
                        );
                    }
                    Some(transaction_answer("NOT_FOUND"))
                }
            });
            let fixture = Spec::new("clear-late-exposure")
                .primary(rpc)
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            // The script begins the attempt after the claim. An edited receipt
            // sequence leaves the attempt's source and sequence available.
            ReceiptStore::open(fixture.name)
                .expect("receipt store")
                .try_begin(ENVELOPE_HASH, TX_HASH, &agent, 8, bound, 1_000)
                .expect("claim receipt");
            target
                .set((fixture.profile(), fixture.name))
                .expect("arm exposure");

            let (code, envelope) = clear(&fixture, true).await;
            assert!(fixture.audit_rows("submission_receipt_cleared").is_empty());
            assert_eq!(code, 1, "{envelope}");
            let (error, message) = refusal(&envelope);
            assert_eq!(error, "submission.still_pending");
            assert!(message.contains(&stellar_agent_network::redact_tx_hash(TX_HASH)));
            assert!(message.contains("recorded while the clear ran"));
            assert_eq!(
                named_status_target(message),
                (Some(fixture.name.to_owned()), Some(TX_HASH.to_owned()))
            );
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Pending);
            let business_id = stellar_agent_network::policy_state::BusinessId::parse(fixture.name)
                .expect("business id");
            assert_eq!(
                operation_state(&fixture, &business_id),
                OperationState::SentOutcomeUnknown
            );

            let (code, envelope) = clear(&fixture, true).await;
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(envelope["error"]["code"], "submission.still_pending");
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn receipt_hash_must_match_expiry_or_unheld_attempt_before_any_request() {
            for (name, expired) in [("clear-expired", true), ("clear-unheld", false)] {
                let fixture = Spec::new(name)
                    .primary(answering("NOT_FOUND"))
                    .oracle(answering("NOT_FOUND"))
                    .build()
                    .await;
                let receipts = ReceiptStore::open(fixture.name).expect("receipt store");
                let operation = if expired {
                    fixture.seed_expired_hold(ENVELOPE_HASH, TX_HASH);
                    assert_eq!(reconcile(&fixture, &receipts).await.released, 1);
                    None
                } else {
                    Some(seed_exposed_operation(
                        &fixture.profile(),
                        fixture.name,
                        "unheld",
                        0,
                        now_secs() - 10,
                        false,
                        true,
                        true,
                    ))
                };
                let path = receipts.file_path().expect("receipt file");
                let edited = "ab".repeat(32);
                let original = edit_receipt(&path, ENVELOPE_HASH, [("tx_hash", json!(edited))]);

                let envelope = assert_refused_before_any_request(
                    &fixture,
                    false,
                    "submission.record_unavailable",
                    0,
                )
                .await;
                assert_transaction_message(&envelope, &edited, TX_HASH);
                assert!(fixture.audit_rows("submission_receipt_cleared").is_empty());
                if let Some(seeded) = operation {
                    assert_eq!(
                        operation_state(&fixture, &seeded.business_id),
                        OperationState::SentOutcomeUnknown
                    );
                } else {
                    std::fs::write(path, original).expect("restore receipt");
                    let (code, envelope) = clear(&fixture, false).await;
                    assert_eq!(code, 0, "{envelope}");
                }
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_cleared_orphan_restores_its_destination() {
            let fixture = Spec::new("destination-orphan")
                .testnet()
                .primary(testnet_past_retention())
                .build()
                .await;
            let destinations = super::super::super::status::destination_shapes()
                .pop()
                .expect("list");
            seed_submission_to(&fixture, now_secs() - 10, destinations.clone());
            let receipts = ReceiptStore::open(fixture.name).expect("store");
            std::fs::write(receipts.file_path().expect("file"), b"{}").expect("lost receipt");
            let (code, value) = clear(&fixture, false).await;
            assert_eq!(code, 0, "{value}");
            assert_eq!(
                receipts
                    .get(ENVELOPE_HASH)
                    .expect("read")
                    .expect("receipt")
                    .destinations,
                destinations
            );
            assert_eq!(
                value["data"]["destinations"],
                destinations.to_stored().expect("list")
            );
        }

        /// On testnet a primary `FAILED` refuses the clear, as it always
        /// has: the endpoint's answer settles the submission there.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_failure_refuses_the_clear_on_testnet() {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new("clear-testnet-failed")
                .testnet()
                .primary(scripted(ClassicRpc::testnet(&[&agent]), "FAILED"))
                .build()
                .await;
            seed_submission(&fixture, now_secs() - 10);

            let run = clear(&fixture, false).await;

            assert_refused_untouched(&fixture, &run, "submission.not_clearable");
        }

        /// Native debit amount seeded on mainnet operation-clear tests, in stroops.
        const OPERATION_NATIVE_DEBIT: i64 = 10_000_000;
        /// Native fee amount seeded on mainnet operation-clear tests, in stroops.
        const OPERATION_NATIVE_FEE: i64 = 100;
        /// Combined native debit and fee reserved by one seeded mainnet operation, in stroops.
        const OPERATION_NATIVE_TOTAL: i128 =
            (OPERATION_NATIVE_DEBIT as i128) + (OPERATION_NATIVE_FEE as i128);

        /// Identifiers returned after seeding an exposed mainnet operation fixture.
        struct SeededOperation {
            business_id: stellar_agent_network::policy_state::BusinessId,
            operation_id: OperationId,
            authorization_id: stellar_agent_network::checked::AuthorizationId,
        }

        /// Seeds an exposed mainnet classic operation, receipt, optional hold, and pending audit row.
        #[allow(
            clippy::too_many_arguments,
            reason = "the script and fixture seed independent exposure, receipt and operation states"
        )]
        fn seed_exposed_operation(
            profile: &Profile,
            name: &str,
            business_id: &str,
            exposure_max_time: u64,
            receipt_max_time: u64,
            with_hold: bool,
            submitted: bool,
            to_unknown: bool,
        ) -> SeededOperation {
            use stellar_agent_core::audit_log::PolicyDecision;
            use stellar_agent_core::policy::pin::{self, PinScope, PinState};
            use stellar_agent_core::policy::state_lock::WindowStoreLock;
            use stellar_agent_core::profile::caip2::Caip2;
            use stellar_agent_core::protected::decision::AuthorityScope;
            use stellar_agent_network::checked::CheckedConsumer;
            use stellar_agent_network::checked::digest::BindingFacts;
            use stellar_agent_network::policy_state::{
                AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, ChainScope,
                ConsumptionBinding, DomainBinding, ExposureIdentity, IntentSlot, MintAuthority,
                MintRequest, NativeReservation, OpenOutcome, OpenRequest, OperationKind,
                OperationLink, OperationTool, PolicyAuthorityBinding, SubmissionBinding,
            };

            let window = PersistedWindowStore::for_profile(name);
            let source =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
            let env_bytes =
                stellar_agent_core::hex::decode_hex32(ENVELOPE_HASH).expect("envelope hash");
            let tx_bytes = stellar_agent_core::hex::decode_hex32(TX_HASH).expect("tx hash");

            let pin = {
                let lock = WindowStoreLock::acquire_for(
                    window.path(),
                    &profile.policy_window_state_key_id,
                )
                .expect("window lock");
                match pin::read(&lock, &PinScope::for_profile(window.path(), profile))
                    .expect("read pin")
                {
                    PinState::Present(pin) => Some(pin),
                    PinState::Absent => None,
                }
                .expect("enabled mainnet fixture must carry a policy pin")
            };

            let writer = crate::commands::value_audit::require_value_audit_writer(profile, name)
                .expect("audit writer");
            let parsed_business_id = BusinessId::parse(business_id).expect("business id");
            let open_req = OpenRequest {
                business_id: Some(parsed_business_id.clone()),
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                envelope_xdr: Some("AAAASTORED".to_owned()),
                intent: IntentSlot::Canonical {
                    intent_digest: tx_bytes,
                    intent: json!({ "op": "pay" }),
                },
                prepared_decision: Some(json!({ "decision": "allow" })),
                rule_ttl_ms: None,
            };
            let handle = {
                let mut guard = writer.lock().expect("writer lock");
                let mut recorder =
                    OperationRecorder::new(&window, profile, &mut *guard, "req-seed-open");
                let open_outcome = recorder.open(&open_req).expect("open operation");
                match open_outcome {
                    OpenOutcome::New(handle) => Some(handle),
                    _ => None,
                }
                .expect("fresh business_id must open a new operation")
            };
            let mint = MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                intent_digest: Some(tx_bytes),
                predecessor: None,
                approval_operation: None,
                chain: Caip2::Mainnet,
                consumer: CheckedConsumer::CliPay,
                binding: DomainBinding::Transaction {
                    unsigned_envelope_sha256: env_bytes,
                    tx_hash: tx_bytes,
                    source: source.clone(),
                    sequence: 7,
                    max_time: None,
                },
                policy_sequence: pin.sequence(),
                policy_digest: pin.digest(),
                authority: MintAuthority::Policy(PolicyAuthorityBinding {
                    policy_digest: pin.digest(),
                    policy_sequence: pin.sequence(),
                    rule_index: 0,
                    evaluated_at_ms: now_ms,
                    governing_until_ms: now_ms + 600_000,
                    scope: AuthorityScope::Classic,
                }),
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: 60_000,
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
                holds: vec![],
                parent: None,
                operation: Some(OperationLink {
                    operation_id: handle.id(),
                    attempt_index: 1,
                }),
                floor: None,
                native_reservation: Some(NativeReservation {
                    debit_stroops: OPERATION_NATIVE_DEBIT,
                    fee_stroops: OPERATION_NATIVE_FEE,
                }),
            };
            let started = {
                let mut guard = writer.lock().expect("writer lock");
                let mut recorder =
                    OperationRecorder::new(&window, profile, &mut *guard, "req-seed-begin");
                recorder
                    .begin_attempt(
                        &handle,
                        &AttemptRequest {
                            envelope: Some(AttemptEnvelope {
                                xdr: "AAAAENVELOPE".to_owned(),
                                unsigned_envelope_sha256: env_bytes,
                            }),
                            authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                            send_by_ms: u64::MAX,
                        },
                    )
                    .expect("begin attempt")
            };
            let minted = started.minted.as_ref().expect("minted");
            stellar_agent_network::checked::test_support::consume_minted(
                &window,
                profile,
                &mint,
                minted,
                &ConsumptionBinding::Transaction(SubmissionBinding {
                    destinations: Default::default(),
                    chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
                    fee_bump: None,
                    envelope_hash: env_bytes,
                    tx_hash: tx_bytes,
                    source: source.clone(),
                    sequence: 7,
                    max_time: exposure_max_time,
                    pending_since_ms: now_ms,
                    submission_ledger: 1_000,
                    submission_anchor: None,
                }),
            )
            .expect("consume authorization");
            let exposure = ExposureIdentity::Classic {
                envelope_sha256: env_bytes,
                tx_hash: tx_bytes,
                sequence: 7,
                max_time: exposure_max_time,
                receipt: ENVELOPE_HASH.to_owned(),
            };
            {
                let mut guard = writer.lock().expect("writer lock");
                let mut recorder =
                    OperationRecorder::new(&window, profile, &mut *guard, "req-seed-expose");
                recorder
                    .expose(handle.id(), started.attempt_index, &exposure, Some(1_000))
                    .expect("expose attempt");
                if to_unknown {
                    recorder
                        .transition(
                            handle.id(),
                            Some(started.attempt_index),
                            OperationState::SentOutcomeUnknown,
                            &TransitionEvidence::default(),
                        )
                        .expect("move to sent_outcome_unknown");
                }
                stellar_agent_network::audit_acquisition::append_strict(
                    &mut guard,
                    name,
                    AuditEntry::new_value_action_pending(
                        "stellar_pay",
                        Some("stellar:mainnet".to_owned()),
                        vec![],
                        stellar_agent_network::redact_tx_hash(TX_HASH),
                        stellar_agent_core::observability::redact::redact_strkey_first5_last5(
                            &source,
                        ),
                        7,
                        PolicyDecision::Allow,
                        Some(ENVELOPE_HASH.to_owned()),
                        None,
                        None,
                        "req-seed-pending",
                        None,
                    ),
                )
                .expect("append pending audit row");
            }

            let receipts = ReceiptStore::open(name).expect("receipt store");
            receipts
                .try_begin(ENVELOPE_HASH, TX_HASH, &source, 7, receipt_max_time, 1_000)
                .expect("receipt");
            if submitted {
                receipts.mark_submitted(ENVELOPE_HASH).expect("submitted");
            }
            if with_hold {
                window
                    .record_pending(
                        profile,
                        &[WindowEntry::new(
                            StateKey::new(name, 1, "native", 86_400),
                            now_ms,
                            75,
                            WindowLimit::Amount {
                                asset: "native".to_owned(),
                                window: "1d".to_owned(),
                                max_stroops: 1_000_000,
                            },
                        )],
                        &SubmissionHold {
                            destinations: Default::default(),
                            chain_scope: stellar_agent_network::policy_state::ChainScope::for_chain(
                                profile.chain_id,
                            ),
                            id: ENVELOPE_HASH.to_owned(),
                            tx_hash: TX_HASH.to_owned(),
                            source,
                            sequence: 7,
                            max_time: receipt_max_time,
                            pending_since_ms: now_ms - 400_000,
                            submission_ledger: 1_000,
                            submission_anchor: None,
                            operator_required: false,
                        },
                    )
                    .expect("hold");
            }
            SeededOperation {
                business_id: parsed_business_id,
                operation_id: handle.id(),
                authorization_id: started.authorization_id,
            }
        }

        /// Keeps the operation readable at its commit limit, so cancellation preflight refuses.
        fn fill_operation_commits(fixture: &ProtectedWriteFixture, seeded: &SeededOperation) {
            let profile = fixture.profile();
            let window = PersistedWindowStore::for_profile(fixture.name);
            let writer =
                crate::commands::value_audit::require_value_audit_writer(&profile, fixture.name)
                    .expect("audit writer");
            let mut guard = writer.lock().expect("writer lock");
            OperationRecorder::new(&window, &profile, &mut *guard, "req-fill-commits")
                .fill_commit_ids_for_test(seeded.operation_id)
                .expect("fill operation commits");
        }

        /// Returns the `native_release` JSON field stored on authorization `auth_id`.
        fn auth_release_row(
            fixture: &ProtectedWriteFixture,
            auth_id: stellar_agent_network::checked::AuthorizationId,
        ) -> Value {
            let id_hex = auth_id.to_hex();
            fixture.window_body()["authorizations"]
                .as_array()
                .expect("authorizations")
                .iter()
                .find(|auth| auth["id"].as_str() == Some(id_hex.as_str()))
                .expect("authorization present")["native_release"]
                .clone()
        }

        /// Reads the current authenticated `OperationState` for `business_id`.
        fn operation_state(
            fixture: &ProtectedWriteFixture,
            business_id: &stellar_agent_network::policy_state::BusinessId,
        ) -> OperationState {
            let profile = fixture.profile();
            let window = PersistedWindowStore::for_profile(fixture.name);
            OperationStatus::new(&window, &profile)
                .view(business_id)
                .expect("view")
                .expect("operation present")
                .state
        }

        /// Returns all `operation_transition` audit rows whose step is `"cancelled"`.
        fn cancelled_transition_rows(fixture: &ProtectedWriteFixture) -> Vec<Value> {
            fixture
                .audit_rows("operation_transition")
                .into_iter()
                .filter(|row| row["step"].as_str() == Some("cancelled"))
                .collect()
        }

        /// Reads the verified audit settlement state for the fixture's pending value-action row.
        fn pending_audit_settlement(
            fixture: &ProtectedWriteFixture,
        ) -> stellar_agent_core::audit_log::reader::ValueActionSettlement {
            let profile = fixture.profile();
            let writer =
                crate::commands::value_audit::require_value_audit_writer(&profile, fixture.name)
                    .expect("writer");
            let guard = writer.lock().expect("lock");
            stellar_agent_core::audit_log::reader::try_value_action_settlement(
                &guard,
                ENVELOPE_HASH,
            )
            .expect("settlement lookup")
        }

        /// Arms `BEFORE_OPERATION_TRANSITION` to hold the profile's window lock across the next transition call.
        fn arm_window_lock_before_transition(fixture: &ProtectedWriteFixture) {
            let profile = fixture.profile();
            let path = PersistedWindowStore::for_profile(fixture.name)
                .path()
                .to_path_buf();
            let key_id = profile.policy_window_state_key_id;
            BEFORE_OPERATION_TRANSITION.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    let lock =
                        stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
                            &path, &key_id,
                        )
                        .expect("test window lock");
                    Some(Box::new(lock) as TransitionHookGuard)
                }));
            });
        }

        /// Queues a `profile_halted` audit row into `fixture`'s outbox and returns the resulting outbox bytes.
        fn queue_profile_halted_row(fixture: &ProtectedWriteFixture, request_id: &str) -> Vec<u8> {
            let profile = fixture.profile();
            let outbox =
                crate::common::consent::consent_outbox(&profile, fixture.name).expect("outbox");
            outbox
                .append(&AuditEntry::new_profile_halted(
                    fixture.name,
                    "2026-01-01T00:00:00Z",
                    Some("queued-row-test"),
                    request_id,
                ))
                .expect("queue profile_halted row");
            let bytes = std::fs::read(stellar_agent_core::audit_log::outbox_path(
                &profile.audit_log_path,
            ))
            .expect("read outbox");
            assert!(!bytes.is_empty(), "queued row must populate the outbox");
            bytes
        }

        /// Clearing a timed `SentOutcomeUnknown` operation transitions it to `Cancelled` with a `CloseTime` release row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn timed_exposed_operation_clears_to_cancelled_with_close_time_release_row() {
            use stellar_agent_core::audit_log::reader::ValueActionSettlement;
            use stellar_agent_network::policy_state::WindowObservation;

            let fixture = Spec::new("clear-op-timed")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            let bound = now_secs() - 10;
            let seeded = seed_exposed_operation(
                &fixture.profile(),
                fixture.name,
                "op-timed-clear",
                bound,
                bound,
                true,
                true,
                true,
            );
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::SentOutcomeUnknown
            );
            assert!(auth_release_row(&fixture, seeded.authorization_id).is_null());

            let (code, envelope) = clear(&fixture, false).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::Cancelled
            );
            let release = auth_release_row(&fixture, seeded.authorization_id);
            assert_eq!(release["class"], "unknown", "{release}");
            assert_eq!(release["bound"]["close_time"], bound * 1_000, "{release}");

            let profile = fixture.profile();
            let window = PersistedWindowStore::for_profile(fixture.name);
            let status = OperationStatus::new(&window, &profile);
            assert_eq!(
                status.native_reserved_stroops(None).expect("no obs"),
                OPERATION_NATIVE_TOTAL
            );
            assert_eq!(
                status
                    .native_reserved_stroops(Some(WindowObservation {
                        ledger: 1_010,
                        close_time_floor_ms: bound * 1_000 - 1,
                        observed_at_ms: bound * 1_000,
                    }))
                    .expect("before bound"),
                OPERATION_NATIVE_TOTAL
            );
            assert_eq!(
                status
                    .native_reserved_stroops(Some(WindowObservation {
                        ledger: 1_010,
                        close_time_floor_ms: bound * 1_000,
                        observed_at_ms: bound * 1_000,
                    }))
                    .expect("at bound"),
                0
            );
            let view = status
                .view(&seeded.business_id)
                .expect("view")
                .expect("present");
            assert_eq!(
                stellar_agent_network::operation_entry::replay_next(&view),
                "none"
            );
            let clear_rows = fixture.audit_rows("submission_receipt_cleared");
            assert_eq!(clear_rows.len(), 1, "{clear_rows:?}");
            assert!(
                !clear_rows[0]["unbounded_exposure"]
                    .as_bool()
                    .unwrap_or(false),
                "{}",
                clear_rows[0]
            );
            let cancelled = cancelled_transition_rows(&fixture);
            assert_eq!(cancelled.len(), 1, "{cancelled:?}");
            assert_eq!(cancelled[0]["from_state"], "sent_outcome_unknown");
            assert_eq!(cancelled[0]["operation_id"], seeded.operation_id.to_hex());
            let cancel_req_id = cancelled[0]["request_id"]
                .as_str()
                .expect("cancel request_id");
            assert_eq!(
                uuid::Uuid::parse_str(cancel_req_id)
                    .expect("valid uuid")
                    .get_version(),
                Some(uuid::Version::Random),
                "{}",
                cancelled[0]
            );
            assert!(matches!(
                pending_audit_settlement(&fixture),
                ValueActionSettlement::Owed(_)
            ));
        }

        /// Clearing an untimed `SentOutcomeUnknown` operation with both acknowledgements transitions it to `Cancelled` with an `Always` release row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn untimed_exposed_operation_clears_to_cancelled_with_always_release_row() {
            use stellar_agent_core::audit_log::reader::ValueActionSettlement;

            let fixture = Spec::new("clear-op-untimed")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            let seeded = seed_exposed_operation(
                &fixture.profile(),
                fixture.name,
                "op-untimed-clear",
                0,
                0,
                true,
                true,
                true,
            );

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(envelope["data"]["reservation_released"], true, "{envelope}");
            assert_eq!(fixture.pending_reservations(), 0);
            assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::Cancelled
            );
            let release = auth_release_row(&fixture, seeded.authorization_id);
            assert_eq!(release["class"], "unknown", "{release}");
            assert_eq!(release["bound"], "always", "{release}");

            let profile = fixture.profile();
            let window = PersistedWindowStore::for_profile(fixture.name);
            let status = OperationStatus::new(&window, &profile);
            assert_eq!(status.native_reserved_stroops(None).expect("always"), 0);
            let clear_rows = fixture.audit_rows("submission_receipt_cleared");
            assert_eq!(clear_rows.len(), 1, "{clear_rows:?}");
            assert_eq!(clear_rows[0]["unbounded_exposure"], true);
            assert_eq!(clear_rows[0]["reservation_released"], true);
            let cancelled = cancelled_transition_rows(&fixture);
            assert_eq!(cancelled.len(), 1, "{cancelled:?}");
            assert_eq!(cancelled[0]["from_state"], "sent_outcome_unknown");
            assert!(matches!(
                pending_audit_settlement(&fixture),
                ValueActionSettlement::Owed(_)
            ));
        }

        /// Clearing an untimed `SentOutcomeUnknown` operation without `--acknowledge-unbounded` refuses without changing state.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn untimed_exposed_operation_without_unbounded_flag_refuses_unchanged() {
            // Held untimed exposure refuses with --acknowledge alone.
            let fixture = Spec::new("clear-op-untimed-refuse")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            let seeded = seed_exposed_operation(
                &fixture.profile(),
                fixture.name,
                "op-untimed-refuse",
                0,
                0,
                true,
                true,
                true,
            );
            let window_before = window_bytes(&fixture);
            let log_before = audit_log(&fixture);

            let (code, envelope) = clear(&fixture, false).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.unbounded_exposure",
                "{envelope}"
            );
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::SentOutcomeUnknown
            );
            assert!(auth_release_row(&fixture, seeded.authorization_id).is_null());
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Pending);
            assert_eq!(fixture.pending_reservations(), 1);
            assert_eq!(window_bytes(&fixture), window_before);
            assert_eq!(audit_log(&fixture), log_before);

            // Unheld, unsent pre-send untimed exposure also requires --acknowledge-unbounded.
            let unheld = Spec::new("clear-op-untimed-unheld")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            let seeded_unheld = seed_exposed_operation(
                &unheld.profile(),
                unheld.name,
                "op-untimed-unheld",
                0,
                0,
                false,
                false,
                true,
            );
            let unheld_window = window_bytes(&unheld);
            let unheld_log = audit_log(&unheld);

            let (code, envelope) = clear(&unheld, false).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.unbounded_exposure",
                "{envelope}"
            );
            let refusal_msg = envelope["error"]["message"].as_str().expect("message");
            assert!(
                refusal_msg.contains(&stellar_agent_network::redact_tx_hash(TX_HASH)),
                "{refusal_msg}"
            );
            assert!(refusal_msg.contains("sequence 7"), "{refusal_msg}");
            assert_eq!(
                operation_state(&unheld, &seeded_unheld.business_id),
                OperationState::SentOutcomeUnknown
            );
            assert!(auth_release_row(&unheld, seeded_unheld.authorization_id).is_null());
            assert_eq!(receipt_status(&unheld), ReceiptStatus::Pending);
            assert_eq!(window_bytes(&unheld), unheld_window);
            assert_eq!(audit_log(&unheld), unheld_log);

            let (code, envelope) = clear(&unheld, true).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(receipt_status(&unheld), ReceiptStatus::ClearedByOperator);
            assert_eq!(
                operation_state(&unheld, &seeded_unheld.business_id),
                OperationState::Cancelled
            );
            let release = auth_release_row(&unheld, seeded_unheld.authorization_id);
            assert_eq!(release["bound"], "always", "{release}");
            let rows = unheld.audit_rows("submission_receipt_cleared");
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["unbounded_exposure"], true, "{}", rows[0]);
        }

        /// An unheld untimed `SentOutcomeUnknown` operation is unbounded
        /// whatever open bound its receipt carries: the prompt names
        /// `--acknowledge-unbounded`, `--acknowledge` alone refuses with
        /// `submission.unbounded_exposure`, and both flags clear it.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn untimed_operation_outranks_an_open_receipt_bound() {
            let fixture = Spec::new("clear-op-untimed-open-receipt")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            let seeded = seed_exposed_operation(
                &fixture.profile(),
                fixture.name,
                "op-untimed-open-receipt",
                0,
                now_secs() + 600,
                false,
                true,
                true,
            );
            let window_before = window_bytes(&fixture);
            let log_before = audit_log(&fixture);

            crate::common::render::take_rendered_for_test();
            let code = run_clear(&ClearArgs {
                envelope_hash: ENVELOPE_HASH.to_owned(),
                profile: Some(fixture.name.to_owned()),
                acknowledge: false,
                acknowledge_unbounded: false,
                output: OutputFormat::Json,
            })
            .await;
            let prompt = last_rendered();
            assert_eq!(code, 1, "{prompt}");
            assert_eq!(
                prompt["error"]["code"], "submission.acknowledgement_required",
                "{prompt}"
            );
            let message = prompt["error"]["message"].as_str().expect("message");
            assert!(
                message.contains("--acknowledge --acknowledge-unbounded"),
                "{message}"
            );

            let (code, envelope) = clear(&fixture, false).await;
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.unbounded_exposure",
                "{envelope}"
            );
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Pending);
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::SentOutcomeUnknown
            );
            assert_eq!(window_bytes(&fixture), window_before);
            assert_eq!(audit_log(&fixture), log_before);

            let (code, envelope) = clear(&fixture, true).await;
            assert_eq!(code, 0, "{envelope}");
            assert_eq!(
                envelope["data"]["reservation_released"], false,
                "{envelope}"
            );
            assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::Cancelled
            );
            let release = auth_release_row(&fixture, seeded.authorization_id);
            assert_eq!(release["bound"], "always", "{release}");
            let rows = fixture.audit_rows("submission_receipt_cleared");
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["unbounded_exposure"], true, "{}", rows[0]);
            assert_eq!(rows[0]["reservation_released"], false, "{}", rows[0]);
        }

        /// The receipt of envelope A whose unauthenticated `tx_hash` names
        /// operation B's transaction leaves B untouched, on a first clear and
        /// on a cleared resume: B stays `sent_outcome_unknown` with no native
        /// release and no cancellation row. B's own correctly bound clear
        /// still cancels it.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_cross_wired_receipt_hash_leaves_the_other_operation_untouched() {
            const ENVELOPE_A: &str =
                "e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3";

            async fn clear_a(fixture: &ProtectedWriteFixture) -> (i32, Value) {
                crate::common::render::take_rendered_for_test();
                let code = run_clear(&ClearArgs {
                    envelope_hash: ENVELOPE_A.to_owned(),
                    profile: Some(fixture.name.to_owned()),
                    acknowledge: true,
                    acknowledge_unbounded: true,
                    output: OutputFormat::Json,
                })
                .await;
                (code, last_rendered())
            }

            fn assert_b_untouched(
                fixture: &ProtectedWriteFixture,
                seeded: &SeededOperation,
                window_before: &[u8],
            ) {
                assert_eq!(
                    operation_state(fixture, &seeded.business_id),
                    OperationState::SentOutcomeUnknown
                );
                assert!(auth_release_row(fixture, seeded.authorization_id).is_null());
                assert!(cancelled_transition_rows(fixture).is_empty());
                assert!(
                    fixture
                        .audit_rows("operation_transition")
                        .iter()
                        .all(|row| {
                            row["operation_id"] != seeded.operation_id.to_hex().as_str()
                                || row["step"] != "cancelled"
                        })
                );
                assert_eq!(window_bytes(fixture), window_before);
            }

            for resume in [false, true] {
                let fixture = Spec::new(if resume {
                    "clear-cross-wired-resume"
                } else {
                    "clear-cross-wired-first"
                })
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
                // B: an untimed unheld `sent_outcome_unknown` operation.
                let seeded = seed_exposed_operation(
                    &fixture.profile(),
                    fixture.name,
                    "op-cross-b",
                    0,
                    0,
                    false,
                    true,
                    true,
                );
                // A: a receipt of another envelope carrying B's transaction hash.
                let source =
                    stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
                let receipts = ReceiptStore::open(fixture.name).expect("receipt store");
                receipts
                    .try_begin(ENVELOPE_A, TX_HASH, &source, 8, 0, 1_000)
                    .expect("receipt a");
                receipts.mark_submitted(ENVELOPE_A).expect("sent a");
                if resume {
                    receipts
                        .finalize(ENVELOPE_A, ReceiptStatus::ClearedByOperator, None)
                        .expect("cleared a");
                    let profile = fixture.profile();
                    let writer = crate::commands::value_audit::require_value_audit_writer(
                        &profile,
                        fixture.name,
                    )
                    .expect("writer");
                    let mut guard = writer.lock().expect("lock");
                    stellar_agent_network::audit_acquisition::append_strict(
                        &mut guard,
                        fixture.name,
                        AuditEntry::new_submission_receipt_cleared(
                            "tx receipt clear",
                            "stellar:mainnet",
                            stellar_agent_network::redact_tx_hash(TX_HASH),
                            "pending",
                            false,
                            true,
                            None,
                            Some(ENVELOPE_A.to_owned()),
                            "req-cleared-a",
                        ),
                    )
                    .expect("clear row a");
                }
                let window_before = window_bytes(&fixture);

                let (code, envelope) = clear_a(&fixture).await;

                if resume {
                    assert_eq!(code, 1, "{envelope}");
                    assert_eq!(
                        envelope["error"]["code"], "submission.not_clearable",
                        "{envelope}"
                    );
                } else {
                    assert_eq!(code, 0, "{envelope}");
                    assert_eq!(envelope["data"]["envelope_hash"], ENVELOPE_A);
                }
                assert_b_untouched(&fixture, &seeded, &window_before);

                // B's own receipt names B's envelope, so its clear cancels B.
                let (code, envelope) = clear(&fixture, true).await;
                assert_eq!(code, 0, "{envelope}");
                assert_eq!(
                    operation_state(&fixture, &seeded.business_id),
                    OperationState::Cancelled
                );
                assert_eq!(
                    auth_release_row(&fixture, seeded.authorization_id)["bound"],
                    "always"
                );
                assert_eq!(cancelled_transition_rows(&fixture).len(), 1);
            }
        }

        /// A refused operation transition on the normal clear path reports `submission.record_unavailable` and changes nothing.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn refused_operation_transition_changes_nothing() {
            let fixture = Spec::new("clear-op-refused")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            // The exposure, receipt and hold have representable expired bounds.
            // A full operation commit history refuses cancellation before any clear effects.
            let bound = now_secs() - 10;
            let seeded = seed_exposed_operation(
                &fixture.profile(),
                fixture.name,
                "op-full-commits",
                bound,
                bound,
                true,
                true,
                true,
            );
            fill_operation_commits(&fixture, &seeded);
            let window_before = window_bytes(&fixture);
            let log_before = audit_log(&fixture);

            let (code, envelope) = clear(&fixture, false).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.record_unavailable",
                "{envelope}"
            );
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::SentOutcomeUnknown
            );
            assert!(auth_release_row(&fixture, seeded.authorization_id).is_null());
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Pending);
            assert_eq!(fixture.pending_reservations(), 1);
            assert_eq!(window_bytes(&fixture), window_before);
            assert_eq!(audit_log(&fixture), log_before);
            assert!(fixture.audit_rows("submission_receipt_cleared").is_empty());
            assert!(cancelled_transition_rows(&fixture).is_empty());
        }

        /// Receipts with no operation or with a non-`SentOutcomeUnknown` operation clear without changing operation state.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn receipt_without_operation_and_non_unknown_operation_clear_as_before() {
            // Receipt without an operation clears as before.
            let no_op = Spec::new("clear-no-operation")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            seed_submission(&no_op, now_secs() - 10);

            let (code, envelope) = clear(&no_op, false).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(receipt_status(&no_op), ReceiptStatus::ClearedByOperator);
            assert_eq!(no_op.audit_rows("submission_receipt_cleared").len(), 1);
            assert!(no_op.audit_rows("operation_transition").is_empty());

            // Receipt whose operation is still Sending (not SentOutcomeUnknown) clears without cancelling.
            let sending = Spec::new("clear-op-sending")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            let bound = now_secs() - 10;
            let seeded = seed_exposed_operation(
                &sending.profile(),
                sending.name,
                "op-still-sending",
                bound,
                bound,
                true,
                true,
                false,
            );
            assert_eq!(
                operation_state(&sending, &seeded.business_id),
                OperationState::Sending
            );

            let (code, envelope) = clear(&sending, false).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(receipt_status(&sending), ReceiptStatus::ClearedByOperator);
            assert_eq!(
                operation_state(&sending, &seeded.business_id),
                OperationState::Sending
            );
            assert!(auth_release_row(&sending, seeded.authorization_id).is_null());
            assert_eq!(sending.audit_rows("submission_receipt_cleared").len(), 1);
            assert!(cancelled_transition_rows(&sending).is_empty());
        }

        /// Rerunning after a failed transition write completes cancellation once without a second accounting release or clear row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn rerun_after_failed_transition_write_completes_once() {
            for (name, untimed) in [
                ("clear-op-rerun-untimed", true),
                ("clear-op-rerun-timed", false),
            ] {
                let fixture = Spec::new(name)
                    .primary(answering("NOT_FOUND"))
                    .oracle(answering("NOT_FOUND"))
                    .build()
                    .await;
                let bound = if untimed { 0 } else { now_secs() - 10 };
                let seeded = seed_exposed_operation(
                    &fixture.profile(),
                    fixture.name,
                    if untimed { "op-rerun-u" } else { "op-rerun-t" },
                    bound,
                    bound,
                    true,
                    true,
                    true,
                );
                arm_window_lock_before_transition(&fixture);

                let (code, envelope) = clear(&fixture, untimed).await;

                assert_eq!(code, 1, "{name}: {envelope}");
                assert_eq!(
                    envelope["error"]["code"], "submission.record_unavailable",
                    "{name}: {envelope}"
                );
                assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
                assert_eq!(
                    fixture.pending_reservations(),
                    usize::from(!untimed),
                    "{name}: accounting write already committed"
                );
                assert_eq!(fixture.audit_rows("submission_receipt_cleared").len(), 1);
                assert_eq!(
                    operation_state(&fixture, &seeded.business_id),
                    OperationState::SentOutcomeUnknown
                );
                assert!(auth_release_row(&fixture, seeded.authorization_id).is_null());
                assert!(cancelled_transition_rows(&fixture).is_empty());

                // Without --acknowledge, a rerun refuses and leaves the operation SentOutcomeUnknown.
                crate::common::render::take_rendered_for_test();
                let no_ack_code = run_clear(&ClearArgs {
                    envelope_hash: ENVELOPE_HASH.to_owned(),
                    profile: Some(fixture.name.to_owned()),
                    acknowledge: false,
                    acknowledge_unbounded: untimed,
                    output: OutputFormat::Json,
                })
                .await;
                let no_ack_env = last_rendered();
                assert_eq!(no_ack_code, 1, "{name}: {no_ack_env}");
                assert_eq!(
                    no_ack_env["error"]["code"], "submission.not_clearable",
                    "{name}: {no_ack_env}"
                );
                assert_eq!(
                    operation_state(&fixture, &seeded.business_id),
                    OperationState::SentOutcomeUnknown
                );

                if untimed {
                    let (code, envelope) = clear(&fixture, false).await;
                    assert_eq!(code, 1, "{envelope}");
                    assert_eq!(
                        envelope["error"]["code"], "submission.unbounded_exposure",
                        "{envelope}"
                    );
                    assert_eq!(
                        operation_state(&fixture, &seeded.business_id),
                        OperationState::SentOutcomeUnknown
                    );
                    assert_eq!(fixture.audit_rows("submission_receipt_cleared").len(), 1);
                    assert!(cancelled_transition_rows(&fixture).is_empty());
                }

                let entries_before_rerun = fixture.window_body()["entries"].clone();

                let (code, envelope) = clear(&fixture, untimed).await;

                assert_eq!(code, 0, "{name}: {envelope}");
                assert_eq!(
                    envelope["data"]["reservation_released"], false,
                    "{envelope}"
                );
                assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
                assert_eq!(
                    operation_state(&fixture, &seeded.business_id),
                    OperationState::Cancelled
                );
                let release = auth_release_row(&fixture, seeded.authorization_id);
                assert_eq!(release["class"], "unknown", "{name}: {release}");
                if untimed {
                    assert_eq!(release["bound"], "always", "{name}: {release}");
                } else {
                    assert_eq!(
                        release["bound"]["close_time"],
                        bound * 1_000,
                        "{name}: {release}"
                    );
                }
                assert_eq!(
                    fixture.audit_rows("submission_receipt_cleared").len(),
                    1,
                    "{name}: no second clear audit row"
                );
                assert_eq!(
                    cancelled_transition_rows(&fixture).len(),
                    1,
                    "{name}: exactly one cancel transition row"
                );
                assert_eq!(
                    fixture.window_body()["entries"],
                    entries_before_rerun,
                    "{name}: no second accounting release"
                );

                // A third run refuses as already cleared and changes nothing.
                let window_after = window_bytes(&fixture);
                let log_after = audit_log(&fixture);
                let (code, envelope) = clear(&fixture, untimed).await;
                assert_eq!(code, 1, "{name}: {envelope}");
                assert_eq!(
                    envelope["error"]["code"], "submission.not_clearable",
                    "{name}: {envelope}"
                );
                assert_eq!(window_bytes(&fixture), window_after);
                assert_eq!(audit_log(&fixture), log_after);
            }

            // A receipt marked cleared_by_operator without a recorded clear audit row refuses.
            let forged = Spec::new("clear-op-forged-cleared")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            let seeded = seed_exposed_operation(
                &forged.profile(),
                forged.name,
                "op-forged-cleared",
                0,
                0,
                false,
                true,
                true,
            );
            record_receipt_status(&forged, ReceiptStatus::ClearedByOperator);
            let window_before = window_bytes(&forged);

            let (code, envelope) = clear(&forged, true).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.not_clearable",
                "{envelope}"
            );
            assert_eq!(
                operation_state(&forged, &seeded.business_id),
                OperationState::SentOutcomeUnknown
            );
            assert_eq!(window_bytes(&forged), window_before);

            // A rerun whose audit key is unavailable refuses at writer acquisition and changes nothing.
            let no_key = Spec::new("clear-op-rerun-no-audit-key")
                .primary(answering("NOT_FOUND"))
                .oracle(answering("NOT_FOUND"))
                .build()
                .await;
            let seeded_no_key = seed_exposed_operation(
                &no_key.profile(),
                no_key.name,
                "op-rerun-no-key",
                0,
                0,
                true,
                true,
                true,
            );
            arm_window_lock_before_transition(&no_key);
            let (code, envelope) = clear(&no_key, true).await;
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(receipt_status(&no_key), ReceiptStatus::ClearedByOperator);
            no_key.delete_keyring_entry(&no_key.profile().audit_log_hash_chain_key_id);
            let window_before = window_bytes(&no_key);

            let (code, envelope) = clear(&no_key, true).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "audit.chain_key_unavailable",
                "{envelope}"
            );
            assert_eq!(
                operation_state(&no_key, &seeded_no_key.business_id),
                OperationState::SentOutcomeUnknown
            );
            assert_eq!(window_bytes(&no_key), window_before);
        }

        /// Resuming an untimed clear interrupted before marking finishes both receipt marking and operation cancellation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn interrupted_unbounded_clear_before_mark_also_cancels_operation() {
            // Pending receipt interrupted before mark resumes via the open-receipt path and cancels operation.
            let fixture = Spec::new("clear-op-resume-premark")
                .primary(answering("FAILED"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            let seeded = seed_exposed_operation(
                &fixture.profile(),
                fixture.name,
                "op-resume-premark",
                0,
                0,
                true,
                true,
                true,
            );
            let receipt_lock = hold_receipt_writer(&fixture);

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.record_unavailable",
                "{envelope}"
            );
            assert_eq!(fixture.pending_reservations(), 0);
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Pending);
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::SentOutcomeUnknown
            );
            drop(receipt_lock);

            // Fail the operation transition after the mark succeeds, then finish on a third run.
            arm_window_lock_before_transition(&fixture);
            let (code, envelope) = clear(&fixture, true).await;
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.record_unavailable",
                "{envelope}"
            );
            assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::SentOutcomeUnknown
            );

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 0, "{envelope}");
            assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::Cancelled
            );
            assert_eq!(
                auth_release_row(&fixture, seeded.authorization_id)["bound"],
                "always"
            );
            assert_eq!(fixture.audit_rows("submission_receipt_cleared").len(), 1);
            assert_eq!(cancelled_transition_rows(&fixture).len(), 1);

            // Terminal Success receipt with an unbounded clear row whose transition refuses
            // refuses before marking the receipt (exercises finish_recorded_unbounded_clear precheck).
            let refused = Spec::new("clear-op-resume-premark-refused")
                .primary(answering("FAILED"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            let seeded_refused = seed_exposed_operation(
                &refused.profile(),
                refused.name,
                "op-resume-premark-refused",
                0,
                0,
                false,
                true,
                true,
            );
            fill_operation_commits(&refused, &seeded_refused);
            record_receipt_status(&refused, ReceiptStatus::Success);
            {
                let profile = refused.profile();
                let writer = crate::commands::value_audit::require_value_audit_writer(
                    &profile,
                    refused.name,
                )
                .expect("writer");
                let mut guard = writer.lock().expect("lock");
                stellar_agent_network::audit_acquisition::append_strict(
                    &mut guard,
                    refused.name,
                    AuditEntry::new_submission_receipt_cleared(
                        "tx receipt clear",
                        "stellar:mainnet",
                        stellar_agent_network::redact_tx_hash(TX_HASH),
                        "success",
                        true,
                        true,
                        None,
                        Some(ENVELOPE_HASH.to_owned()),
                        "req-premark-refused",
                    ),
                )
                .expect("append clear row");
            }

            let (code, envelope) = clear(&refused, true).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.record_unavailable",
                "{envelope}"
            );
            assert_eq!(receipt_status(&refused), ReceiptStatus::Success);
            assert_eq!(
                operation_state(&refused, &seeded_refused.business_id),
                OperationState::SentOutcomeUnknown
            );

            // Terminal Success receipt interrupted before mark resumes via the terminal-receipt path and cancels in one run.
            let terminal = Spec::new("clear-op-resume-terminal-ok")
                .primary(answering("FAILED"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            let seeded_terminal = seed_exposed_operation(
                &terminal.profile(),
                terminal.name,
                "op-resume-terminal-ok",
                0,
                0,
                true,
                true,
                true,
            );
            record_receipt_status(&terminal, ReceiptStatus::Success);
            let receipt_lock = hold_receipt_writer(&terminal);
            let (code, envelope) = clear(&terminal, true).await;
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(terminal.pending_reservations(), 0);
            assert_eq!(receipt_status(&terminal), ReceiptStatus::Success);
            assert_eq!(
                operation_state(&terminal, &seeded_terminal.business_id),
                OperationState::SentOutcomeUnknown
            );
            drop(receipt_lock);

            let (code, envelope) = clear(&terminal, true).await;
            assert_eq!(code, 0, "{envelope}");
            assert_eq!(receipt_status(&terminal), ReceiptStatus::ClearedByOperator);
            assert_eq!(
                operation_state(&terminal, &seeded_terminal.business_id),
                OperationState::Cancelled
            );
            assert_eq!(
                auth_release_row(&terminal, seeded_terminal.authorization_id)["bound"],
                "always"
            );
            assert_eq!(terminal.audit_rows("submission_receipt_cleared").len(), 1);
            assert_eq!(cancelled_transition_rows(&terminal).len(), 1);
        }

        /// An earlier clear row permits cancellation only after the attempt's bound.
        /// A refused transition leaves queued audit rows untouched.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn cleared_resume_checks_the_attempt_bound_and_transition_before_writing() {
            for (bound, refusal) in [
                (now_secs() + 600, Some("submission.still_pending")),
                (now_secs() - 10, None),
                (0, Some("submission.record_unavailable")),
            ] {
                let fixture = Spec::new("clear-op-resume-cleared-queued")
                    .primary(answering("NOT_FOUND"))
                    .oracle(answering("NOT_FOUND"))
                    .build()
                    .await;
                let profile = fixture.profile();
                let seeded = seed_exposed_operation(
                    &profile,
                    fixture.name,
                    "op-resume-cleared-queued",
                    bound,
                    0,
                    false,
                    true,
                    true,
                );
                if bound == 0 {
                    fill_operation_commits(&fixture, &seeded);
                }
                let writer = crate::commands::value_audit::require_value_audit_writer(
                    &profile,
                    fixture.name,
                )
                .expect("writer");
                let receipts = ReceiptStore::open(fixture.name).expect("receipt store");
                let receipt = receipts.get(ENVELOPE_HASH).expect("read").expect("present");
                record_and_mark_clear(
                    fixture.name,
                    Some(&writer),
                    &receipts,
                    &receipt,
                    None,
                    false,
                    false,
                    "stellar:mainnet",
                )
                .expect("clear row and mark");
                drop(writer);

                let Some(refusal) = refusal else {
                    let (code, envelope) = clear(&fixture, true).await;
                    assert_eq!(code, 0, "{envelope}");
                    assert_eq!(
                        operation_state(&fixture, &seeded.business_id),
                        OperationState::Cancelled
                    );
                    continue;
                };
                let outbox_before = queue_profile_halted_row(&fixture, "req-queued-cleared-resume");
                let outbox_file =
                    stellar_agent_core::audit_log::outbox_path(&profile.audit_log_path);
                let receipt_before = receipt_bytes(&fixture);

                assert_refused_before_any_request(&fixture, bound != 0, refusal, 0).await;
                assert_eq!(
                    std::fs::read(&outbox_file).expect("outbox"),
                    outbox_before,
                    "outbox must stay untouched on refused transition"
                );
                assert_eq!(receipt_status(&fixture), ReceiptStatus::ClearedByOperator);
                assert_eq!(
                    receipt_bytes(&fixture),
                    receipt_before,
                    "receipt file must stay untouched on refused transition"
                );
                assert_eq!(
                    operation_state(&fixture, &seeded.business_id),
                    OperationState::SentOutcomeUnknown
                );
                assert!(cancelled_transition_rows(&fixture).is_empty());
                assert!(fixture.audit_rows("profile_halted").is_empty());
            }
        }

        /// A refused transition on the terminal-receipt resume path refuses before writer acquisition, leaving queued audit rows, receipt, and window unchanged.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn refused_transition_on_terminal_resume_leaves_queued_audit_row_unchanged() {
            let fixture = Spec::new("clear-op-resume-terminal-queued")
                .primary(answering("FAILED"))
                .oracle(answering("FAILED"))
                .build()
                .await;
            let seeded = seed_exposed_operation(
                &fixture.profile(),
                fixture.name,
                "op-resume-terminal-queued",
                0,
                0,
                false,
                true,
                true,
            );
            fill_operation_commits(&fixture, &seeded);
            record_receipt_status(&fixture, ReceiptStatus::Success);
            {
                let profile = fixture.profile();
                let writer = crate::commands::value_audit::require_value_audit_writer(
                    &profile,
                    fixture.name,
                )
                .expect("writer");
                let mut guard = writer.lock().expect("lock");
                stellar_agent_network::audit_acquisition::append_strict(
                    &mut guard,
                    fixture.name,
                    AuditEntry::new_submission_receipt_cleared(
                        "tx receipt clear",
                        "stellar:mainnet",
                        stellar_agent_network::redact_tx_hash(TX_HASH),
                        "success",
                        true,
                        true,
                        None,
                        Some(ENVELOPE_HASH.to_owned()),
                        "req-terminal-resume-queued",
                    ),
                )
                .expect("append unbounded clear row");
            }
            let outbox_before = queue_profile_halted_row(&fixture, "req-queued-terminal-resume");
            let profile = fixture.profile();
            let outbox_file = stellar_agent_core::audit_log::outbox_path(&profile.audit_log_path);
            let log_before = std::fs::read(&profile.audit_log_path).expect("audit log");
            let receipt_before = receipt_bytes(&fixture);
            let window_before = window_bytes(&fixture);

            let (code, envelope) = clear(&fixture, true).await;

            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "submission.record_unavailable",
                "{envelope}"
            );
            assert_eq!(
                std::fs::read(&profile.audit_log_path).expect("audit log"),
                log_before,
                "queued row must not drain on refused transition"
            );
            assert_eq!(
                std::fs::read(&outbox_file).expect("outbox"),
                outbox_before,
                "outbox must stay untouched on refused transition"
            );
            assert_eq!(receipt_status(&fixture), ReceiptStatus::Success);
            assert_eq!(
                receipt_bytes(&fixture),
                receipt_before,
                "receipt file must stay untouched on refused transition"
            );
            assert_eq!(window_bytes(&fixture), window_before);
            assert_eq!(
                operation_state(&fixture, &seeded.business_id),
                OperationState::SentOutcomeUnknown
            );
            assert!(cancelled_transition_rows(&fixture).is_empty());
            assert!(fixture.audit_rows("profile_halted").is_empty());
        }

        /// Public CLI `tx receipt clear --acknowledge` followed by CLI `tx status`
        /// and MCP `stellar_transaction_status`: clearing cancels the business
        /// operation permanently without unlocking the `(source, sequence)` pair,
        /// leaves the unknown exposure recoverable at due time (for both timed
        /// and untimed clears), commits the checked decision without changing
        /// `Cancelled` state or history or emitting duplicate clear rows, keeps
        /// the cancelled business ID non-resumable, and unlocks a fresh
        /// independent payment only after checked release.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn cleared_unknown_receipt_remains_recoverable() {
            use crate::commands::pay::tests::protected_full as pay;
            use crate::common::protected_write_fixture::{
                DESTINATION, ISSUER, ORACLE_HOST, PRIMARY_HOST, pay_rule,
            };
            use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
            use sha2::{Digest as _, Sha256};
            use std::sync::{Arc, Mutex};
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            use stellar_agent_core::profile::caip2::Caip2;
            use stellar_agent_core::profile::receipt::{
                PairExclusionPolicy, ReceiptStatus, ReceiptStore,
            };
            use stellar_agent_core::protected::decision::AuthorityScope;
            use stellar_agent_network::checked::CheckedConsumer;
            use stellar_agent_network::checked::digest::BindingFacts;
            use stellar_agent_network::policy_state::{
                AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, ChainScope,
                ConsumptionBinding, DomainBinding, ExposureIdentity, IntentSlot, MintAuthority,
                MintRequest, OpenOutcome, OpenRequest, OperationKind, OperationLink,
                OperationRecorder, OperationStatus, OperationTool, PersistedWindowStore,
                PolicyAuthorityBinding, SubmissionBinding, SubmissionHold, TransitionEvidence,
            };
            use stellar_xdr::{
                DecoratedSignature, Limits, Memo, MuxedAccount, Operation, OperationBody,
                PaymentOp, Preconditions, SequenceNumber, Signature, SignatureHint, TimeBounds,
                TimePoint, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope,
                Uint256, WriteXdr as _,
            };

            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let status_rule = "[[rules]]\nmatch = { tool = \"stellar_transaction_status\", chain = \"stellar:mainnet\" }\ncriteria = []\ndecision = \"allow\"\n".to_owned();
            let tx_result_ok = || {
                stellar_xdr::TransactionResult {
                    fee_charged: 100,
                    result: stellar_xdr::TransactionResultResult::TxSuccess(Default::default()),
                    ext: stellar_xdr::TransactionResultExt::V0,
                }
                .to_xdr_base64(Limits::none())
                .expect("result xdr")
            };
            let build_signed = |seq: i64, max_time: u64| {
                let src_pk = stellar_strkey::ed25519::PublicKey::from_string(&agent)
                    .expect("src pk")
                    .0;
                let dst_pk = stellar_strkey::ed25519::PublicKey::from_string(DESTINATION)
                    .expect("dst pk")
                    .0;
                let cond = if max_time > 0 {
                    Preconditions::Time(TimeBounds {
                        min_time: TimePoint(0),
                        max_time: TimePoint(max_time),
                    })
                } else {
                    Preconditions::None
                };
                let tx = Transaction {
                    source_account: MuxedAccount::Ed25519(Uint256(src_pk)),
                    fee: 100,
                    seq_num: SequenceNumber(seq),
                    cond,
                    memo: Memo::None,
                    operations: vec![Operation {
                        source_account: None,
                        body: OperationBody::Payment(PaymentOp {
                            destination: MuxedAccount::Ed25519(Uint256(dst_pk)),
                            asset: stellar_xdr::Asset::Native,
                            amount: 10_000_000,
                        }),
                    }]
                    .try_into()
                    .expect("ops"),
                    ext: TransactionExt::V0,
                };
                let unsigned_env = TransactionEnvelope::Tx(TransactionV1Envelope {
                    tx: tx.clone(),
                    signatures: Default::default(),
                });
                let unsigned_xdr = unsigned_env
                    .to_xdr_base64(Limits::none())
                    .expect("unsigned xdr");
                let unsigned_sha =
                    stellar_agent_network::operation_entry::unsigned_envelope_sha256(&unsigned_xdr);
                let tx_hash_hex = stellar_agent_network::submit::compute_local_tx_hash_hex(
                    &unsigned_env,
                    stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                )
                .expect("tx hash");
                let tx_hash =
                    stellar_agent_core::hex::decode_hex32(&tx_hash_hex).expect("tx hash bytes");
                let signed_xdr = TransactionEnvelope::Tx(TransactionV1Envelope {
                    tx,
                    signatures: vec![DecoratedSignature {
                        hint: SignatureHint([1, 2, 3, 4]),
                        signature: Signature(vec![9_u8; 64].try_into().expect("sig")),
                    }]
                    .try_into()
                    .expect("sigs"),
                })
                .to_xdr_base64(Limits::none())
                .expect("signed xdr");
                let signed_sha: [u8; 32] = Sha256::digest(signed_xdr.as_bytes()).into();
                (
                    unsigned_xdr,
                    unsigned_sha,
                    signed_xdr,
                    signed_sha,
                    tx_hash,
                    tx_hash_hex,
                )
            };

            for (use_mcp, untimed) in [(false, false), (true, false), (false, true)] {
                let label = match (use_mcp, untimed) {
                    (false, false) => "clear-rec-cli-timed",
                    (true, false) => "clear-rec-mcp-timed",
                    (false, true) => "clear-rec-cli-untimed",
                    (true, true) => unreachable!(),
                };
                let answers: Arc<Mutex<[Option<Value>; 2]>> = Arc::default();
                let make_rpc = |role: usize| {
                    let ans = Arc::clone(&answers);
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]).with_script(
                        move |method, _, _| {
                            if method == "getTransaction" {
                                ans.lock().expect("answers")[role].clone()
                            } else {
                                None
                            }
                        },
                    )
                };
                let primary = make_rpc(0);
                let oracle = make_rpc(1);
                let not_found = json!({
                    "status": "NOT_FOUND",
                    "latestLedger": 2000,
                    "oldestLedger": 1
                });
                *answers.lock().expect("answers") = [Some(not_found.clone()), Some(not_found)];
                let fixture = Spec::new(label)
                    .primary(primary)
                    .oracle(oracle)
                    .rules(vec![pay_rule("allow", ""), status_rule.clone()])
                    .build()
                    .await;

                // 1. Seed a real signed classic SentOutcomeUnknown operation at (agent, S+1)
                //    whose timed bound has elapsed (now - 15s) or is untimed (0).
                let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("now");
                let seq = crate::test_rpc::ACCOUNT_SEQUENCE + 1;
                let a_max_time = if untimed { 0 } else { now_ms / 1_000 - 15 };
                let (unsigned_xdr, unsigned_sha, a_env, signed_sha, tx_bytes, a_tx_hash) =
                    build_signed(seq, a_max_time);
                let a_env_hash = stellar_agent_core::hex::encode(&signed_sha);
                let a_bid = BusinessId::parse(&format!("bid-{label}")).expect("bid");
                let profile = fixture.profile();
                let window = PersistedWindowStore::for_profile(fixture.name);
                let pin_path = window.path().to_path_buf();
                let pin_lock =
                    stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
                        &pin_path,
                        &profile.policy_window_state_key_id,
                    )
                    .expect("lock");
                let pin = match stellar_agent_core::policy::pin::read(
                    &pin_lock,
                    &stellar_agent_core::policy::pin::PinScope::for_profile(&pin_path, &profile),
                )
                .expect("pin")
                {
                    stellar_agent_core::policy::pin::PinState::Present(pin) => Some(pin),
                    _ => None,
                }
                .expect("expected pinned policy");
                drop(pin_lock);
                let writer = crate::commands::value_audit::require_value_audit_writer(
                    &profile,
                    fixture.name,
                )
                .expect("writer");
                let handle = {
                    let mut guard = writer.lock().expect("writer lock");
                    let mut recorder =
                        OperationRecorder::new(&window, &profile, &mut *guard, "req-clear-open");
                    match recorder
                        .open(&OpenRequest {
                            business_id: Some(a_bid.clone()),
                            tool: OperationTool::CliPay,
                            kind: OperationKind::Pay,
                            envelope_xdr: Some(unsigned_xdr.clone()),
                            intent: IntentSlot::Canonical {
                                intent_digest: tx_bytes,
                                intent: json!({ "op": "pay" }),
                            },
                            prepared_decision: Some(json!({ "decision": "allow" })),
                            rule_ttl_ms: None,
                        })
                        .expect("open")
                    {
                        OpenOutcome::New(handle) => Some(handle),
                        _ => None,
                    }
                    .expect("expected New handle")
                };
                let mint = MintRequest {
                    pair_policy: PairExclusionPolicy::Checked,
                    intent_digest: Some(tx_bytes),
                    predecessor: None,
                    approval_operation: None,
                    chain: Caip2::Mainnet,
                    consumer: CheckedConsumer::CliPay,
                    binding: DomainBinding::Transaction {
                        unsigned_envelope_sha256: unsigned_sha,
                        tx_hash: tx_bytes,
                        source: agent.clone(),
                        sequence: seq,
                        max_time: (a_max_time > 0).then_some(a_max_time),
                    },
                    policy_sequence: pin.sequence(),
                    policy_digest: pin.digest(),
                    authority: MintAuthority::Policy(PolicyAuthorityBinding {
                        policy_digest: pin.digest(),
                        policy_sequence: pin.sequence(),
                        rule_index: 0,
                        evaluated_at_ms: now_ms,
                        governing_until_ms: now_ms + 300_000,
                        scope: AuthorityScope::Classic,
                    }),
                    chain_deadline_ms: None,
                    restriction_end_ms: None,
                    authorization_ttl_ms: 60_000,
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
                    holds: vec![],
                    parent: None,
                    operation: Some(OperationLink {
                        operation_id: handle.id(),
                        attempt_index: 1,
                    }),
                    floor: None,
                    native_reservation: None,
                };
                let (op_id, attempt_index, minted) = {
                    let mut guard = writer.lock().expect("writer lock");
                    let mut recorder =
                        OperationRecorder::new(&window, &profile, &mut *guard, "req-clear-begin");
                    let started = recorder
                        .begin_attempt(
                            &handle,
                            &AttemptRequest {
                                envelope: Some(AttemptEnvelope {
                                    xdr: unsigned_xdr,
                                    unsigned_envelope_sha256: unsigned_sha,
                                }),
                                authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                                send_by_ms: if untimed { now_ms - 10_000 } else { u64::MAX },
                            },
                        )
                        .expect("begin");
                    (
                        handle.id(),
                        started.attempt_index,
                        started.minted.expect("minted"),
                    )
                };
                stellar_agent_network::checked::test_support::consume_minted(
                    &window,
                    &profile,
                    &mint,
                    &minted,
                    &ConsumptionBinding::Transaction(SubmissionBinding {
                        destinations: Default::default(),
                        chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
                        fee_bump: None,
                        envelope_hash: signed_sha,
                        tx_hash: tx_bytes,
                        source: agent.clone(),
                        sequence: seq,
                        max_time: a_max_time,
                        pending_since_ms: now_ms,
                        submission_ledger: 1_000,
                        submission_anchor: None,
                    }),
                )
                .expect("consume");
                {
                    let mut guard = writer.lock().expect("writer lock");
                    let mut recorder =
                        OperationRecorder::new(&window, &profile, &mut *guard, "req-clear-expose");
                    recorder
                        .expose(
                            op_id,
                            attempt_index,
                            &ExposureIdentity::Classic {
                                envelope_sha256: signed_sha,
                                tx_hash: tx_bytes,
                                sequence: seq,
                                max_time: a_max_time,
                                receipt: a_env_hash.clone(),
                            },
                            Some(1_000),
                        )
                        .expect("expose");
                    recorder
                        .transition(
                            op_id,
                            Some(attempt_index),
                            OperationState::SentOutcomeUnknown,
                            &TransitionEvidence::default(),
                        )
                        .expect("sent outcome unknown");
                }
                let receipts = ReceiptStore::open(fixture.name).expect("receipts");
                receipts
                    .begin_submission(
                        PairExclusionPolicy::Checked,
                        &a_env_hash,
                        &a_tx_hash,
                        &agent,
                        seq,
                        a_max_time,
                        1_000,
                    )
                    .expect("begin receipt");
                receipts.mark_submitted(&a_env_hash).expect("submitted");
                let hold = SubmissionHold {
                    destinations: Default::default(),
                    chain_scope: ChainScope::for_chain(Caip2::Mainnet),
                    id: a_env_hash.clone(),
                    tx_hash: a_tx_hash.clone(),
                    source: agent.clone(),
                    sequence: seq,
                    max_time: a_max_time,
                    pending_since_ms: now_ms - 400_000,
                    submission_ledger: 1_000,
                    submission_anchor: None,
                    operator_required: false,
                };
                window
                    .record_pending(
                        &profile,
                        &[WindowEntry::new(
                            StateKey::new(fixture.name, 1, "native", 86_400),
                            now_ms,
                            10_000_000,
                            WindowLimit::Amount {
                                asset: "native".to_owned(),
                                window: "1d".to_owned(),
                                max_stroops: 10_000_000_000,
                            },
                        )],
                        &hold,
                    )
                    .expect("record hold");

                // 2. Operator clears A via public CLI `tx receipt clear`.
                crate::common::render::take_rendered_for_test();
                let clear_rc = run_clear(&ClearArgs {
                    envelope_hash: a_env_hash.clone(),
                    profile: Some(fixture.name.to_owned()),
                    acknowledge: true,
                    acknowledge_unbounded: untimed,
                    output: OutputFormat::Json,
                })
                .await;
                let clear_env = last_rendered();
                assert_eq!(clear_rc, 0, "{label}: {clear_env}");
                assert_eq!(
                    operation_state(&fixture, &a_bid),
                    OperationState::Cancelled,
                    "{label}"
                );
                let view_after_clear = OperationStatus::new(&window, &profile)
                    .view(&a_bid)
                    .expect("view")
                    .expect("record");
                assert!(!view_after_clear.state.resumes(), "{label}");
                assert_eq!(
                    stellar_agent_network::operation_entry::replay_next(&view_after_clear),
                    "none",
                    "{label}"
                );
                let history_before =
                    fixture.window_body()["operations"]["records"][0]["history"].clone();
                let clear_rows_before = fixture.audit_rows("submission_receipt_cleared").len();

                // 3. Clear alone MUST NOT unlock the pair: fresh B at S+1 refuses pre-sign!
                let signers_before = signer_resolutions_on_this_thread();
                let mut b_refused_args = pay::protected_args(&fixture);
                b_refused_args.memo_text = Some("clear-b-blocked".to_owned());
                let b_refused = pay::run(&fixture, &b_refused_args).await;
                assert_eq!(b_refused.code, 1, "{label}: {}", b_refused.envelope);
                assert_eq!(
                    b_refused.envelope["error"]["code"], "submission.tx_already_submitted",
                    "{label}: {}",
                    b_refused.envelope
                );
                assert_eq!(
                    b_refused.envelope["error"]["details"]["tx_hash"], a_tx_hash,
                    "{label}: {}",
                    b_refused.envelope
                );
                assert_eq!(
                    signer_resolutions_on_this_thread(),
                    signers_before,
                    "{label}"
                );
                assert!(fixture.sent_envelopes().await.is_empty(), "{label}");

                // For untimed clears, missing inclusion MUST remain held (UNKNOWN).
                if untimed {
                    crate::common::render::take_rendered_for_test();
                    let still_rc = crate::commands::tx::status::run(
                        &crate::commands::tx::status::StatusArgs {
                            tx_hash: Some(a_tx_hash.clone()),
                            business_id: None,
                            profile: Some(fixture.name.to_owned()),
                            output: OutputFormat::Json,
                            retry_recovery: true,
                        },
                    )
                    .await;
                    let still_env = last_rendered();
                    assert_eq!(still_rc, 0, "{label}: {still_env}");
                    assert_eq!(
                        still_env["data"]["chain_status"], "UNKNOWN",
                        "{label}: untimed missing inclusion stays held: {still_env}"
                    );
                }

                // 4. Real agreeing inclusion through CLI or MCP status recovers the cleared
                //    exposure while keeping the operation Cancelled & history unchanged.
                let created_at = if a_max_time > 5 {
                    a_max_time - 5
                } else {
                    now_ms / 1_000 - 20
                };
                let agreed = json!({
                    "status": "SUCCESS",
                    "txHash": a_tx_hash,
                    "ledger": 1005,
                    "createdAt": created_at.to_string(),
                    "envelopeXdr": a_env,
                    "resultXdr": tx_result_ok(),
                    "latestLedger": 2000,
                    "oldestLedger": 1,
                });
                *answers.lock().expect("answers") = [Some(agreed.clone()), Some(agreed)];
                let status_data = if !use_mcp {
                    crate::common::render::take_rendered_for_test();
                    let rc = crate::commands::tx::status::run(
                        &crate::commands::tx::status::StatusArgs {
                            tx_hash: Some(a_tx_hash.clone()),
                            business_id: None,
                            profile: Some(fixture.name.to_owned()),
                            output: OutputFormat::Json,
                            retry_recovery: true,
                        },
                    )
                    .await;
                    let env = last_rendered();
                    assert_eq!(rc, 0, "{label}: {env}");
                    env["data"].clone()
                } else {
                    let server =
                        stellar_agent_mcp::server::WalletServer::new_with_selection_and_routes_for_test(
                            fixture.profile(),
                            stellar_agent_core::profile::name::ProfileNameSource::Flag,
                            &stellar_agent_core::profile::schema::default_profile_dir()
                                .expect("profile dir"),
                            &[
                                (PRIMARY_HOST, &fixture.primary.uri()),
                                (ORACLE_HOST, &fixture.oracle.uri()),
                            ],
                        )
                        .expect("mcp server");
                    let result = server
                        .call_stellar_transaction_status(
                            stellar_agent_mcp::server::StellarTransactionStatusArgs {
                                chain_id: "stellar:mainnet".to_owned(),
                                tx_hash: Some(a_tx_hash.clone()),
                                business_id: None,
                                retry_recovery: true,
                            },
                        )
                        .await
                        .expect("tool result");
                    assert_ne!(result.is_error, Some(true), "{label}: {result:?}");
                    let text = result.content[0].as_text().expect("text").text.as_str();
                    let env: Value = serde_json::from_str(text).expect("json");
                    assert_eq!(env["ok"], true, "{label}: {env}");
                    env["data"].clone()
                };
                assert_eq!(
                    status_data["chain_status"], "SUCCESS",
                    "{label}: {status_data}"
                );
                assert_eq!(status_data["ledger"], 1005, "{label}: {status_data}");
                assert_eq!(
                    status_data["recovery"]["attempts"][0]["status"], "Success",
                    "{label}: {status_data}"
                );
                assert_eq!(
                    status_data["recovery"]["attempts"][0]["ledger"], 1005,
                    "{label}: {status_data}"
                );
                let projected = ReceiptStore::open(fixture.name)
                    .expect("receipts")
                    .get(&a_env_hash)
                    .expect("get")
                    .expect("receipt");
                // Checked projection preserves ClearedByOperator display status while recording
                // the checked settlement decision identifier.
                assert_eq!(
                    projected.status,
                    ReceiptStatus::ClearedByOperator,
                    "{label}"
                );
                assert_eq!(projected.ledger, None, "{label}");
                assert!(projected.settlement_decision_id.is_some(), "{label}");

                // Operation stays Cancelled with unchanged history, commit in commit_ids, no duplicate clear row.
                let rec_after = fixture.window_body()["operations"]["records"][0].clone();
                assert_eq!(rec_after["state"], "cancelled", "{label}: {rec_after}");
                assert_eq!(rec_after["history"], history_before, "{label}: {rec_after}");
                assert!(
                    !rec_after["commit_ids"]
                        .as_array()
                        .expect("commit_ids")
                        .is_empty(),
                    "{label}: checked recovery commit must appear in commit_ids: {rec_after}"
                );
                assert_eq!(
                    fixture.audit_rows("submission_receipt_cleared").len(),
                    clear_rows_before,
                    "{label}: no duplicate clear audit row"
                );
                // Re-running A's cancelled business_id sends nothing (still non-resumable).
                let mut retry_a_args = pay::protected_args(&fixture);
                retry_a_args.business_id = Some(a_bid.as_str().to_owned());
                let retry_a = pay::run(&fixture, &retry_a_args).await;
                assert_eq!(retry_a.code, 1, "{label}: {}", retry_a.envelope);
                assert!(
                    fixture.sent_envelopes().await.is_empty(),
                    "{label}: cancelled business_id must not send: {}",
                    retry_a.envelope
                );

                // 5. After checked release, a fresh independent operation B at S+1 succeeds!
                *answers.lock().expect("answers") = [None, None];
                let mut b_ok_args = pay::protected_args(&fixture);
                b_ok_args.memo_text = Some("clear-b-admitted".to_owned());
                let b_ok = pay::run(&fixture, &b_ok_args).await;
                assert_eq!(b_ok.code, 0, "{label}: {}", b_ok.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 1, "{label}");
            }
        }
    }
}
