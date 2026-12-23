//! What the stores, the audit log and the endpoints record of one classic payment.
//!
//! Every fact is read from its owner. No function reads the output of the
//! command that made the payment. A failed check names its category only.

use std::time::Duration;

use sha2::{Digest as _, Sha256};
use stellar_agent_core::{
    audit_log::{AuditEntry, BindingCheck, EventKind, PolicyDecision, TipAnchor, verify_log},
    envelope_decode::{ClassicOperation, ClassicTransactionKind, classic_summary},
    profile::{
        Profile,
        receipt::{ReceiptStatus, ReceiptStore, SubmissionReceipt},
    },
};
use stellar_agent_network::{
    AccountView, StellarRpcClient, fetch_account,
    policy_state::{
        ApprovalState, ApprovalStatus, BusinessId, OperationState, OperationStatus, OperationView,
        PersistedWindowStore, WireApproval,
    },
    submit::envelope_hash_hex,
};

/// How long both endpoints have to report the transaction.
const REPORT_DEADLINE: Duration = Duration::from_secs(60);

/// The payment the caller asked for, in native stroops.
#[derive(Clone, Copy)]
pub(crate) struct ExpectedPayment<'a> {
    pub(crate) business_id: &'a str,
    pub(crate) source: &'a str,
    pub(crate) destination: &'a str,
    pub(crate) amount_stroops: i64,
}

/// The account facts a payment moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Accounts {
    pub(crate) source_sequence: i64,
    pub(crate) source_stroops: i64,
    pub(crate) destination_stroops: i64,
}

/// The transaction every record and both endpoints agree on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProvenPayment {
    pub(crate) tx_hash: String,
    pub(crate) ledger: u32,
}

fn ensure(holds: bool, category: &'static str) -> Result<(), &'static str> {
    holds.then_some(()).ok_or(category)
}

pub(crate) async fn read_accounts(
    client: &StellarRpcClient,
    expected: &ExpectedPayment<'_>,
) -> Result<Accounts, &'static str> {
    let source = fetch_account(client, expected.source, &[])
        .await
        .map_err(|_| "source_unread")?;
    let destination = fetch_account(client, expected.destination, &[])
        .await
        .map_err(|_| "destination_unread")?;
    let native = |account: &AccountView| {
        account
            .balances
            .first()
            .and_then(|native| native.balance_stroops().ok())
    };
    Ok(Accounts {
        source_sequence: source.sequence_number,
        source_stroops: native(&source).ok_or("source_unread")?,
        destination_stroops: native(&destination).ok_or("destination_unread")?,
    })
}

/// The accounts before the payment, once both `endpoints` show them alike.
#[cfg(feature = "testnet-acceptance")]
pub(crate) async fn funded_accounts(
    endpoints: [&StellarRpcClient; 2],
    expected: &ExpectedPayment<'_>,
) -> Result<Accounts, &'static str> {
    use stellar_agent_test_support::testnet_helpers::poll_until_visible;
    let seen = [const { std::cell::Cell::new(None) }; 2];
    for (client, seen) in endpoints.into_iter().zip(&seen) {
        let visible = || async {
            seen.set(read_accounts(client, expected).await.ok());
            seen.get().is_some()
        };
        ensure(poll_until_visible(visible).await, "funding_not_visible")?;
    }
    let [first, second] = seen.map(std::cell::Cell::into_inner);
    first
        .filter(|_| first == second)
        .ok_or("endpoints_disagree")
}

/// The refusal field of a `pay` child that ended without a success. The attempt
/// script repeats no attempt that ends with `payment_sent`.
pub(crate) fn failed_field(name: &str) -> &'static str {
    let may_have_left = ReceiptStore::open(name)
        .and_then(|store| store.all())
        .map_or(true, |receipts| {
            receipts.iter().any(|receipt| receipt.submitted)
        });
    if may_have_left {
        "payment_sent"
    } else {
        "payment"
    }
}

fn operation(
    store: &PersistedWindowStore,
    profile: &Profile,
    business_id: &str,
) -> Result<OperationView, &'static str> {
    let business_id = BusinessId::parse(business_id).map_err(|_| "business_id_invalid")?;
    OperationStatus::new(store, profile)
        .view(&business_id)
        .map_err(|_| "window_unread")?
        .ok_or("operation_missing")
}

/// The approval record of the expected operation, which made `attempts` attempts.
fn operation_approval(
    name: &str,
    profile: &Profile,
    expected: &ExpectedPayment<'_>,
    attempts: u32,
) -> Result<WireApproval, &'static str> {
    let store = PersistedWindowStore::for_profile(name);
    let operation = operation(&store, profile, expected.business_id)?;
    ensure(operation.attempts == attempts, "attempts_mismatch")?;
    ApprovalStatus::new(&store, profile)
        .find_by_operation(operation.operation_id)
        .map_err(|_| "window_unread")?
        .map(|view| view.record)
        .ok_or("approval_missing")
}

/// The approval record of a payment that was refused before any signature.
pub(crate) fn parked_payment(
    name: &str,
    profile: &Profile,
    expected: &ExpectedPayment<'_>,
) -> Result<WireApproval, &'static str> {
    let approval = operation_approval(name, profile, expected, 0)?;
    ensure(
        approval.state == ApprovalState::Pending && approval.consent.is_none(),
        "approval_not_waiting",
    )?;
    let receipts = ReceiptStore::open(name)
        .and_then(|store| store.all())
        .map_err(|_| "receipts_unread")?;
    ensure(receipts.is_empty(), "receipt_without_consent")?;
    Ok(approval)
}

fn only_receipt(name: &str) -> Result<SubmissionReceipt, &'static str> {
    ReceiptStore::open(name)
        .and_then(|store| store.all())
        .map_err(|_| "receipts_unread")?
        .try_into()
        .map(|[receipt]: [SubmissionReceipt; 1]| receipt)
        .map_err(|_| "receipt_count_invalid")
}

/// Checks that the receipt, the approval `nonce`, the window, the audit log,
/// the two `endpoints` and the accounts agree on one signed and applied payment.
pub(crate) async fn prove_payment(
    name: &str,
    profile: &Profile,
    endpoints: [&StellarRpcClient; 2],
    expected: &ExpectedPayment<'_>,
    nonce: &str,
    before: Accounts,
) -> Result<(ProvenPayment, Accounts, u64), &'static str> {
    let approval = operation_approval(name, profile, expected, 1)?;
    ensure(approval.nonce == nonce, "approval_replaced")?;
    ensure(
        approval.state == ApprovalState::Consumed && approval.consent.is_some(),
        "approval_not_consumed",
    )?;

    let receipt = only_receipt(name)?;
    ensure(
        receipt.approval_nonce.as_deref() == Some(nonce)
            && receipt.status == ReceiptStatus::Pending
            && receipt.submitted
            && receipt.source == expected.source
            && receipt.sequence == before.source_sequence + 1,
        "receipt_mismatch",
    )?;
    let hash = stellar_agent_core::hex::decode_lower_hex32(&receipt.tx_hash)
        .map_err(|_| "receipt_hash_invalid")?;

    let window = PersistedWindowStore::for_profile(name);
    let holds = window
        .pending_reservations(profile)
        .map_err(|_| "window_unread")?;
    let [hold] = holds.as_slice() else {
        return Err("reservation_count_invalid");
    };
    ensure(
        hold.id == receipt.envelope_hash
            && hold.tx_hash == receipt.tx_hash
            && hold.source == receipt.source
            && hold.sequence == receipt.sequence
            && hold.max_time == receipt.max_time,
        "reservation_mismatch",
    )?;

    audited_once(name, profile, expected, nonce, &receipt.envelope_hash)?;

    let reserved = OperationStatus::new(&window, profile)
        .native_reserved_stroops(None)
        .map_err(|_| "window_unread")?;
    let mut balances = [before; 2];
    let mut ledgers = [0; 2];
    for ((client, ledger), balance) in endpoints.into_iter().zip(&mut ledgers).zip(&mut balances) {
        let record = reported(client, &stellar_xdr::Hash(hash)).await?;
        let envelope = record.raw().envelope_xdr.as_deref().unwrap_or_default();
        ensure(
            record.status() == "SUCCESS" && record.tx_hash() == Some(receipt.tx_hash.as_str()),
            "chain_transaction_mismatch",
        )?;
        verify_envelope(envelope, &receipt.envelope_hash, hold.max_time)?;
        let summary = classic_summary(envelope, ClassicTransactionKind::Payment)
            .map_err(|_| "chain_terms_mismatch")?;
        ensure(
            summary.source == expected.source
                && summary.seq_num == receipt.sequence
                && summary.operation
                    == (ClassicOperation::Payment {
                        destination: expected.destination.to_owned(),
                        asset: "XLM".to_owned(),
                        amount_stroops: expected.amount_stroops,
                    }),
            "chain_terms_mismatch",
        )?;
        ensure(
            reserved == i128::from(expected.amount_stroops) + i128::from(summary.fee_stroops),
            "reserved_amount_mismatch",
        )?;
        *ledger = record
            .ledger()
            .filter(|ledger| *ledger > 0)
            .ok_or("chain_transaction_mismatch")?;
        // The ledger charges its own fee, which the envelope's fee only bounds.
        let fee_charged = record
            .result_for_test()
            .ok()
            .flatten()
            .ok_or("chain_fee_unread")?
            .fee_charged;
        ensure(
            (0..=i64::from(summary.fee_stroops)).contains(&fee_charged),
            "chain_fee_invalid",
        )?;
        let after = tokio::time::timeout(REPORT_DEADLINE, read_accounts(client, expected))
            .await
            .map_err(|_| "accounts_timeout")??;
        *balance = after;
        ensure(
            after.source_sequence == receipt.sequence,
            "sequence_mismatch",
        )?;
        ensure(
            after.source_stroops == before.source_stroops - expected.amount_stroops - fee_charged,
            "source_balance_mismatch",
        )?;
        ensure(
            after.destination_stroops == before.destination_stroops + expected.amount_stroops,
            "destination_balance_mismatch",
        )?;
    }
    ensure(
        ledgers[0] == ledgers[1] && balances[0] == balances[1],
        "endpoints_disagree",
    )?;
    Ok((
        ProvenPayment {
            tx_hash: receipt.tx_hash,
            ledger: ledgers[0],
        },
        balances[0],
        hold.max_time,
    ))
}

pub(crate) fn verify_envelope(
    envelope: &str,
    hash: &str,
    max_time: u64,
) -> Result<(), &'static str> {
    ensure(
        envelope_hash_hex(envelope) == hash
            && stellar_agent_network::operation_entry::envelope_max_time(envelope).ok()
                == Some(max_time),
        "chain_transaction_mismatch",
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SettledPayment {
    receipt: SubmissionReceipt,
    anchor: TipAnchor,
    window: Vec<u8>,
    inbox: Vec<u8>,
}

/// Settlement closes the single hold. Both retries must preserve this receipt
/// and the authenticated audit tip, including non-payment rows.
pub(crate) fn settled_payment(
    name: &str,
    profile: &Profile,
    business_id: &str,
    proven: &ProvenPayment,
) -> Result<SettledPayment, &'static str> {
    let store = PersistedWindowStore::for_profile(name);
    let operation = operation(&store, profile, business_id)?;
    let hash = stellar_agent_core::hex::decode_lower_hex32(&proven.tx_hash)
        .map_err(|_| "receipt_hash_invalid")?;
    ensure(
        operation.attempts == 1
            && operation.state == OperationState::Succeeded
            && operation.result.is_some_and(|result| {
                result.tx_hash == Some(hash) && result.ledger == Some(proven.ledger)
            })
            && store
                .pending_reservations(profile)
                .map_err(|_| "window_unread")?
                .is_empty(),
        "operation_unsettled",
    )?;
    let receipt = only_receipt(name)?;
    ensure(
        receipt.tx_hash == proven.tx_hash
            && receipt.status == ReceiptStatus::Success
            && receipt.ledger == Some(proven.ledger),
        "receipt_unsettled",
    )?;
    let mut transitions = 0;
    let anchor = verified_audit(name, profile, |entry| {
        if let EventKind::OperationTransition {
            operation_id,
            step,
            attempt_index,
            from_state,
            ..
        } = entry.event_kind
            && step == "succeeded"
            && operation_id == operation.operation_id.to_hex()
        {
            ensure(
                attempt_index == Some(1) && from_state.as_deref() == Some("sent_outcome_unknown"),
                "transition_mismatch",
            )?;
            transitions += 1;
        }
        Ok(())
    })?;
    ensure(transitions == 1, "transition_count_invalid")?;
    let inbox = stellar_agent_core::profile::schema::default_approval_dir()
        .map_err(|_| "inbox_unread")?
        .join(format!("{name}.toml"));
    Ok(SettledPayment {
        receipt,
        anchor,
        window: std::fs::read(store.path()).map_err(|_| "window_unread")?,
        inbox: std::fs::read(inbox).map_err(|_| "inbox_unread")?,
    })
}

// A writer would repair a lagging anchor before the proof could detect it.
fn verified_audit(
    name: &str,
    profile: &Profile,
    mut visit: impl FnMut(AuditEntry) -> Result<(), &'static str>,
) -> Result<TipAnchor, &'static str> {
    let (key, anchors) =
        stellar_agent_network::keyring::keyed_audit_access(profile, name, BindingCheck::CheckOnly)
            .map_err(|_| "audit_unverified")?
            .into_parts();
    let anchor = anchors
        .load_anchor()
        .map_err(|_| "audit_unverified")?
        .ok_or("anchor_missing")?;
    let log = verify_log(&profile.audit_log_path, Some(&key)).map_err(|_| "audit_unverified")?;
    ensure(log.entry_tags_verified, "audit_unverified")?;
    let tip = log.active_tip.ok_or("audit_unverified")?;
    ensure(
        anchor.matches_tip(tip.entry_count, &tip.tip_hash, tip.end_offset),
        "anchor_mismatch",
    )?;
    for file in log.per_file {
        let text = std::fs::read_to_string(file.path).map_err(|_| "audit_unread")?;
        for line in text.lines() {
            visit(serde_json::from_str(line).map_err(|_| "audit_unread")?)?;
        }
    }
    Ok(anchor)
}

/// One pending value row and no failed one, in a log its key verifies.
fn audited_once(
    name: &str,
    profile: &Profile,
    expected: &ExpectedPayment<'_>,
    nonce: &str,
    envelope_hash: &str,
) -> Result<(), &'static str> {
    let mut pending = 0;
    verified_audit(name, profile, |row| {
        match row.event_kind {
            EventKind::ValueActionPending {
                witness,
                legs,
                approval_nonce,
                ..
            } => {
                pending += 1;
                let [leg] = legs.as_slice() else {
                    return Err("audit_row_mismatch");
                };
                ensure(
                    row.envelope_hash.as_deref() == Some(envelope_hash)
                        && approval_nonce.as_deref() == Some(nonce)
                        && row.tool == "stellar_pay"
                        && row.policy_decision == PolicyDecision::RequireApproval
                        && witness.is_some()
                        && row.chain_id.as_deref() == Some(profile.chain_id.caip2_str())
                        && leg.amount == Some(i128::from(expected.amount_stroops))
                        && leg.asset.as_deref() == Some("native")
                        && leg.destination_sha256.as_deref()
                            == Some(
                                stellar_agent_core::hex::encode(&Sha256::digest(
                                    expected.destination.as_bytes(),
                                ))
                                .as_str(),
                            ),
                    "audit_row_mismatch",
                )?;
            }
            EventKind::ValueActionFailed { .. } | EventKind::ValueActionSubmitted { .. } => {
                return Err("audit_row_failed");
            }
            _ => {}
        }
        Ok(())
    })?;
    ensure(pending == 1, "audit_row_count_invalid")
}

/// The endpoint's answer once it knows the transaction.
async fn reported(
    client: &StellarRpcClient,
    hash: &stellar_xdr::Hash,
) -> Result<stellar_agent_network::TransactionRecord, &'static str> {
    let deadline = tokio::time::Instant::now() + REPORT_DEADLINE;
    loop {
        if let Ok(record) = tokio::time::timeout_at(deadline, client.get_transaction_raw(hash))
            .await
            .map_err(|_| "chain_unreported")?
            && record.status() != "NOT_FOUND"
        {
            return Ok(record);
        }
        ensure(tokio::time::Instant::now() < deadline, "chain_unreported")?;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
