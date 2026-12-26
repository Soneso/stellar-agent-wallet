//! Classic CLI entry points and rendering of a retained operation.

use crate::common::render::{exit_code_after_output, write_envelope};
use std::io::Write;
use stellar_agent_core::{
    envelope::{Envelope, OutputFormat},
    profile::receipt::PaymentDestinations,
};
pub(crate) use stellar_agent_network::operation_entry::{
    entry_business_id, preparation::approval_step,
};
use stellar_agent_network::{
    operation_entry,
    policy_state::{OperationState, OperationView},
};

/// The exit code of a verb whose first run ends with an unknown outcome:
/// every refusal of a mainnet pipeline, the unknown-outcome submission
/// errors among them, exits with it.
const UNKNOWN_OUTCOME_EXIT: i32 = 1;

/// The exit code of a run that answers with `view`: `0` for a succeeded
/// operation, the verb's unknown-outcome code while the outcome is open,
/// and `1` otherwise.
#[must_use]
pub(super) fn replay_exit_code(view: &OperationView) -> i32 {
    match view.state {
        OperationState::Succeeded => 0,
        OperationState::Sending | OperationState::SentOutcomeUnknown => UNKNOWN_OUTCOME_EXIT,
        _ => 1,
    }
}

/// The one-line form of a replayed operation.
#[must_use]
fn replay_line(view: &OperationView) -> String {
    let mut line = format!(
        "Operation replayed: business_id {}  state {}",
        view.business_id.as_ref().map_or("none", |id| id.as_str()),
        view.state.wire_name()
    );
    if let Some(result) = view.result.as_ref() {
        if let Some(hash) = result.tx_hash {
            line.push_str("  tx_hash ");
            line.push_str(&stellar_agent_network::submit::redact_tx_hash(
                &stellar_agent_core::hex::encode(&hash),
            ));
        }
        if let Some(ledger) = result.ledger {
            line.push_str(&format!("  ledger {ledger}"));
        }
        if let Some(code) = result.error_code.as_deref() {
            line.push_str("  error_code ");
            line.push_str(&crate::common::render::sanitize_for_table(code));
        }
    }
    match &view.destinations {
        PaymentDestinations::None => {}
        PaymentDestinations::Single(destination) => {
            line.push_str("  destination ");
            line.push_str(&crate::common::render::sanitize_for_table(destination));
        }
        PaymentDestinations::PerOperation(entries) => {
            for entry in entries {
                line.push_str(&format!("  destination[{}] ", entry.operation));
                line.push_str(&crate::common::render::sanitize_for_table(
                    &entry.destination,
                ));
            }
        }
    }
    line.push_str("  next ");
    line.push_str(operation_entry::replay_next(view));
    line
}

/// Prints the stored state of a replayed operation to stdout as
/// [`write_replay`] writes it, and returns the run's exit code.
#[must_use]
pub(crate) fn print_replay(view: &OperationView, format: OutputFormat) -> i32 {
    #[cfg(all(test, feature = "mainnet-write"))]
    if matches!(format, OutputFormat::Table) {
        PRINTED.with(|printed| printed.borrow_mut().push(replay_line(view)));
    }
    write_replay(&mut std::io::stdout().lock(), format, view)
}

#[cfg(all(test, feature = "mainnet-write"))]
thread_local! {
    /// Every table line [`print_replay`] printed on this thread, oldest first.
    static PRINTED: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Drains and returns the table lines [`print_replay`] printed on the calling
/// thread, oldest first, so a test reads them without capturing stdout.
#[cfg(all(test, feature = "mainnet-write"))]
pub(crate) fn take_printed_replays_for_test() -> Vec<String> {
    PRINTED.with(|printed| printed.borrow_mut().drain(..).collect())
}

/// Writes the stored state of a replayed operation to `out` per `format` and
/// returns the run's exit code, or `1` when the output fails.
#[must_use]
pub(crate) fn write_replay(out: &mut dyn Write, format: OutputFormat, view: &OperationView) -> i32 {
    let code = replay_exit_code(view);
    match format {
        OutputFormat::Table => exit_code_after_output(
            writeln!(out, "{}", replay_line(view)).and_then(|()| out.flush()),
            code,
        ),
        _ => write_envelope(out, &Envelope::ok(operation_entry::replay_json(view)), code),
    }
}

/// A business id no other run of the test process names.
#[cfg(all(test, feature = "mainnet-write"))]
pub(crate) fn fresh_business_id() -> String {
    format!("test-{}", uuid::Uuid::new_v4())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]

    use super::*;
    use stellar_agent_core::profile::receipt::OperationDestination;
    use stellar_agent_network::policy_state::{BusinessId, OperationKind};
    use stellar_agent_network::policy_state::{OperationId, OperationResult, SlotKind};

    const G: &str = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI";
    const M_MAX: &str = "MADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP77777777777754MA";

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn canonical_staging_keeps_the_winning_handle() {
        use stellar_agent_core::approval::{IntentAsset, IntentPayload, MemoFact};
        use stellar_agent_network::{
            fees::ClassicFeeChoice,
            operation_entry::{
                IdentityFacts, IntentBaseFacts, Preparation,
                preparation::{
                    BoundEnvelope, ClassicStart, bind_envelope, classic_start, operation_step,
                },
            },
            policy_state::OperationTool,
            policy_view::ProtectedVerdict,
        };
        let (fixture, context, envelope) =
            crate::common::protected_confirm::tests::confirmation_fixture("canonical-staging");
        let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &envelope,
            "stellar_pay_commit",
        )
        .unwrap();
        let source = args["source"].as_str().unwrap().to_owned();
        let policy = fixture.current_policy();
        let payload = IntentPayload::Pay {
            destination: args["destination"].as_str().unwrap().into(),
            asset: IntentAsset::Native,
            amount_stroops: 17,
        };
        let intent = operation_entry::classic_intent(
            IntentBaseFacts::new(
                context.profile(),
                &source,
                &policy,
                ClassicFeeChoice::Explicit(500),
                MemoFact::None,
            ),
            payload.clone(),
        )
        .unwrap();
        let start = |id: &BusinessId, facts: IdentityFacts| {
            classic_start(
                &context,
                &policy,
                id.clone(),
                &source,
                ClassicFeeChoice::Explicit(500),
                &stellar_xdr::Memo::None,
                facts,
            )
            .unwrap()
        };
        let bind = |operation, tool, kind, candidate: &str, payload| {
            bind_envelope(
                &context,
                &policy,
                operation,
                tool,
                kind,
                candidate,
                payload,
                ProtectedVerdict::Allow,
            )
            .unwrap()
        };
        let id = BusinessId::parse("winning-handle").unwrap();
        let ClassicStart::Proceed(first) = start(&id, IdentityFacts::Intent(payload.clone()))
        else {
            unreachable!()
        };
        let ClassicStart::Proceed(stale) = start(&id, IdentityFacts::Intent(payload.clone()))
        else {
            unreachable!()
        };
        let BoundEnvelope::Sign(winner) = bind(
            first,
            OperationTool::CliPay,
            OperationKind::Pay,
            &envelope,
            payload.clone(),
        ) else {
            unreachable!()
        };
        assert_eq!(
            winner.intent().kind(),
            SlotKind::Canonical,
            "CLI stages Canonical explicitly"
        );
        let other = operation_entry::intent_envelope(
            &intent,
            context.network_passphrase(),
            7,
            100,
            stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000 + 120,
        )
        .unwrap();
        let BoundEnvelope::Sign(raced) = bind(
            stale,
            OperationTool::CliPay,
            OperationKind::Pay,
            &other,
            payload.clone(),
        ) else {
            unreachable!()
        };
        assert_eq!(
            raced.id(),
            winner.id(),
            "CLI concurrent open returns winning handle"
        );
        assert_eq!(
            raced.envelope_xdr(),
            Some(envelope.as_str()),
            "CLI concurrent open retains original envelope"
        );
        let ClassicStart::Proceed(resumed) = start(&id, IdentityFacts::Intent(payload.clone()))
        else {
            unreachable!()
        };
        let BoundEnvelope::Sign(resumed) = bind(
            resumed,
            OperationTool::CliPay,
            OperationKind::Pay,
            &other,
            payload.clone(),
        ) else {
            unreachable!()
        };
        assert_eq!(
            resumed.id(),
            winner.id(),
            "CLI resume returns winning handle"
        );
        assert_eq!(
            resumed.intent(),
            winner.intent(),
            "CLI resume retains full intent"
        );
        let legacy_id = BusinessId::parse("legacy-binding").unwrap();
        operation_step(&context, |recorder| {
            Preparation::Envelope(*intent.digest().as_bytes()).open(
                recorder,
                legacy_id.clone(),
                OperationTool::CliPay,
                OperationKind::Pay,
                &envelope,
            )
        })
        .unwrap();
        let ClassicStart::Proceed(legacy) = start(&legacy_id, IdentityFacts::Intent(payload))
        else {
            unreachable!()
        };
        assert_eq!(legacy.stored_envelope(), Some(envelope.as_str()));
        let BoundEnvelope::Sign(legacy) = bind(
            legacy,
            OperationTool::CliPay,
            OperationKind::Pay,
            &other,
            IntentPayload::Pay {
                destination: args["destination"].as_str().unwrap().into(),
                asset: IntentAsset::Native,
                amount_stroops: 17,
            },
        ) else {
            unreachable!()
        };
        assert_eq!(
            legacy.intent().kind(),
            SlotKind::Envelope,
            "CLI legacy preparation stays Envelope"
        );
        let claim_payload = IntentPayload::Claim {
            balance_id: format!("00000000{}", "09".repeat(32)),
            claimant: source.clone(),
            asset: IntentAsset::Native,
            amount_stroops: 17,
        };
        let claim = operation_entry::classic_intent(
            IntentBaseFacts::new(
                context.profile(),
                &source,
                &policy,
                ClassicFeeChoice::Explicit(500),
                MemoFact::None,
            ),
            claim_payload.clone(),
        )
        .unwrap();
        let claim_facts = || IdentityFacts::Claim {
            balance_id: format!("00000000{}", "09".repeat(32)),
            claimant: source.clone(),
        };
        let id = BusinessId::parse("retained-claim").unwrap();
        let ClassicStart::Proceed(operation) = start(&id, claim_facts()) else {
            unreachable!()
        };
        let xdr = operation_entry::intent_envelope(
            &claim,
            context.network_passphrase(),
            9,
            100,
            stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000 + 120,
        )
        .unwrap();
        bind(
            operation,
            OperationTool::CliClaim,
            OperationKind::Claim,
            &xdr,
            claim_payload.clone(),
        );
        let ClassicStart::Proceed(partial) = start(&id, claim_facts()) else {
            unreachable!()
        };
        let BoundEnvelope::Sign(handle) = bind(
            partial,
            OperationTool::CliClaim,
            OperationKind::Claim,
            &xdr,
            claim_payload,
        ) else {
            unreachable!()
        };
        assert_eq!(
            handle.intent().intent_digest(),
            *claim.digest().as_bytes(),
            "CLI partial claim retains full digest without an RPC client"
        );
    }

    fn view(destinations: PaymentDestinations, compacted: bool) -> OperationView {
        OperationView {
            operation_id: OperationId::from_bytes([0x5a; 16]),
            business_id: Some(BusinessId::parse("order-7").unwrap()),
            provenance: stellar_agent_network::policy_state::OperationProvenance::for_requirements(
                stellar_agent_core::profile::ProtectionRequirements::derive(
                    stellar_agent_core::profile::caip2::Caip2::Mainnet,
                    None,
                )
                .unwrap(),
            ),
            state: OperationState::SentOutcomeUnknown,
            tool: None,
            kind: Some(OperationKind::Pay),
            slot_kind: SlotKind::Envelope,
            intent_digest: [1; 32],
            attempts: 1,
            result: Some(OperationResult::default()),
            created_at_ms: None,
            closed_at_ms: None,
            waiting_expires_at_ms: None,
            execution_expires_at_ms: None,
            compacted,
            history_incomplete: false,
            destinations,
        }
    }

    fn written(format: OutputFormat, view: &OperationView) -> String {
        let mut out = Vec::new();
        let _ = write_replay(&mut out, format, view);
        String::from_utf8(out).unwrap()
    }

    fn json_data(view: &OperationView) -> serde_json::Value {
        let parsed: serde_json::Value =
            serde_json::from_str(&written(OutputFormat::Json, view)).unwrap();
        parsed["data"].clone()
    }

    /// The view of a succeeded operation, whose replay exits `0`.
    fn succeeded() -> OperationView {
        OperationView {
            state: OperationState::Succeeded,
            ..view(PaymentDestinations::None, false)
        }
    }

    /// A replay whose output is written but cannot be flushed exits `1` in
    /// both formats.
    #[test]
    fn a_replay_that_cannot_be_flushed_exits_one() {
        use crate::common::render::FailingWriter;
        for format in [OutputFormat::Json, OutputFormat::Table] {
            assert_eq!(write_replay(&mut Vec::new(), format, &succeeded()), 0);
            let code = write_replay(&mut FailingWriter::Flush, format, &succeeded());
            assert_eq!(code, 1, "{format:?}");
        }
    }

    /// A replay printed to a closed stdout exits `1` in both formats. The test
    /// runs itself in a child, and closes the child's stdout once the child's
    /// test harness has printed its header there.
    #[test]
    fn a_replay_printed_to_a_closed_stdout_exits_one() {
        use crate::common::test_support::{CHILD, child_command};
        use std::io::BufRead as _;
        const NAME: &str =
            "common::business_entry::tests::a_replay_printed_to_a_closed_stdout_exits_one";
        if std::env::var(CHILD).as_deref() == Ok(NAME) {
            while writeln!(std::io::stdout()).is_ok() {}
            for format in [OutputFormat::Json, OutputFormat::Table] {
                assert_eq!(print_replay(&succeeded(), format), 1, "{format:?}");
            }
            // The harness cannot report on the closed stdout.
            std::process::exit(0);
        }
        let mut child = child_command(NAME, &[])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        assert!(stdout.lines().any(|line| line.unwrap() == "running 1 test"));
        let child = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(child.status.success(), "{stderr}");
    }

    /// A pay replay carries the complete destination on the JSON and table
    /// outputs, a differing list as `destinations` and one indexed table
    /// entry per operation, and a tombstone carries neither.
    #[test]
    fn a_pay_replay_carries_its_destination() {
        let single = view(PaymentDestinations::Single(M_MAX.to_owned()), false);
        let data = json_data(&single);
        assert_eq!(data["destination"], M_MAX, "{data}");
        assert!(data.get("destinations").is_none(), "{data}");
        assert_eq!(
            written(OutputFormat::Table, &single),
            format!(
                "Operation replayed: business_id order-7  state sent_outcome_unknown  \
                 destination {M_MAX}  next wait\n"
            )
        );

        let listed = view(
            PaymentDestinations::PerOperation(vec![
                OperationDestination {
                    operation: 0,
                    destination: G.to_owned(),
                },
                OperationDestination {
                    operation: 2,
                    destination: M_MAX.to_owned(),
                },
            ]),
            false,
        );
        let data = json_data(&listed);
        assert_eq!(
            data["destinations"],
            serde_json::json!([
                { "operation": 0, "destination": G },
                { "operation": 2, "destination": M_MAX },
            ]),
            "{data}"
        );
        assert!(data.get("destination").is_none(), "{data}");
        assert_eq!(
            written(OutputFormat::Table, &listed),
            format!(
                "Operation replayed: business_id order-7  state sent_outcome_unknown  \
                 destination[0] {G}  destination[2] {M_MAX}  next wait\n"
            )
        );

        let tombstone = view(PaymentDestinations::None, true);
        let data = json_data(&tombstone);
        assert!(data.get("destination").is_none(), "{data}");
        assert!(data.get("destinations").is_none(), "{data}");
        assert_eq!(
            written(OutputFormat::Table, &tombstone),
            "Operation replayed: business_id order-7  state sent_outcome_unknown  next none\n"
        );
    }

    /// A stored destination with control and multibyte text renders through
    /// the table sanitizer.
    #[test]
    fn a_pay_replay_carries_its_destination_escaped() {
        let hostile = view(
            PaymentDestinations::Single("M\u{1b}[31mé\u{7}".to_owned()),
            false,
        );
        let line = written(OutputFormat::Table, &hostile);
        assert!(!line.contains('\u{1b}'), "{line:?}");
        assert!(!line.contains('\u{7}'), "{line:?}");
        assert_eq!(
            line,
            format!(
                "Operation replayed: business_id order-7  state sent_outcome_unknown  \
                 destination {}  next wait\n",
                crate::common::render::sanitize_for_table("M\u{1b}[31mé\u{7}")
            )
        );
    }

    /// CLI replay output renders retained business ids verbatim and absent
    /// ids distinctly as `none` in table output and `null` in JSON.
    #[test]
    fn retained_and_absent_ids_render_distinctly() {
        let retained = view(PaymentDestinations::None, false);
        assert_eq!(json_data(&retained)["business_id"], "order-7");
        assert_eq!(
            written(OutputFormat::Table, &retained),
            "Operation replayed: business_id order-7  state sent_outcome_unknown  next wait\n"
        );

        let mut absent = view(PaymentDestinations::None, false);
        absent.business_id = None;
        assert_eq!(json_data(&absent)["business_id"], serde_json::Value::Null);
        assert_eq!(
            written(OutputFormat::Table, &absent),
            "Operation replayed: business_id none  state sent_outcome_unknown  next wait\n"
        );
    }
}
