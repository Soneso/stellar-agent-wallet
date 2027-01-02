//! `approve revoke` and the revocations of the inbox, on the durable approval records.

use clap::Args;
use stellar_agent_approval_ui::decision::{RevocationAccess, RevocationFailure, RevocationView};
use stellar_agent_core::WalletError;
use stellar_agent_core::approval::{OperatorRowSinkSource, Surface};
use stellar_agent_core::audit_log::{AuditEntry, BindingCheck};
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::policy::state_lock::WindowStoreLock;
use stellar_agent_core::profile::{Profile, name::profile_name_for_approval};
use stellar_agent_network::policy_state::approvals::{
    ApprovalRecorder, ApprovalState, ApprovalStatus, ApprovalView, WireApproval,
    consent_evidence_outbox, delivery_enforced, release_ended_consent_evidence,
    sweep_ended_consent_evidence,
};
use stellar_agent_network::policy_state::operations::OperationAudit;
use stellar_agent_network::policy_state::{PersistedWindowStore, WindowStoreError};

use crate::common::consent::{
    OperatorRowOutcome, WriterHold, acquire_operator_row_sink, append_operator_row,
};
use crate::common::help;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::render::{escape_for_terminal, print_error, print_success};
use crate::common::resolve_profile_name;

#[derive(Debug, Args)]
pub(crate) struct RevokeArgs {
    #[arg(long, value_name = "APPROVAL_ID", allow_hyphen_values = true, help = help::APPROVAL_ID)]
    pub(crate) id: String,
    #[arg(long, value_name = "NAME", help = help::PROFILE)]
    pub(crate) profile: Option<String>,
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    pub(crate) output: OutputFormat,
}

fn project(view: &ApprovalView) -> RevocationView {
    let record = &view.record;
    RevocationView {
        business_id: view.business_id.as_ref().map(|id| id.as_str().to_owned()),
        state: match record.state {
            ApprovalState::Revoked => "revoked",
            _ if view.expired => "expired",
            ApprovalState::Consumed => "consumed",
            ApprovalState::Pending => "pending",
        }
        .to_owned(),
        expired: view.expired,
        waiting_expires_at_ms: record.waiting_expires_at_ms,
        execution_expires_at_ms: record.consent.as_ref().map(|c| c.execution_expires_at_ms),
        consent_at_ms: record.consent.as_ref().map(|c| c.consent_at_ms),
        revoked_at_ms: record.revoked_at_ms,
        closed_at_ms: record.closed_at_ms,
        audit_row: None,
    }
}

fn failure(code: &str, message: &str) -> RevocationFailure {
    RevocationFailure {
        code: code.to_owned(),
        message: message.to_owned(),
    }
}

fn store_failure(error: &WindowStoreError) -> RevocationFailure {
    failure(
        error.submission_code(),
        "The durable approval request cannot complete.",
    )
}

/// The answer for a committed revocation whose row neither the log nor the outbox takes.
fn unrecorded_failure(error: &WalletError) -> RevocationFailure {
    failure(
        error.code(),
        &format!(
            "The approval record is revoked, but its audit row cannot be appended: {}. \
             Retrying does not repair the audit row.",
            error.message()
        ),
    )
}

trait RevocationCalls {
    fn lookup(&mut self, nonce: &str) -> Result<ApprovalView, RevocationFailure>;
    fn revoke(&mut self, id: [u8; 32]) -> Result<ApprovalView, RevocationFailure>;
    fn append(&mut self, entry: AuditEntry) -> Result<OperatorRowOutcome, WalletError>;
    /// Releases the consent evidence of a record whose revocation is committed.
    fn release(&mut self, record: &WireApproval) -> Result<(), WalletError>;
}

/// Whether a record that was live when the inbox admitted the request has only expired since.
///
/// An expiry closes a record at its waiting expiry. Any other closing time comes from its
/// operation, so the inbox must refuse.
fn expired_while_admitted(record: &WireApproval) -> bool {
    record.consent.is_none()
        && record
            .closed_at_ms
            .is_none_or(|at| at == record.waiting_expires_at_ms)
}

/// Revokes the record that `nonce` names, then appends its audit row, then releases its evidence.
///
/// The revocation comes first because it only takes authority away, so a process that holds the
/// audit log cannot stop it. A failed append leaves the record revoked without a row, and a second
/// run adds none.
///
/// # Errors
///
/// The lookup and store refusals, `approval.denied` for a record that the inbox cannot revoke, and
/// the code of a refused append. The message of the last one says that the record is revoked.
fn revoke_with(
    calls: &mut impl RevocationCalls,
    nonce: &str,
    origin: Surface,
    attribution: Option<&str>,
) -> Result<RevocationView, RevocationFailure> {
    let before = calls.lookup(nonce)?;
    let view = project(&before);
    // A pending record is revoked at any time, because a receipt verified before its expiry could
    // still commit consent. A consumed one is revoked while its window is open, so that every later
    // mint under it refuses. Otherwise there is nothing left to stop and nothing is written.
    if before.record.state == ApprovalState::Revoked
        || (before.record.state != ApprovalState::Pending && before.expired)
    {
        return Ok(view);
    }
    // The inbox may revoke only a live record without consent. One that expired after the inbox
    // admitted the request still counts.
    if origin != Surface::Cli
        && !view.permits_inbox_revocation()
        && !expired_while_admitted(&before.record)
    {
        return Err(failure(
            "approval.denied",
            "The inbox cannot revoke this approval.",
        ));
    }
    let after = calls.revoke(before.record.id)?;
    let mut view = project(&after);
    if after.record.state == ApprovalState::Revoked {
        // The kind comes from the authenticated record, not from the inbox entry.
        let outcome = calls
            .append(AuditEntry::new_approval_revoked(
                before.record.kind.kind_name(),
                nonce,
                origin,
                attribution,
                uuid::Uuid::new_v4().to_string(),
            ))
            .map_err(|error| unrecorded_failure(&error))?;
        if outcome == OperatorRowOutcome::Queued {
            view.audit_row = Some(outcome.label());
        }
        // The committed revocation stands even when its evidence stays.
        if let Err(error) = calls.release(&after.record) {
            tracing::warn!(
                code = error.code(),
                "approval revocation: evidence release failed; a later sweep retries it"
            );
        }
    }
    Ok(view)
}

/// A revocation moves no operation, so an operation row here would be a defect.
struct NoOperationRows;
impl OperationAudit for NoOperationRows {
    fn append(&mut self, _: AuditEntry) -> Result<(), String> {
        Err("Revocation cannot append an operation row.".to_owned())
    }
}

pub(super) struct DurableRevocations {
    store: PersistedWindowStore,
    profile: Profile,
    /// The sink of one inbox decision, or `None` in `approve revoke`.
    row_sink: Option<OperatorRowSinkSource>,
    name: String,
}

impl DurableRevocations {
    pub(super) fn new(name: &str, profile: &Profile, row_sink: OperatorRowSinkSource) -> Self {
        Self {
            store: PersistedWindowStore::for_profile(name),
            profile: profile.clone(),
            row_sink: Some(row_sink),
            name: name.to_owned(),
        }
    }
}

impl RevocationCalls for &DurableRevocations {
    fn lookup(&mut self, nonce: &str) -> Result<ApprovalView, RevocationFailure> {
        ApprovalStatus::new(&self.store, &self.profile)
            .find_by_nonce(nonce)
            .map_err(|error| store_failure(&error))?
            .ok_or_else(|| {
                failure(
                    "approval.not_found",
                    "No durable approval has that approval ID.",
                )
            })
    }

    fn revoke(&mut self, id: [u8; 32]) -> Result<ApprovalView, RevocationFailure> {
        ApprovalRecorder::new(
            &self.store,
            &self.profile,
            &mut NoOperationRows,
            uuid::Uuid::new_v4().to_string(),
        )
        .revoke(id)
        .map_err(|error| store_failure(&error))
    }

    fn append(&mut self, entry: AuditEntry) -> Result<OperatorRowOutcome, WalletError> {
        let sink = match &self.row_sink {
            Some(row_sink) => row_sink()?,
            None => acquire_operator_row_sink(&self.profile, &self.name, WriterHold::Process)?,
        };
        append_operator_row(&sink, &self.name, entry)
    }

    /// Also sweeps the evidence of every other ended record.
    fn release(&mut self, record: &WireApproval) -> Result<(), WalletError> {
        let name = profile_name_for_approval(&self.profile);
        if !delivery_enforced(&name, record.kind) {
            return Ok(());
        }
        let outbox = consent_evidence_outbox(&self.profile, &name, BindingCheck::Enforce)?;
        release_ended_consent_evidence(&self.store, &self.profile, &outbox, record.id)?;
        sweep_ended_consent_evidence(&self.store, &self.profile, &outbox).map(|_| ())
    }
}

impl RevocationAccess for DurableRevocations {
    fn lookup(&self, nonce: &str) -> Result<RevocationView, RevocationFailure> {
        RevocationCalls::lookup(&mut &*self, nonce).map(|view| project(&view))
    }

    fn revoke(
        &self,
        nonce: &str,
        origin: Surface,
        attribution: Option<&str>,
    ) -> Result<RevocationView, RevocationFailure> {
        revoke_with(&mut &*self, nonce, origin, attribution)
    }

    fn revoke_held(
        &self,
        nonce: &str,
        origin: Surface,
        attribution: Option<&str>,
        lock: &WindowStoreLock,
    ) -> Result<RevocationView, RevocationFailure> {
        revoke_with(
            &mut HeldRevocations { inner: self, lock },
            nonce,
            origin,
            attribution,
        )
    }
}

/// Revocation calls for a caller that already holds the policy-state lock. The write uses that
/// lock. Taking it again would block.
struct HeldRevocations<'a> {
    inner: &'a DurableRevocations,
    lock: &'a WindowStoreLock,
}

impl RevocationCalls for HeldRevocations<'_> {
    fn lookup(&mut self, nonce: &str) -> Result<ApprovalView, RevocationFailure> {
        RevocationCalls::lookup(&mut self.inner, nonce)
    }

    fn revoke(&mut self, id: [u8; 32]) -> Result<ApprovalView, RevocationFailure> {
        ApprovalRecorder::new(
            &self.inner.store,
            &self.inner.profile,
            &mut NoOperationRows,
            uuid::Uuid::new_v4().to_string(),
        )
        .revoke_held(self.lock, id)
        .map_err(|error| store_failure(&error))
    }

    fn append(&mut self, entry: AuditEntry) -> Result<OperatorRowOutcome, WalletError> {
        RevocationCalls::append(&mut self.inner, entry)
    }

    /// Leaves the evidence for a later sweep, because the caller still holds the window lock.
    fn release(&mut self, _: &WireApproval) -> Result<(), WalletError> {
        Ok(())
    }
}

fn render_view(view: &RevocationView) -> String {
    let optional = |value: Option<u64>| value.map_or_else(|| "none".to_owned(), |n| n.to_string());
    let mut fields = vec![
        ("state", view.state.clone()),
        ("expired", view.expired.to_string()),
        (
            "waiting_expires_at_ms",
            view.waiting_expires_at_ms.to_string(),
        ),
        (
            "execution_expires_at_ms",
            optional(view.execution_expires_at_ms),
        ),
        ("consent_at_ms", optional(view.consent_at_ms)),
        ("revoked_at_ms", optional(view.revoked_at_ms)),
        ("closed_at_ms", optional(view.closed_at_ms)),
    ];
    if let Some(audit_row) = view.audit_row {
        fields.push(("audit_row", audit_row.to_owned()));
    }
    fields
        .into_iter()
        .map(|(key, value)| format!("{key}: {}", escape_for_terminal(&value)))
        .collect::<Vec<_>>()
        .join("\n")
}

fn print_result(result: Result<RevocationView, RevocationFailure>, output: OutputFormat) -> i32 {
    match result {
        Ok(view) => print_success(&mut std::io::stdout(), view, output, |view| {
            Ok(render_view(view))
        }),
        Err(error) => {
            print_error(&Envelope::err_raw(error.code, error.message), output);
            1
        }
    }
}

/// Revokes a durable approval. Returns `0` for a view, also when nothing changed.
pub(crate) fn run(args: &RevokeArgs) -> i32 {
    let resolved = resolve_profile_name(args.profile.as_deref());
    let profile = match load_profile_reconciled(&resolved) {
        Ok(profile) => profile,
        Err(error) => {
            print_error(&profile_access_envelope(&error), args.output);
            return 1;
        }
    };
    if let Err(error) = stellar_agent_network::keyring::init_platform_keyring_store() {
        print_error(&Envelope::err(&error), args.output);
        return 1;
    }
    let access = DurableRevocations {
        store: PersistedWindowStore::for_profile(&resolved.name),
        profile,
        row_sink: None,
        name: resolved.name,
    };
    print_result(
        RevocationAccess::revoke(&access, &args.id, Surface::Cli, None),
        args.output,
    )
}

#[cfg(test)]
pub(super) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]

    use std::sync::{Arc, Mutex};

    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use clap::Parser;
    use serde_json::{Value, json};
    use stellar_agent_core::approval::{
        ApprovalContext, ConsentAudit, ConsentAuthorization, PendingApproval, PendingApprovalStore,
        attest_and_persist,
        protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture},
        subject::{SubjectKind, approval_subject_classic},
        witness::{ApprovalExpectation, ApprovedKind, verify_approval},
    };
    use stellar_agent_core::audit_log::AuditWriter;
    use stellar_agent_network::checked::{
        CheckedConsumer, CheckedPrecondition, digest::BindingFacts,
    };
    use stellar_agent_network::clock::{TestClockGuard, set_now_ms_for_test};
    use stellar_agent_network::policy_state::{
        approvals::{ConsentPayload, PendingApprovalFacts},
        ledger::{DomainBinding, MintAuthority, MintRequest},
        operations::{
            AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, IntentSlot,
            OpenOutcome, OpenRequest, OperationHandle, OperationKind, OperationLink,
            OperationRecorder, OperationTool,
        },
    };

    /// The fixture entry's kind name.
    const KIND: &str = "PaymentSimulated";

    /// The production adapter with a count of its calls.
    struct CountedRevocations {
        inner: DurableRevocations,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl RevocationAccess for CountedRevocations {
        fn lookup(&self, nonce: &str) -> Result<RevocationView, RevocationFailure> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            RevocationAccess::lookup(&self.inner, nonce)
        }
        fn revoke(
            &self,
            nonce: &str,
            origin: Surface,
            attribution: Option<&str>,
        ) -> Result<RevocationView, RevocationFailure> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            RevocationAccess::revoke(&self.inner, nonce, origin, attribution)
        }
    }

    #[derive(Default)]
    struct Rows(Vec<AuditEntry>);
    impl OperationAudit for Rows {
        fn append(&mut self, row: AuditEntry) -> Result<(), String> {
            self.0.push(row);
            Ok(())
        }
    }

    /// A mainnet profile with one pending durable record and its inbox entry,
    /// shared with the other `approve` command tests.
    pub(in crate::commands::approve) struct Fixture {
        pub(in crate::commands::approve) core: ProtectedConsentFixture,
        pub(in crate::commands::approve) store: PersistedWindowStore,
        pub(in crate::commands::approve) clock: TestClockGuard,
        pub(in crate::commands::approve) entry: PendingApproval,
        handle: OperationHandle,
        /// Serve through a writer over the keyed log, as a published consent
        /// needs; otherwise through the fixture's unkeyed writer.
        pub(in crate::commands::approve) keyed: bool,
        /// The kind of the fixture's entry and record.
        pub(in crate::commands::approve) kind: ApprovedKind,
        /// Keeps the unkeyed fixture's kind unenforced; a later enforcement
        /// guard of a published consent decides over it, and
        /// [`Self::enforce_listed`] drops it.
        unpublished:
            Option<stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard>,
    }
    impl Fixture {
        /// Drops the opt-out, so the compiled kind capabilities decide.
        pub(in crate::commands::approve) fn enforce_listed(&mut self) {
            self.unpublished = None;
        }
        pub(in crate::commands::approve) fn new() -> Self {
            Self::of(ApprovedKind::Payment)
        }
        /// A fixture whose entry and record are of `kind`.
        pub(in crate::commands::approve) fn of(kind: ApprovedKind) -> Self {
            Self::from_core_of(ProtectedConsentFixture::new("revocation"), kind)
        }
        pub(in crate::commands::approve) fn from_core(core: ProtectedConsentFixture) -> Self {
            Self::from_core_of(core, ApprovedKind::Payment)
        }
        pub(in crate::commands::approve) fn from_core_of(
            core: ProtectedConsentFixture,
            kind: ApprovedKind,
        ) -> Self {
            // An earlier test of this name can leave its writer cached, and the
            // registry refuses this fixture's log under it.
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(core.name());
            let unpublished =
                stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::new(
                    core.name(),
                    kind,
                );
            let entry = core.entry(kind, 300_000);
            let clock = set_now_ms_for_test(entry.created_at_unix_ms);
            let store = PersistedWindowStore::for_profile(core.name());
            let handle = open_record(&store, core.profile(), &entry, "revocation-order");
            PendingApprovalStore::open(core.store_path())
                .unwrap()
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            Self {
                core,
                store,
                clock,
                entry,
                handle,
                keyed: false,
                kind,
                unpublished: Some(unpublished),
            }
        }
    }

    /// Opens operation `business` and the pending durable record of `entry`
    /// in `store`.
    fn open_record(
        store: &PersistedWindowStore,
        profile: &Profile,
        entry: &PendingApproval,
        business: &str,
    ) -> OperationHandle {
        use stellar_agent_core::approval::ApprovalKind;
        let envelope = |tool, operation_kind, kind, envelope_xdr_b64: &String| {
            (
                tool,
                operation_kind,
                kind,
                approval_subject_classic(envelope_xdr_b64),
                IntentSlot::Envelope {
                    intent_digest: [1; 32],
                    unsigned_envelope_sha256: [1; 32],
                    max_time: 0,
                },
            )
        };
        let (tool, operation_kind, kind, subject, intent) = match &entry.kind {
            ApprovalKind::PaymentSimulated {
                envelope_xdr_b64, ..
            } => envelope(
                OperationTool::CliPay,
                OperationKind::Pay,
                ApprovedKind::Payment,
                envelope_xdr_b64,
            ),
            ApprovalKind::ClaimSimulated {
                envelope_xdr_b64, ..
            } => envelope(
                OperationTool::CliClaim,
                OperationKind::Claim,
                ApprovedKind::Claim,
                envelope_xdr_b64,
            ),
            ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64, ..
            } => envelope(
                OperationTool::CliTrustline,
                OperationKind::Trustline,
                ApprovedKind::Trustline,
                envelope_xdr_b64,
            ),
            ApprovalKind::X402Payment {
                intent_digest,
                payee,
                amount,
                asset,
                ..
            } => (
                OperationTool::X402CreatePayment,
                OperationKind::X402Payment,
                ApprovedKind::X402Payment,
                stellar_agent_core::approval::subject::approval_subject_x402(intent_digest),
                IntentSlot::X402 {
                    intent_digest: *intent_digest,
                    intent: stellar_agent_network::policy_state::X402Intent {
                        network: profile.chain_id.to_string(),
                        asset: asset.clone(),
                        payer: ProtectedConsentFixture::x402_payer(),
                        pay_to: payee.clone(),
                        amount: amount.clone(),
                        home_domain: None,
                    },
                },
            ),
            _ => panic!("a classic envelope or x402 entry"),
        };
        let x402 = kind == ApprovedKind::X402Payment;
        let intent_digest = intent.intent_digest();
        let mut rows = Rows::default();
        let opened = OperationRecorder::new(store, profile, &mut rows, "open")
            .open(&OpenRequest {
                business_id: Some(BusinessId::parse(business).unwrap()),
                tool,
                kind: operation_kind,
                intent,
                envelope_xdr: (!x402).then(|| "AAAA".to_owned()),
                prepared_decision: None,
                rule_ttl_ms: Some(300_000),
            })
            .unwrap();
        let OpenOutcome::New(handle) = opened else {
            panic!("new operation")
        };
        ApprovalRecorder::new(store, profile, &mut rows, "pending")
            .open_pending(
                handle.id(),
                &PendingApprovalFacts {
                    nonce: entry.approval_nonce.clone(),
                    kind,
                    subject_kind: SubjectKind::EnvelopeText,
                    subject,
                    intent_digest,
                    created_at_ms: entry.created_at_unix_ms,
                    waiting_expires_at_ms: entry.expires_at_unix_ms,
                    rule_ttl_ms: 300_000,
                },
                stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
            )
            .unwrap();
        handle
    }

    impl Fixture {
        pub(in crate::commands::approve) fn view(&self) -> ApprovalView {
            ApprovalStatus::new(&self.store, self.core.profile())
                .find_by_nonce(&self.entry.approval_nonce)
                .unwrap()
                .unwrap()
        }
        fn bytes(&self) -> Vec<u8> {
            std::fs::read(self.store.path()).unwrap()
        }
        fn unchanged_sections(&self) -> Value {
            let mut value: Value = serde_json::from_slice(&self.bytes()[32..]).unwrap();
            let object = value.as_object_mut().unwrap();
            object.remove("generation");
            object.remove("approvals");
            value
        }
        /// A writer over the fixture's log with its keyed, anchored access.
        pub(in crate::commands::approve) fn keyed_writer(&self) -> AuditWriter {
            crate::common::approval_fixture::keyed_writer(self.core.profile(), self.core.name())
        }
        pub(in crate::commands::approve) fn access(&self) -> DurableRevocations {
            DurableRevocations::new(
                self.core.name(),
                self.core.profile(),
                stellar_agent_approval_ui::decision::shared_writer(Arc::new(Mutex::new(
                    self.core.audit_writer(),
                ))),
            )
        }
        fn base_context(&self) -> stellar_agent_approval_ui::DecisionContext {
            self.context_over(stellar_agent_approval_ui::decision::shared_writer(
                Arc::new(Mutex::new(if self.keyed {
                    self.keyed_writer()
                } else {
                    self.core.audit_writer()
                })),
            ))
        }
        fn context_over(
            &self,
            row_sink: OperatorRowSinkSource,
        ) -> stellar_agent_approval_ui::DecisionContext {
            stellar_agent_approval_ui::DecisionContext::new(
                ApprovalContext::from_profile(self.core.name(), self.core.profile()),
                self.core.store_path(),
                self.core.profile().attestation_key_id.clone(),
                stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                    self.core.name(),
                    self.core.profile(),
                ),
                row_sink,
                None,
            )
            .with_presence_authority(self.core.authority())
        }
        /// The context of a served inbox: every decision acquires its sink as
        /// `approve serve` does.
        pub(in crate::commands::approve) fn serving_context(
            &self,
        ) -> stellar_agent_approval_ui::DecisionContext {
            use crate::common::consent::{WriterHold, acquire_operator_row_sink};
            let (profile, name) = (self.core.profile().clone(), self.core.name().to_owned());
            super::super::serve::install_durable_access(
                self.context_over(Arc::new(move || {
                    acquire_operator_row_sink(&profile, &name, WriterHold::Decision)
                })),
                self.core.name(),
                self.core.profile(),
            )
        }
        pub(in crate::commands::approve) fn context(
            &self,
        ) -> stellar_agent_approval_ui::DecisionContext {
            super::super::serve::install_durable_access(
                self.base_context(),
                self.core.name(),
                self.core.profile(),
            )
        }
        /// A context whose real adapter counts its calls.
        fn counted_context(
            &self,
        ) -> (
            stellar_agent_approval_ui::DecisionContext,
            Arc<CountedRevocations>,
        ) {
            let context = self.base_context();
            let access = Arc::new(CountedRevocations {
                inner: DurableRevocations::new(
                    self.core.name(),
                    self.core.profile(),
                    context.row_sink.clone(),
                ),
                calls: std::sync::atomic::AtomicUsize::new(0),
            });
            (context.with_revocation_access(access.clone()), access)
        }
        pub(in crate::commands::approve) fn consent(&mut self) {
            let policy = self.core.current_policy();
            let presence = self.presence();
            let mut store = PendingApprovalStore::open(self.core.store_path()).unwrap();
            attest_and_persist(
                &mut store,
                &self.entry,
                &ATTESTATION_KEY,
                &self.core.binding(),
                Surface::Cli,
                ConsentAudit::Writer(&mut self.core.audit_writer()),
                ConsentAuthorization::Presence {
                    presence,
                    policy: &policy,
                },
                |_, _| Err("unsupported grant".to_owned()),
            )
            .unwrap();
            let entry = store.get(&self.entry.approval_nonce).unwrap();
            let attestation = entry.decoded_attestation_blob().unwrap();
            let payload = ConsentPayload::new(
                attestation,
                entry.mainnet_presence.clone().unwrap(),
                entry.process_uid.clone(),
                stellar_agent_network::policy_state::ConsentRow::Written,
            );
            self.clock.set(payload.receipt.verified_at_unix_ms());
            let view = self.view();
            let witness = verify_approval(
                &store,
                self.core.profile(),
                self.core.name(),
                &self.entry.approval_nonce,
                &attestation,
                &ApprovalExpectation {
                    kind: self.kind,
                    subject: view.record.subject,
                },
                &policy,
                payload.receipt.verified_at_unix_ms(),
            )
            .unwrap();
            ApprovalRecorder::new(
                &self.store,
                self.core.profile(),
                &mut Rows::default(),
                "consent",
            )
            .record_consent(view.record.id, &witness, &payload)
            .unwrap();
        }
        pub(in crate::commands::approve) fn presence(
            &self,
        ) -> stellar_agent_core::approval::VerifiedPresence {
            use stellar_agent_core::approval::presence::{
                ListenerIdentity, PresenceListener, issue_intent_presence, verify_presence,
            };
            let policy = self.core.current_policy();
            if policy.protections().unwrap().approval_origin.is_none() {
                return self.core.presence(&self.entry, &policy);
            }
            let identity = ListenerIdentity::capture(&policy).unwrap();
            let pending = issue_intent_presence(
                &self.entry,
                &self.core.binding(),
                &policy,
                PresenceListener::SignedOrigin(&identity),
                None,
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                std::time::Instant::now(),
            )
            .unwrap();
            let assertion = ProtectedConsentFixture::sign_issued(
                &stellar_agent_test_support::webauthn::fixture_authenticator(),
                &pending,
            );
            verify_presence(
                pending,
                ProtectedConsentFixture::input(&assertion),
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                std::time::Instant::now(),
            )
            .unwrap()
        }
        /// [`Self::mint`] for the operation route, whose handle names the
        /// approval identity.
        fn raw_mint(&self) -> MintRequest {
            MintRequest {
                operation: None,
                ..self.mint()
            }
        }

        pub(in crate::commands::approve) fn mint(&self) -> MintRequest {
            let policy = self.core.current_policy();
            MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                intent_digest: None,
                predecessor: None,
                approval_operation: None,
                chain: self.core.profile().chain_id,
                consumer: CheckedConsumer::CliPay,
                binding: DomainBinding::Transaction {
                    unsigned_envelope_sha256: [1; 32],
                    tx_hash: [2; 32],
                    source: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
                    sequence: 1,
                        max_time: None,
},
                policy_sequence: policy.sequence(),
                policy_digest: policy.digest(),
                authority: MintAuthority::Approval {
                    nonce: self.entry.approval_nonce.clone(),
                    expires_at_ms: u64::MAX,
                },
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: 1,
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
                holds: vec![stellar_agent_core::policy::v1::criteria::state_store::WindowEntry::new(
                    stellar_agent_core::policy::v1::criteria::state_store::StateKey::new(self.core.name(), 1, "native", 86_400),
                    self.entry.created_at_unix_ms,
                    10,
                    stellar_agent_core::policy::v1::criteria::state_store::WindowLimit::Amount {
                        asset: "native".to_owned(), window: "1d".to_owned(), max_stroops: 100_000,
                    },
                )],
                parent: None,
                operation: Some(OperationLink {
                    operation_id: self.handle.id(),
                    attempt_index: 1,
                }),
                floor: None,
                native_reservation: None,
            }
        }
    }

    #[derive(Debug, Parser)]
    struct Command {
        #[command(flatten)]
        args: super::super::ApproveArgs,
    }
    /// Mints the audit chain key that CLI and serve audit writers require.
    pub(in crate::commands::approve) async fn mint_audit_key(name: &str) {
        let args =
            crate::commands::profile::rotate_audit_key::RotateAuditKeyArgs::for_profile(name);
        assert_eq!(crate::commands::profile::rotate_audit_key::run(&args), 0);
    }

    async fn dispatch(f: &Fixture, id: &str) -> i32 {
        let parsed =
            Command::try_parse_from(["approve", "revoke", "--id", id, "--profile", f.core.name()])
                .unwrap();
        assert_eq!(parsed.args.profile_flag(), Some(f.core.name()));
        super::super::dispatch(parsed.args).await
    }

    /// A supplied nonce that starts with a hyphen keeps the options after it.
    /// An omitted nonce takes the next token as its value, as `approve --id`
    /// does.
    #[test]
    fn revoke_id_accepts_hyphen_values_like_approve_id() {
        let nonce = "-AbCdEfGhIjKlMnOpQrStU";
        let parsed =
            Command::try_parse_from(["approve", "revoke", "--id", nonce, "--profile", "p"])
                .unwrap();
        let Some(super::super::ApproveSubcommand::Revoke(args)) = &parsed.args.subcommand else {
            panic!("revoke arguments")
        };
        assert_eq!(args.id, nonce);
        assert_eq!(args.profile.as_deref(), Some("p"));

        let parsed = Command::try_parse_from(["approve", "revoke", "--id", "--profile"]).unwrap();
        let Some(super::super::ApproveSubcommand::Revoke(args)) = &parsed.args.subcommand else {
            panic!("revoke arguments")
        };
        assert_eq!(args.id, "--profile");
        assert_eq!(args.profile, None);
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn revocation_cli_selects_the_profile_and_record() {
        // A profile name of its own keeps earlier audit keys out of this test.
        let f = Fixture::from_core(ProtectedConsentFixture::new("revocation-select"));
        mint_audit_key(f.core.name()).await;
        // The keyed log refuses an unkeyed writer, so lookups open none.
        let access = DurableRevocations {
            store: PersistedWindowStore::for_profile(f.core.name()),
            profile: f.core.profile().clone(),
            row_sink: None,
            name: f.core.name().to_owned(),
        };
        assert_eq!(
            RevocationAccess::lookup(&access, &f.entry.approval_nonce).unwrap(),
            project(&f.view())
        );
        let before = f.bytes();
        for id in [
            "malformed",
            "AAAAAAAAAAAAAAAAAAAAAA",
            "",
            "-AAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert_eq!(dispatch(&f, id).await, 1);
            assert_eq!(f.bytes(), before);
            assert_eq!(
                RevocationAccess::lookup(&access, id).unwrap_err().code,
                "approval.not_found"
            );
        }
        let other = Profile::builder_mainnet_named(
            "other",
            "https://rpc.example.invalid",
            "other-signer",
            "default",
            "other-nonce",
            "default",
        )
        .build();
        // The other profile keeps its own audit log and chain key.
        let mut other = other;
        other.audit_log_path = f.core.home().join("other-audit.jsonl");
        other.audit_log_hash_chain_key_id.service = "stellar-agent-audit-other".to_owned();
        stellar_agent_core::profile::loader::save_to_dir(
            "other",
            &other,
            &f.core.home().join("profiles"),
        )
        .unwrap();
        let other_store = PersistedWindowStore::for_profile("other");
        open_record(&other_store, &other, &f.entry, "revocation-order");
        let other_state = || {
            ApprovalStatus::new(&other_store, &other)
                .find_by_nonce(&f.entry.approval_nonce)
                .unwrap()
                .unwrap()
                .record
                .state
        };
        let other_before = std::fs::read(other_store.path()).unwrap();
        assert_eq!(dispatch(&f, &f.entry.approval_nonce).await, 0);
        mint_audit_key("other").await;
        assert_eq!(f.view().record.state, ApprovalState::Revoked);
        assert_eq!(std::fs::read(other_store.path()).unwrap(), other_before);
        assert_eq!(other_state(), ApprovalState::Pending);
        let revoked = f.bytes();
        let parsed = Command::try_parse_from([
            "approve",
            "revoke",
            "--id",
            &f.entry.approval_nonce,
            "--profile",
            "other",
        ])
        .unwrap();
        assert_eq!(parsed.args.profile_flag(), Some("other"));
        assert_eq!(super::super::dispatch(parsed.args).await, 0);
        assert_eq!(other_state(), ApprovalState::Revoked);
        assert_eq!(f.bytes(), revoked);
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn cli_revocation_persists_through_the_facade() {
        let f = Fixture::new();
        mint_audit_key(f.core.name()).await;
        assert_eq!(dispatch(&f, &f.entry.approval_nonce).await, 0);
        assert_eq!(f.view().record.state, ApprovalState::Revoked);
        let audit = std::fs::read_to_string(f.core.audit_path()).unwrap();
        let row: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
        assert_eq!(row["kind"], "approval_revoked");
        assert_eq!(row["approval_kind"], KIND);
        let bytes = f.bytes();
        assert_eq!(dispatch(&f, &f.entry.approval_nonce).await, 0);
        assert_eq!(f.bytes(), bytes);
        let reopened = PersistedWindowStore::for_profile(f.core.name());
        assert_eq!(
            ApprovalStatus::new(&reopened, f.core.profile())
                .find_by_nonce(&f.entry.approval_nonce)
                .unwrap()
                .unwrap(),
            f.view()
        );
        drop(f);
        let f = Fixture::new();
        f.clock.set(f.entry.created_at_unix_ms - 1);
        let before = f.bytes();
        let error =
            RevocationAccess::revoke(&f.access(), &f.entry.approval_nonce, Surface::Cli, None)
                .unwrap_err();
        assert_eq!(error.code, "internal.unexpected_state");
        assert_eq!(print_result(Err(error), OutputFormat::Json), 1);
        assert_eq!(dispatch(&f, &f.entry.approval_nonce).await, 1);
        assert_eq!(f.bytes(), before);
    }

    /// `approve revoke --id` releases an enforced grant's evidence after its
    /// commit; a revocation under a caller-held guard leaves it for the next
    /// sweep, which the next admission, recovery pass or CLI revocation runs.
    /// Stacked serial attributes acquire bottom first: default, then clock.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn cli_revocation_releases_enforced_evidence() {
        use stellar_agent_network::policy_state::approvals::{
            ConsentEvidenceEnforcementGuard, consent_evidence_maintenance,
        };
        for (held, next_cli) in [(false, false), (true, false), (true, true)] {
            // A profile name of its own keeps the keyed audit binding and
            // key out of the other revocation fixtures' keyring entries. Each
            // case that dispatches the CLI has its own name, because the
            // process keeps one keyed audit writer per profile name.
            let f = Fixture::from_core(ProtectedConsentFixture::new(if next_cli {
                "revocation-sweep"
            } else {
                "revocation-release"
            }));
            mint_audit_key(f.core.name()).await;
            let name = f.core.name().to_owned();
            let profile = f.core.profile().clone();
            let _enabled = ConsentEvidenceEnforcementGuard::new(&name, ApprovedKind::Payment);
            let access = stellar_agent_network::keyring::keyed_audit_access(
                &profile,
                &name,
                BindingCheck::Enforce,
            )
            .unwrap();
            let mut writer =
                AuditWriter::open(profile.audit_log_path.clone(), Some(access)).unwrap();
            writer.initialize_consent_evidence().unwrap();
            let outbox = consent_evidence_outbox(&profile, &name, BindingCheck::Enforce).unwrap();
            let record = f.view().record;
            ApprovalRecorder::new(&f.store, &profile, &mut Rows::default(), "reserve")
                .reserve_consent_evidence(record.operation_id, &record.facts(), &outbox)
                .unwrap();
            let holds = || outbox.evidence().unwrap().unwrap().holds_record(&record.id);
            assert!(holds());
            if held {
                let lock = WindowStoreLock::acquire_for(
                    f.store.path(),
                    &profile.policy_window_state_key_id,
                )
                .unwrap();
                let revocations = DurableRevocations::new(
                    &name,
                    &profile,
                    stellar_agent_approval_ui::decision::shared_writer(Arc::new(Mutex::new(
                        writer,
                    ))),
                );
                let view = revocations
                    .revoke_held(&f.entry.approval_nonce, Surface::Cli, None, &lock)
                    .unwrap();
                assert_eq!(view.state, "revoked");
                drop(lock);
                assert!(
                    holds(),
                    "a held revocation leaves release to the next sweep"
                );
                if next_cli {
                    drop(revocations);
                    let second = f.core.payment(300_000);
                    f.clock.set(second.created_at_unix_ms);
                    PendingApprovalStore::open(f.core.store_path())
                        .unwrap()
                        .insert(second.clone(), second.created_at_unix_ms)
                        .unwrap();
                    open_record(&f.store, &profile, &second, "revocation-second");
                    let other = ApprovalStatus::new(&f.store, &profile)
                        .find_by_nonce(&second.approval_nonce)
                        .unwrap()
                        .unwrap()
                        .record;
                    ApprovalRecorder::new(&f.store, &profile, &mut Rows::default(), "reserve")
                        .reserve_consent_evidence(other.operation_id, &other.facts(), &outbox)
                        .unwrap();
                    assert_eq!(dispatch(&f, &second.approval_nonce).await, 0);
                    assert!(
                        !holds(),
                        "an earlier held revocation's evidence leaves at the next CLI revocation"
                    );
                    assert!(!outbox.evidence().unwrap().unwrap().holds_record(&other.id));
                } else {
                    assert_eq!(consent_evidence_maintenance(&f.store, &profile).unwrap(), 1);
                }
            } else {
                drop(writer);
                assert_eq!(dispatch(&f, &f.entry.approval_nonce).await, 0);
            }
            assert_eq!(f.view().record.state, ApprovalState::Revoked);
            assert!(!holds(), "the committed revocation releases its evidence");
        }
    }

    /// Pins the original five guard pairs and runs the revocation peers in
    /// one bounded child. The capture helper reaps the process, whose exit
    /// terminates any blocked worker threads.
    #[test]
    fn revocation_serial_guards_complete_together() {
        const DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);
        if crate::common::test_support::capture_within(
            concat!(
                module_path!(),
                "::revocation_serial_guards_complete_together"
            )
            .split_once("::")
            .unwrap()
            .1,
            DEADLINE,
        )
        .is_some()
        {
            return;
        }

        // Check the declarations even when their crate or feature is absent
        // from this test binary. Scheduling cannot hide a reversed pair.
        for (source, name) in [
            (
                include_str!("revoke.rs"),
                "cli_revocation_releases_enforced_evidence",
            ),
            (
                include_str!("revoke.rs"),
                "revocation_status_is_revoked_and_read_only",
            ),
            (
                include_str!("../../common/canonical_consent_tests.rs"),
                "cli_outbox_refuses_expired_before_reacquisition",
            ),
            (
                include_str!(
                    "../../../../stellar-agent-network/src/policy_state/approvals/lifecycle_tests.rs"
                ),
                "release_retries_after_terminal_commit",
            ),
            (
                include_str!(
                    "../../../../stellar-agent-network/src/policy_state/approvals/readiness_tests.rs"
                ),
                "migration_readiness_preserves_all_live_grants",
            ),
            (
                include_str!(
                    "../../../../stellar-agent-network/src/policy_state/approvals/readiness_tests.rs"
                ),
                "exact_pin_adoption_at_capacity",
            ),
        ] {
            let declaration = source.split_once(&format!("fn {name}(")).unwrap().0;
            let attributes = declaration.rsplit_once("\n\n").unwrap().1;
            let guards: Vec<_> = attributes
                .lines()
                .filter_map(|line| {
                    line.trim()
                        .strip_prefix("#[serial_test::serial")
                        .or_else(|| line.trim().strip_prefix("#[serial"))
                })
                .collect();
            assert_eq!(
                guards,
                ["(clock)]", "]"],
                "{name}: default must acquire before clock"
            );
        }

        let start = std::sync::Barrier::new(2);
        // Both workers run the real decorated functions in this process.
        std::thread::scope(|workers| {
            let status = workers.spawn(|| {
                start.wait();
                revocation_status_is_revoked_and_read_only();
            });
            let release = workers.spawn(|| {
                start.wait();
                cli_revocation_releases_enforced_evidence();
            });
            status.join().unwrap();
            release.join().unwrap();
        });
    }

    struct ScriptedClockAndCalls<'a> {
        real: &'a DurableRevocations,
        clock: &'a TestClockGuard,
        during_revoke: Option<u64>,
        calls: Vec<&'static str>,
        fail_append: bool,
    }
    impl RevocationCalls for ScriptedClockAndCalls<'_> {
        fn lookup(&mut self, nonce: &str) -> Result<ApprovalView, RevocationFailure> {
            self.calls.push("lookup");
            RevocationCalls::lookup(&mut self.real, nonce)
        }
        fn revoke(&mut self, id: [u8; 32]) -> Result<ApprovalView, RevocationFailure> {
            self.calls.push("revoke");
            if let Some(at) = self.during_revoke {
                self.clock.set(at);
            }
            RevocationCalls::revoke(&mut self.real, id)
        }
        fn append(&mut self, entry: AuditEntry) -> Result<OperatorRowOutcome, WalletError> {
            self.calls.push("append");
            let nonce = self.real_nonce();
            assert_eq!(
                RevocationCalls::lookup(&mut self.real, &nonce)
                    .unwrap()
                    .record
                    .state,
                ApprovalState::Revoked
            );
            if self.fail_append {
                return Err(
                    stellar_agent_network::audit_acquisition::writer_open_failed(&self.real.name),
                );
            }
            RevocationCalls::append(&mut self.real, entry)
        }
        fn release(&mut self, record: &WireApproval) -> Result<(), WalletError> {
            self.calls.push("release");
            let nonce = self.real_nonce();
            assert_eq!(
                RevocationCalls::lookup(&mut self.real, &nonce)
                    .unwrap()
                    .record
                    .state,
                ApprovalState::Revoked,
                "release follows the committed revocation"
            );
            RevocationCalls::release(&mut self.real, record)
        }
    }
    impl ScriptedClockAndCalls<'_> {
        fn real_nonce(&self) -> String {
            PendingApprovalStore::open(
                super::super::common::approval_store_dir()
                    .unwrap()
                    .join(format!("{}.toml", self.real.name)),
            )
            .unwrap()
            .snapshot(stellar_agent_core::timefmt::now_unix_ms().unwrap())[0]
                .approval_nonce
                .clone()
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn revocation_audit_single_call_order_and_failures() {
        for (consented, scenario) in [false, true].into_iter().flat_map(|consented| {
            [
                "success",
                "expired",
                "during-expiry",
                "consumed-expired",
                "serve-live",
                "serve-expired",
                "serve-closed",
                "facade-error",
                "append-error",
            ]
            .map(move |scenario| (consented, scenario))
        }) {
            if (scenario == "consumed-expired" && !consented)
                || (scenario == "serve-closed" && consented)
            {
                continue;
            }
            let mut f = Fixture::new();
            if consented {
                f.consent();
            }
            if scenario == "consumed-expired" {
                let mut mint = f.mint();
                mint.authorization_ttl_ms = 300_000;
                f.store.mint_authorization(f.core.profile(), &mint).unwrap();
            }
            if scenario == "serve-closed" {
                // The operation closes inside the waiting window.
                OperationRecorder::new(&f.store, f.core.profile(), &mut Rows::default(), "close")
                    .transition(
                        f.handle.id(),
                        None,
                        stellar_agent_network::policy_state::operations::OperationState::Expired,
                        &Default::default(),
                    )
                    .unwrap();
                assert!(f.view().record.closed_at_ms.is_some());
                assert!(!f.view().expired);
            }
            // The inbox admitted the request on a live record; its lookup in
            // the adapter runs at or after the waiting expiry.
            let origin = if scenario.starts_with("serve-") {
                Surface::Serve
            } else {
                Surface::Cli
            };
            let denied = scenario == "serve-closed"
                || (matches!(scenario, "serve-live" | "serve-expired") && consented);
            let view = f.view();
            let expiry = view
                .record
                .consent
                .as_ref()
                .map_or(view.record.waiting_expires_at_ms, |consent| {
                    consent.execution_expires_at_ms
                });
            let access = f.access();
            let before = f.bytes();
            let unchanged = f.unchanged_sections();
            if matches!(scenario, "expired" | "consumed-expired" | "serve-expired") {
                f.clock.set(expiry);
            }
            let mut calls = ScriptedClockAndCalls {
                real: &access,
                clock: &f.clock,
                during_revoke: match scenario {
                    "during-expiry" => Some(expiry),
                    "facade-error" => Some(f.entry.created_at_unix_ms - 1),
                    _ => None,
                },
                calls: vec![],
                fail_append: scenario == "append-error",
            };
            let result = revoke_with(&mut calls, &f.entry.approval_nonce, origin, None);
            // Evidence release follows the committed revocation and its row;
            // a failed revocation or audit append releases nothing. A pending
            // record revokes also at and after its expiry; a consumed record
            // whose window ended returns its view without a write. The inbox
            // still refuses a consented record and one whose operation closed.
            let expected: &[&str] = match scenario {
                _ if denied => &["lookup"],
                "consumed-expired" => &["lookup"],
                "facade-error" => &["lookup", "revoke"],
                "append-error" => &["lookup", "revoke", "append"],
                _ => &["lookup", "revoke", "append", "release"],
            };
            assert_eq!(calls.calls, expected, "{scenario}");
            assert_eq!(f.unchanged_sections(), unchanged);
            match scenario {
                _ if denied => {
                    assert_eq!(result.unwrap_err().code, "approval.denied", "{scenario}");
                    assert_eq!(f.bytes(), before, "{scenario}");
                    assert_eq!(f.view().record.state, ApprovalState::Pending);
                    continue;
                }
                "serve-expired" => {
                    let view = result.unwrap();
                    assert!(view.expired);
                    assert_eq!(view.state, "revoked");
                    assert_eq!(view.revoked_at_ms, Some(expiry));
                    assert_eq!(f.view().record.state, ApprovalState::Revoked);
                    let audit = std::fs::read_to_string(f.core.audit_path()).unwrap();
                    let row: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
                    assert_eq!(row["kind"], "approval_revoked");
                    assert_eq!(row["origin"], "serve");
                }
                "facade-error" => {
                    assert_eq!(result.unwrap_err().code, "internal.unexpected_state");
                    assert_eq!(f.bytes(), before);
                }
                "consumed-expired" => {
                    let view = result.unwrap();
                    assert!(view.expired);
                    assert_eq!(view.state, "expired");
                    assert_eq!(f.view().record.state, ApprovalState::Consumed);
                    assert_eq!(f.bytes(), before);
                }
                "expired" | "during-expiry" => {
                    let view = result.unwrap();
                    assert!(view.expired, "{scenario}");
                    assert_eq!(view.state, "revoked", "{scenario}");
                    assert_eq!(view.revoked_at_ms, Some(expiry), "{scenario}");
                    assert_eq!(f.view().record.state, ApprovalState::Revoked);
                }
                "append-error" => {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, "audit.chain_key_unavailable");
                    let cause =
                        stellar_agent_network::audit_acquisition::writer_open_failed(f.core.name());
                    assert_eq!(
                        error.message,
                        format!(
                            "The approval record is revoked, but its audit row cannot be \
                             appended: {}. Retrying does not repair the audit row.",
                            cause.message()
                        )
                    );
                    assert_eq!(f.view().record.state, ApprovalState::Revoked);
                }
                _ => assert_eq!(result.unwrap().state, "revoked"),
            }
            if scenario != "facade-error" {
                calls.calls.clear();
                calls.during_revoke = None;
                let bytes = f.bytes();
                let audit = std::fs::read(f.core.audit_path()).unwrap();
                assert!(
                    revoke_with(&mut calls, &f.entry.approval_nonce, Surface::Cli, None).is_ok()
                );
                assert_eq!(calls.calls, ["lookup"]);
                assert_eq!(f.bytes(), bytes);
                assert_eq!(std::fs::read(f.core.audit_path()).unwrap(), audit);
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn revocation_surfaces_preserve_windows_and_noops() {
        for state in ["pending", "consented", "consumed"] {
            for expired in [false, true] {
                let mut f = Fixture::new();
                if state != "pending" {
                    f.consent();
                }
                if state == "consumed" {
                    let mut mint = f.mint();
                    mint.authorization_ttl_ms = 300_000;
                    f.store.mint_authorization(f.core.profile(), &mint).unwrap();
                }
                let before = f.view();
                let expiry = before
                    .record
                    .consent
                    .as_ref()
                    .map_or(before.record.waiting_expires_at_ms, |c| {
                        c.execution_expires_at_ms
                    });
                f.clock.set(if expired { expiry } else { expiry - 1 });
                let bytes = f.bytes();
                let sections = f.unchanged_sections();
                let access = f.access();
                let result =
                    RevocationAccess::revoke(&access, &f.entry.approval_nonce, Surface::Cli, None)
                        .unwrap();
                assert_eq!(print_result(Ok(result.clone()), OutputFormat::Json), 0);
                assert_eq!(result.expired, expired);
                assert_eq!(
                    result.waiting_expires_at_ms,
                    before.record.waiting_expires_at_ms
                );
                assert_eq!(
                    result.consent_at_ms,
                    before.record.consent.as_ref().map(|c| c.consent_at_ms)
                );
                assert_eq!(
                    result.execution_expires_at_ms,
                    before
                        .record
                        .consent
                        .as_ref()
                        .map(|c| c.execution_expires_at_ms)
                );
                assert_eq!(f.unchanged_sections(), sections);
                assert_eq!(f.view().record.consumed_at_ms, before.record.consumed_at_ms);
                assert_eq!(f.view().record.operation_id, before.record.operation_id);
                // A pending record revokes inside and after its window; a
                // consumed record whose window ended writes nothing.
                if expired && state == "consumed" {
                    assert_eq!(f.bytes(), bytes);
                    assert_eq!(result.state, "expired");
                } else {
                    if !expired {
                        assert_eq!(f.view().record.consent, before.record.consent);
                    }
                    assert_eq!(result.state, "revoked", "{state} {expired}");
                    assert_eq!(
                        result.revoked_at_ms,
                        Some(if expired { expiry } else { expiry - 1 })
                    );
                    assert_eq!(f.view().record.state, ApprovalState::Revoked);
                }
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn surface_revocation_blocks_first_mint_and_remint() {
        for carrier in [false, true] {
            let mut f = Fixture::new();
            f.consent();
            let request = f.mint();
            if carrier {
                f.store
                    .mint_authorization(f.core.profile(), &request)
                    .unwrap();
            }
            let access = f.access();
            RevocationAccess::revoke(&access, &f.entry.approval_nonce, Surface::Cli, None).unwrap();
            if carrier {
                assert!(matches!(
                    f.store.mint_authorization(f.core.profile(), &request),
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::ApprovalRevoked
                    })
                ));
                f.clock
                    .set(f.view().record.consent.as_ref().unwrap().consent_at_ms + 2);
                let mut reused = request.clone();
                let DomainBinding::Transaction { tx_hash, .. } = &mut reused.binding else {
                    panic!("transaction")
                };
                *tx_hash = [9; 32];
                let earlier = f.store.mint_authorization(f.core.profile(), &reused);
                assert!(
                    matches!(
                        earlier,
                        Err(WindowStoreError::AuthorizationRefused {
                            precondition: CheckedPrecondition::ApprovalRevoked
                        })
                    ),
                    "{earlier:?}"
                );
            }
            let before = f.bytes();
            let result = if carrier {
                OperationRecorder::new(&f.store, f.core.profile(), &mut Rows::default(), "remint")
                    .begin_attempt(
                        &f.handle,
                        &AttemptRequest {
                            envelope: Some(AttemptEnvelope {
                                xdr: "AAAA".to_owned(),
                                unsigned_envelope_sha256: [1; 32],
                            }),
                            authorization: AttemptAuthorization::Mint(Box::new(f.raw_mint())),
                            send_by_ms: u64::MAX,
                        },
                    )
                    .map(|_| ())
            } else {
                f.store
                    .mint_authorization(f.core.profile(), &request)
                    .map(|_| ())
            };
            assert!(
                matches!(
                    result,
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::ApprovalRevoked
                    })
                ),
                "{result:?}"
            );
            assert_eq!(f.bytes(), before);
            if !carrier {
                f.clock.set(f.entry.expires_at_unix_ms + 1);
                assert!(matches!(
                    f.store.mint_authorization(f.core.profile(), &request),
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::ApprovalRevoked
                    })
                ));
            }
        }
        let f = Fixture::new();
        let ctx = f.context();
        assert!(matches!(
            stellar_agent_approval_ui::decision::apply_decision(
                &ctx,
                stellar_agent_approval_ui::decision::Decision::Revoke {
                    nonce: f.entry.approval_nonce.clone()
                },
                stellar_agent_approval_ui::decision::RequestIdentity::Local
            ),
            stellar_agent_approval_ui::decision::Outcome::Revocation(_)
        ));
        assert!(matches!(
            f.store.mint_authorization(f.core.profile(), &f.mint()),
            Err(WindowStoreError::AuthorizationRefused {
                precondition: CheckedPrecondition::ApprovalRevoked
            })
        ));
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn revocation_survives_restart_and_inbox_collection() {
        // A profile name of its own keeps earlier audit keys out of this test.
        let mut f = Fixture::from_core(ProtectedConsentFixture::new("revocation-collected"));
        f.consent();
        mint_audit_key(f.core.name()).await;
        f.store
            .mint_authorization(f.core.profile(), &f.mint())
            .unwrap();
        PendingApprovalStore::open(f.core.store_path())
            .unwrap()
            .consume(
                &f.entry.approval_nonce,
                &"ab".repeat(32),
                stellar_agent_core::approval::store::ConsumedOutcome::Confirmed,
            )
            .unwrap();
        let parsed = Command::try_parse_from([
            "approve",
            "gc",
            "--include-consumed",
            "--profile",
            f.core.name(),
        ])
        .unwrap();
        assert_eq!(super::super::dispatch(parsed.args).await, 0);
        assert!(
            PendingApprovalStore::open(f.core.store_path())
                .unwrap()
                .get(&f.entry.approval_nonce)
                .is_none()
        );
        // The CLI names the authenticated record's kind without an inbox entry.
        assert_eq!(dispatch(&f, &f.entry.approval_nonce).await, 0);
        let audit = std::fs::read_to_string(f.core.audit_path()).unwrap();
        let row: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
        assert_eq!(row["kind"], "approval_revoked");
        assert_eq!(row["approval_kind"], KIND);
        let result = project(&f.view());
        assert_eq!(result.state, "revoked");
        let reopened = PersistedWindowStore::for_profile(f.core.name());
        assert_eq!(
            project(
                &ApprovalStatus::new(&reopened, f.core.profile())
                    .find_by_nonce(&f.entry.approval_nonce)
                    .unwrap()
                    .unwrap()
            ),
            result
        );
        f.clock
            .set(f.view().record.consent.as_ref().unwrap().consent_at_ms + 2);
        let remint = OperationRecorder::new(
            &f.store,
            f.core.profile(),
            &mut Rows::default(),
            "after-collection",
        )
        .begin_attempt(
            &f.handle,
            &AttemptRequest {
                envelope: Some(AttemptEnvelope {
                    xdr: "AAAA".to_owned(),
                    unsigned_envelope_sha256: [1; 32],
                }),
                authorization: AttemptAuthorization::Mint(Box::new(f.raw_mint())),
                send_by_ms: u64::MAX,
            },
        );
        assert!(matches!(
            remint,
            Err(WindowStoreError::AuthorizationRefused {
                precondition: CheckedPrecondition::ApprovalRevoked
            })
        ));
    }

    /// The existing approval rows from fixed inputs, each with its fixed
    /// time and request id.
    fn existing_approval_rows() -> Vec<(&'static str, String)> {
        let nonce = "AAAAAAAAAAAAAAAAAAAAAA";
        let digest = Some("ab".repeat(32));
        [
            (
                "attested",
                AuditEntry::new_approval_attested(
                    KIND,
                    "stellar_pay_commit",
                    digest.clone(),
                    nonce,
                    "serve",
                    "request",
                ),
            ),
            (
                "rejected",
                AuditEntry::new_approval_rejected(KIND, nonce, "cli", "request"),
            ),
            (
                "attested_remote",
                AuditEntry::new_approval_attested_remote(
                    KIND,
                    "stellar_pay_commit",
                    digest,
                    nonce,
                    "credential",
                    "request",
                ),
            ),
            (
                "rejected_remote",
                AuditEntry::new_approval_rejected_remote(KIND, nonce, "credential", "request"),
            ),
        ]
        .into_iter()
        .map(|(label, mut row)| {
            row.ts = "2026-01-01T00:00:00.000Z".to_owned();
            (label, serde_json::to_string(&row).unwrap())
        })
        .collect()
    }

    /// The rows of [`existing_approval_rows`] as the base tree serializes them.
    const BASE_ROWS: &[(&str, &str)] = &[
        (
            "attested",
            r#"{"ts":"2026-01-01T00:00:00.000Z","tool":"approval.attested","arg_keys":[],"policy_decision":"allow","request_id":"request","kind":"approval_attested","approval_kind":"PaymentSimulated","gated_tool":"stellar_pay_commit","envelope_sha256_hex":"abababababababababababababababababababababababababababababababab","nonce_prefix":"AAAAAAAA","origin":"serve","previous_entry_hash":""}"#,
        ),
        (
            "rejected",
            r#"{"ts":"2026-01-01T00:00:00.000Z","tool":"approval.rejected","arg_keys":[],"policy_decision":"allow","request_id":"request","kind":"approval_rejected","approval_kind":"PaymentSimulated","nonce_prefix":"AAAAAAAA","origin":"cli","previous_entry_hash":""}"#,
        ),
        (
            "attested_remote",
            r#"{"ts":"2026-01-01T00:00:00.000Z","tool":"approval.attested","arg_keys":[],"policy_decision":"allow","request_id":"request","kind":"approval_attested_remote","approval_kind":"PaymentSimulated","gated_tool":"stellar_pay_commit","envelope_sha256_hex":"abababababababababababababababababababababababababababababababab","nonce_prefix":"AAAAAAAA","operator_credential_id_redacted":"e265b6f5","previous_entry_hash":""}"#,
        ),
        (
            "rejected_remote",
            r#"{"ts":"2026-01-01T00:00:00.000Z","tool":"approval.rejected","arg_keys":[],"policy_decision":"allow","request_id":"request","kind":"approval_rejected_remote","approval_kind":"PaymentSimulated","nonce_prefix":"AAAAAAAA","operator_credential_id_redacted":"e265b6f5","previous_entry_hash":""}"#,
        ),
    ];

    #[test]
    fn unaffected_approval_outputs_keep_base_bytes() {
        let rows = existing_approval_rows();
        assert_eq!(rows.len(), BASE_ROWS.len());
        for ((label, row), (base_label, base)) in rows.iter().zip(BASE_ROWS) {
            assert_eq!((*label, row.as_str()), (*base_label, *base));
        }
    }

    /// A signed-origin fixture whose listener binds an OS-assigned port.
    pub(in crate::commands::approve) fn signed_fixture() -> (Fixture, tempfile::TempDir) {
        signed_fixture_of(ApprovedKind::Payment)
    }

    /// [`signed_fixture`] whose entry and record are of `kind`.
    pub(in crate::commands::approve) fn signed_fixture_of(
        kind: ApprovedKind,
    ) -> (Fixture, tempfile::TempDir) {
        signed_fixture_with(kind, |_| {})
    }

    /// [`signed_fixture_of`] whose profile `edit` changes before it is saved.
    pub(in crate::commands::approve) fn signed_fixture_with(
        kind: ApprovedKind,
        edit: impl FnOnce(&mut Profile),
    ) -> (Fixture, tempfile::TempDir) {
        use stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID;
        let files = tempfile::tempdir().unwrap();
        let leaf = stellar_agent_approval_remote::signed_origin_test_leaf(SIGNED_RP_ID);
        let cert = files.path().join("cert.pem");
        let key = files.path().join("key.pem");
        std::fs::write(&cert, leaf.chain_pem()).unwrap();
        std::fs::write(&key, &leaf.key_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let remote = json!({
            "enabled":true,"bind":"127.0.0.1:0","rp_id":SIGNED_RP_ID,"cert_path":cert,"key_path":key
        });
        let mut core = ProtectedConsentFixture::with_profile("revocation", |profile| {
            profile.remote_approval = Some(serde_json::from_value(remote).unwrap());
            edit(profile);
        });
        core.sign_signed_origin_policy(
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
            &leaf.pin,
        );
        (Fixture::from_core_of(core, kind), files)
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn consumed_revocation_enforces_the_selected_authority() {
        use stellar_agent_approval_ui::decision::{
            Decision, Outcome, RequestIdentity, apply_decision,
        };
        for signed in [false, true] {
            for consumed in [false, true] {
                let (mut f, _files) = if signed {
                    let (f, files) = signed_fixture();
                    (f, Some(files))
                } else {
                    (Fixture::new(), None)
                };
                let requester = if signed {
                    RequestIdentity::SignedOrigin(f.presence())
                } else {
                    RequestIdentity::Local
                };
                f.consent();
                if consumed {
                    f.store
                        .mint_authorization(f.core.profile(), &f.mint())
                        .unwrap();
                    PendingApprovalStore::open(f.core.store_path())
                        .unwrap()
                        .consume(
                            &f.entry.approval_nonce,
                            &"ab".repeat(32),
                            stellar_agent_core::approval::store::ConsumedOutcome::Confirmed,
                        )
                        .unwrap();
                }
                let bytes = f.bytes();
                let audit = std::fs::read(f.core.audit_path()).unwrap();
                assert!(!matches!(
                    apply_decision(
                        &f.context(),
                        Decision::Revoke {
                            nonce: f.entry.approval_nonce.clone()
                        },
                        requester
                    ),
                    Outcome::Revocation(_)
                ));
                assert_eq!(f.bytes(), bytes);
                assert_eq!(std::fs::read(f.core.audit_path()).unwrap(), audit);
                assert_eq!(
                    RevocationAccess::revoke(
                        &f.access(),
                        &f.entry.approval_nonce,
                        Surface::Cli,
                        None
                    )
                    .unwrap()
                    .state,
                    "revoked"
                );
            }
        }
        let mut f = Fixture::new();
        f.consent();
        let attempt =
            OperationRecorder::new(&f.store, f.core.profile(), &mut Rows::default(), "attempt")
                .begin_attempt(
                    &f.handle,
                    &AttemptRequest {
                        envelope: Some(AttemptEnvelope {
                            xdr: "AAAA".to_owned(),
                            unsigned_envelope_sha256: [1; 32],
                        }),
                        authorization: AttemptAuthorization::Mint(Box::new(f.raw_mint())),
                        send_by_ms: u64::MAX,
                    },
                );
        assert!(attempt.is_ok(), "{attempt:?}");
        OperationRecorder::new(&f.store, f.core.profile(), &mut Rows::default(), "terminal")
            .transition(
                f.handle.id(),
                Some(1),
                stellar_agent_network::policy_state::operations::OperationState::NotSent,
                &Default::default(),
            )
            .unwrap();
        OperationRecorder::new(&f.store, f.core.profile(), &mut Rows::default(), "prune")
            .expire_due(f.entry.created_at_unix_ms)
            .unwrap();
        let view = f.view();
        assert_eq!(view.record.state, ApprovalState::Consumed);
        assert!(view.record.closed_at_ms.is_some());
        assert!(!view.expired);
        // The owner revokes a consumed record inside its window whatever the
        // state of its operation.
        let revoked =
            RevocationAccess::revoke(&f.access(), &f.entry.approval_nonce, Surface::Cli, None)
                .unwrap();
        assert_eq!(revoked.state, "revoked");
        assert!(revoked.revoked_at_ms.is_some());
        assert_eq!(f.view().record.state, ApprovalState::Revoked);
        let audit = std::fs::read_to_string(f.core.audit_path()).unwrap();
        let row: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
        assert_eq!(row["kind"], "approval_revoked");
        // An attested entry refuses before the adapter, even where the
        // durable record would answer with a no-op view.
        for durable in ["expired", "revoked"] {
            let mut f = Fixture::new();
            f.consent();
            if durable == "revoked" {
                RevocationAccess::revoke(&f.access(), &f.entry.approval_nonce, Surface::Cli, None)
                    .unwrap();
            } else {
                f.clock.set(
                    f.view()
                        .record
                        .consent
                        .as_ref()
                        .unwrap()
                        .execution_expires_at_ms,
                );
            }
            assert!(
                RevocationAccess::lookup(&f.access(), &f.entry.approval_nonce)
                    .unwrap()
                    .is_noop()
            );
            let bytes = f.bytes();
            let audit = std::fs::read(f.core.audit_path()).unwrap();
            let (context, access) = f.counted_context();
            let outcome = apply_decision(
                &context,
                Decision::Revoke {
                    nonce: f.entry.approval_nonce.clone(),
                },
                RequestIdentity::Local,
            );
            assert!(
                !matches!(
                    outcome,
                    Outcome::Revocation(_) | Outcome::RevocationRefused(_)
                ),
                "{durable}: {outcome:?}"
            );
            assert_eq!(
                access.calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{durable}"
            );
            drop(context);
            assert_eq!(f.bytes(), bytes);
            assert_eq!(std::fs::read(f.core.audit_path()).unwrap(), audit);
        }
    }

    /// The SEP-10 message leg consumes the record and the operation closes
    /// inside both windows. The owner's revocation writes `revoked`, and the
    /// payment mint under the used message, which carries no operation link,
    /// refuses as revoked. The inbox refuses the same record.
    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn a_closed_consumed_record_is_revoked_and_its_child_mint_refuses() {
        use stellar_agent_network::checked::{CheckedConsumer, MessageDomain};
        use stellar_agent_network::policy_state::{ConsumptionBinding, DomainBinding};
        for origin in [Surface::Cli, Surface::Serve] {
            let mut f = Fixture::new();
            f.consent();
            let domain = MessageDomain {
                home_domain: "example.invalid".to_owned(),
                web_auth_domain: "auth.example.invalid".to_owned(),
                server_key: [3; 32],
            };
            let mut message = f.mint();
            message.consumer = CheckedConsumer::X402Authenticated;
            message.binding = DomainBinding::Message {
                domain: domain.clone(),
                content_digest: [4; 32],
                ephemeral_public_key: [5; 32],
            };
            message.holds = vec![];
            message.authorization_ttl_ms = 300_000;
            let minted = f
                .store
                .mint_authorization(f.core.profile(), &message)
                .unwrap();
            stellar_agent_network::checked::test_support::consume_minted(
                &f.store,
                f.core.profile(),
                &message,
                &minted,
                &ConsumptionBinding::Message {
                    domain,
                    content_digest: [4; 32],
                    ephemeral_public_key: [5; 32],
                },
            )
            .unwrap();
            OperationRecorder::new(&f.store, f.core.profile(), &mut Rows::default(), "close")
                .transition(
                    f.handle.id(),
                    None,
                    stellar_agent_network::policy_state::operations::OperationState::Expired,
                    &Default::default(),
                )
                .unwrap();
            let closed = f.view();
            assert_eq!(closed.record.state, ApprovalState::Consumed);
            assert!(closed.record.closed_at_ms.is_some());
            assert!(!closed.expired, "inside the execution window");
            let access = f.access();
            let mut calls = ScriptedClockAndCalls {
                real: &access,
                clock: &f.clock,
                during_revoke: None,
                calls: vec![],
                fail_append: false,
            };
            let bytes = f.bytes();
            let result = revoke_with(&mut calls, &f.entry.approval_nonce, origin, None);
            if origin == Surface::Serve {
                assert_eq!(result.unwrap_err().code, "approval.denied");
                assert_eq!(calls.calls, ["lookup"]);
                assert_eq!(f.bytes(), bytes, "the inbox wrote the record");
                continue;
            }
            let view = result.unwrap();
            assert_eq!(view.state, "revoked");
            assert_eq!(
                view.revoked_at_ms,
                Some(stellar_agent_network::clock::now_ms().unwrap())
            );
            assert_eq!(calls.calls, ["lookup", "revoke", "append", "release"]);
            let stored = f.view();
            assert_eq!(stored.record.state, ApprovalState::Revoked);
            assert_eq!(stored.record.revoked_at_ms, view.revoked_at_ms);
            let mut payment = message.clone();
            payment.binding = DomainBinding::Soroban {
                intent_digest: [6; 32],
            };
            payment.parent = Some(minted.id);
            payment.operation = None;
            let result = f.store.mint_authorization(f.core.profile(), &payment);
            assert!(
                matches!(
                    result,
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::ApprovalRevoked
                    })
                ),
                "{result:?}"
            );
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn revocation_entry_and_profile_binding_refuse_before_lookup() {
        use stellar_agent_approval_ui::decision::{
            Decision, Outcome, RequestIdentity, apply_decision,
        };
        for reason in ["identity", "expired", "absent", "rejected"] {
            let f = Fixture::new();
            let mut entry = f.core.payment(300_000);
            let nonce = entry.approval_nonce.clone();
            match reason {
                "identity" => entry.process_uid = "4294967294".to_owned(),
                "expired" => {
                    entry.created_at_unix_ms = 1;
                    entry.expires_at_unix_ms = 2;
                }
                _ => (),
            }
            let mut store = PendingApprovalStore::open(f.core.store_path()).unwrap();
            if reason != "absent" {
                store.insert(entry, 1).unwrap();
            }
            if reason == "rejected" {
                store
                    .reject(
                        &nonce,
                        stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                        300_000,
                    )
                    .unwrap();
            }
            drop(store);
            let context = f.context();
            let bytes = f.bytes();
            let audit = std::fs::read(f.core.audit_path()).unwrap();
            let result =
                apply_decision(&context, Decision::Revoke { nonce }, RequestIdentity::Local);
            if reason == "identity" {
                assert!(matches!(result, Outcome::UserMismatch), "{result:?}");
            }
            assert!(
                !matches!(
                    result,
                    Outcome::Revocation(_) | Outcome::RevocationRefused(_)
                ),
                "{reason}: {result:?}"
            );
            assert_eq!(f.bytes(), bytes);
            assert_eq!(std::fs::read(f.core.audit_path()).unwrap(), audit);
        }
        let (f, _files) = signed_fixture();
        let presence = f.presence();
        let mut context = f.context();
        context.context.profile_name = "different-profile".to_owned();
        let bytes = f.bytes();
        assert!(!matches!(
            apply_decision(
                &context,
                Decision::Revoke {
                    nonce: f.entry.approval_nonce.clone()
                },
                RequestIdentity::SignedOrigin(presence)
            ),
            Outcome::Revocation(_)
        ));
        assert_eq!(f.bytes(), bytes);
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn inbox_revocation_without_listener_persists_through_the_facade() {
        use stellar_agent_approval_ui::decision::{
            Decision, Outcome, RequestIdentity, apply_decision,
        };
        for signed in [false, true] {
            let (f, _files) = if signed {
                let (f, files) = signed_fixture();
                (f, Some(files))
            } else {
                (Fixture::new(), None)
            };
            let context = f.context();
            let identity = if signed {
                RequestIdentity::SignedOrigin(f.presence())
            } else {
                RequestIdentity::Local
            };
            let bytes = std::fs::read(f.core.store_path()).unwrap();
            let sections = f.unchanged_sections();
            let outcome = apply_decision(
                &context,
                Decision::Revoke {
                    nonce: f.entry.approval_nonce.clone(),
                },
                identity,
            );
            let Outcome::Revocation(view) = outcome else {
                panic!("revoked view: {outcome:?}")
            };
            assert_eq!(view.state, "revoked");
            assert_eq!(f.view().record.state, ApprovalState::Revoked);
            assert_eq!(std::fs::read(f.core.store_path()).unwrap(), bytes);
            assert_eq!(f.unchanged_sections(), sections);
            let audit = std::fs::read_to_string(f.core.audit_path()).unwrap();
            let row: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
            assert_eq!(row["kind"], "approval_revoked");
            assert_eq!(row["approval_kind"], KIND);
            assert_eq!(row["origin"], if signed { "serve-remote" } else { "serve" });
            assert_eq!(row.get("operator_credential_id_redacted").is_some(), signed);
            assert!(!audit.contains(&f.entry.approval_nonce));
        }
    }

    pub(in crate::commands::approve) enum Listener {
        Local(stellar_agent_approval_ui::ServeHandle),
        Signed(stellar_agent_approval_remote::RemoteServeHandle),
    }
    impl Listener {
        pub(in crate::commands::approve) async fn shutdown(self) {
            match self {
                Self::Local(handle) => handle.shutdown().await.unwrap(),
                Self::Signed(handle) => handle.shutdown().await.unwrap(),
            }
        }
    }

    pub(in crate::commands::approve) struct Browser {
        client: reqwest::Client,
        address: String,
        origin: String,
        cookie: String,
        proof: Option<String>,
    }
    pub(in crate::commands::approve) fn island(html: &str, id: &str) -> Value {
        let text = html.split(&format!("id=\"{id}\"")).nth(1).unwrap();
        serde_json::from_str(
            text.split_once('>')
                .unwrap()
                .1
                .split("</script>")
                .next()
                .unwrap(),
        )
        .unwrap()
    }
    impl Browser {
        fn new() -> Self {
            Self {
                client: reqwest::Client::builder()
                    .no_proxy()
                    .danger_accept_invalid_certs(true)
                    .redirect(reqwest::redirect::Policy::none())
                    // Every request ends within the bound, so a silent listener fails the test.
                    .timeout(std::time::Duration::from_secs(10))
                    .build()
                    .unwrap(),
                address: String::new(),
                origin: String::new(),
                cookie: String::new(),
                proof: None,
            }
        }
        /// Logs in with the fixture passkey at the signed listener on `address`.
        ///
        /// Requests carry the signed canonical origin, never the listener's
        /// own report of it.
        async fn login_signed(&mut self, address: std::net::SocketAddr) {
            self.address = format!("https://{address}");
            self.origin =
                stellar_agent_core::approval::protected_fixtures::SIGNED_ORIGIN.to_owned();
            let options: Value = self
                .request("POST", "/login/challenge")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let assertion = self.signed_assertion(
                &options,
                0,
                stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID,
            );
            let body = json!({"assertion":{"id":assertion["credential_id_b64url"],"response":{
                "authenticator_data":assertion["authenticator_data_b64url"],"client_data_json":assertion["client_data_json_b64url"],"signature":assertion["signature_der_b64url"]}}});
            let response = self
                .request("POST", "/login/assertion")
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            self.cookie = response.headers()["set-cookie"]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
        }
        pub(in crate::commands::approve) async fn start(
            f: &Fixture,
            signed: bool,
        ) -> (Listener, Self) {
            Self::start_with_context(f, signed, f.context()).await
        }
        pub(in crate::commands::approve) async fn start_with_context(
            f: &Fixture,
            signed: bool,
            context: stellar_agent_approval_ui::DecisionContext,
        ) -> (Listener, Self) {
            let mut browser = Self::new();
            if signed {
                let profile = f.core.authority().load_current().unwrap().profile().clone();
                let remote = profile.remote_approval.as_ref().unwrap();
                let config = stellar_agent_approval_remote::RemoteServeConfig::from_profile(
                    remote.bind.parse().unwrap(),
                    remote,
                    stellar_agent_core::approval::RemoteApprovalAuthority::for_profile(
                        f.core.name(),
                    )
                    .unwrap(),
                    context,
                )
                .await
                .unwrap();
                let handle = stellar_agent_approval_remote::start_remote_serve(config)
                    .await
                    .unwrap();
                browser.login_signed(handle.local_addr()).await;
                (Listener::Signed(handle), browser)
            } else {
                let (sender, _) = tokio::sync::mpsc::unbounded_channel();
                let handle = stellar_agent_approval_ui::start_serve(
                    stellar_agent_approval_ui::ServeConfig::new(
                        "127.0.0.1:0".parse().unwrap(),
                        context,
                        sender,
                        false,
                    ),
                )
                .await
                .unwrap();
                browser.address = format!("http://{}", handle.local_addr());
                browser.origin = format!("http://localhost:{}", handle.local_addr().port());
                let response = browser
                    .request(
                        "GET",
                        &format!("/bootstrap/{}", handle.bootstrap_token_hex()),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200);
                browser.cookie = response.headers()["set-cookie"]
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_owned();
                browser.proof = Some(
                    island(&response.text().await.unwrap(), "session-bootstrap-data")["proof"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                );
                (Listener::Local(handle), browser)
            }
        }
        pub(in crate::commands::approve) fn request(
            &self,
            method: &str,
            path: &str,
        ) -> reqwest::RequestBuilder {
            self.client
                .request(method.parse().unwrap(), format!("{}{path}", self.address))
                .header("host", self.origin.split_once("://").unwrap().1)
                .header("origin", &self.origin)
                .header("cookie", &self.cookie)
        }
        pub(in crate::commands::approve) async fn page(&self, nonce: &str) -> String {
            let response = self
                .request("GET", &format!("/approval/{nonce}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            response.text().await.unwrap()
        }
        pub(in crate::commands::approve) fn action(
            &self,
            nonce: &str,
            csrf: &str,
            action: &str,
            body: &Value,
        ) -> reqwest::RequestBuilder {
            let request = self
                .request("POST", &format!("/approval/{nonce}/{action}"))
                .header("x-stellar-approval-csrf", csrf)
                .json(body);
            match &self.proof {
                Some(proof) => request.header("x-session-proof", proof),
                None => request,
            }
        }
        pub(in crate::commands::approve) fn signed_assertion(
            &self,
            options: &Value,
            count: u32,
            rp: &str,
        ) -> Value {
            let proof = stellar_agent_test_support::webauthn::fixture_authenticator().assert(
                B64.decode(options["challenge"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                &self.origin,
                rp,
                5,
                count,
            );
            json!({"request_id":options["request_id"],"credential_id_b64url":B64.encode(proof.credential_id),
                "authenticator_data_b64url":B64.encode(proof.authenticator_data),"client_data_json_b64url":B64.encode(proof.client_data_json),"signature_der_b64url":B64.encode(proof.signature_der)})
        }
        async fn assertion(&self, nonce: &str, count: u32, rp: &str) -> (String, Value) {
            let page = island(&self.page(nonce).await, "presence-data");
            self.assertion_over(&page, nonce, count, rp).await
        }
        /// [`Self::assertion`] from the data island of a page that is already open. The page of a
        /// blocked request has none.
        async fn assertion_over(
            &self,
            page: &Value,
            nonce: &str,
            count: u32,
            rp: &str,
        ) -> (String, Value) {
            let csrf = page["csrf"].as_str().unwrap().to_owned();
            let response = self
                .action(
                    nonce,
                    &csrf,
                    "challenge",
                    &json!({"consent_view_digest":page["consent_view_digest"]}),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            let options: Value = response.json().await.unwrap();
            assert_eq!(
                options["rp_id"],
                stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID
            );
            (csrf, self.signed_assertion(&options, count, rp))
        }
        /// Posts `action` from the data island of an open page, `bare` or with a fresh assertion,
        /// and returns the HTTP status and the body.
        pub(in crate::commands::approve) async fn decide(
            &self,
            page: &Value,
            action: &str,
            bare: bool,
        ) -> (u16, Value) {
            let (nonce, csrf) = (
                page["nonce"].as_str().unwrap(),
                page["csrf"].as_str().unwrap(),
            );
            let body = if bare {
                json!({})
            } else {
                let view = json!({"consent_view_digest": page["consent_view_digest"]});
                let options = self.action(nonce, csrf, "challenge", &view);
                let options: Value = options.send().await.unwrap().json().await.unwrap();
                self.signed_assertion(&options, 0, options["rp_id"].as_str().unwrap())
            };
            let response = self.action(nonce, csrf, action, &body);
            let response = response.send().await.unwrap();
            (
                response.status().as_u16(),
                response.json::<Value>().await.unwrap(),
            )
        }
        pub(in crate::commands::approve) async fn revoke(&self, nonce: &str) -> reqwest::Response {
            let (csrf, body) = if self.proof.is_some() {
                (
                    island(&self.page(nonce).await, "revoke-data")["csrf"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                    json!({}),
                )
            } else {
                self.assertion(
                    nonce,
                    0,
                    stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID,
                )
                .await
            };
            self.action(nonce, &csrf, "revoke", &body)
                .send()
                .await
                .unwrap()
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn inbox_revocation_persists_through_the_facade() {
        use stellar_agent_core::approval::protected_fixtures::SIGNED_ORIGIN;
        // The child process runs `approve serve --remote` itself.
        let Some((stdout, _)) = crate::common::test_support::capture_within(
            "commands::approve::revoke::tests::inbox_revocation_persists_through_the_facade",
            std::time::Duration::from_secs(60),
        ) else {
            return serve_run_revokes().await;
        };
        assert!(
            stdout.contains(&format!("Remote approval inbox: {SIGNED_ORIGIN}/")),
            "{stdout}"
        );
        for signed in [false, true] {
            let (f, _files) = if signed {
                let (f, files) = signed_fixture();
                (f, Some(files))
            } else {
                (Fixture::new(), None)
            };
            let inbox = std::fs::read(f.core.store_path()).unwrap();
            let sections = f.unchanged_sections();
            let (listener, browser) = Browser::start(&f, signed).await;
            let response = browser.revoke(&f.entry.approval_nonce).await;
            assert_eq!(response.status(), 200);
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["view"]["state"], "revoked");
            assert_eq!(f.view().record.state, ApprovalState::Revoked);
            assert_eq!(f.unchanged_sections(), sections);
            assert_eq!(std::fs::read(f.core.store_path()).unwrap(), inbox);
            assert!(matches!(
                f.store.mint_authorization(f.core.profile(), &f.mint()),
                Err(WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::ApprovalRevoked
                })
            ));
            listener.shutdown().await;
        }
    }

    /// The inbox's revocation of the fixture's entry in `context`.
    fn revoke_in(
        f: &Fixture,
        context: &stellar_agent_approval_ui::DecisionContext,
    ) -> stellar_agent_approval_ui::decision::Outcome {
        use stellar_agent_approval_ui::decision::{Decision, RequestIdentity, apply_decision};
        let nonce = f.entry.approval_nonce.clone();
        apply_decision(context, Decision::Revoke { nonce }, RequestIdentity::Local)
    }

    /// A revocation holds the log only while it writes its row: another
    /// writer opens it afterwards while the inbox stays open.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn another_writer_opens_the_log_after_an_inbox_revocation() {
        use stellar_agent_approval_ui::decision::Outcome;
        let f = Fixture::new();
        mint_audit_key(f.core.name()).await;
        let context = f.serving_context();
        let outcome = revoke_in(&f, &context);
        assert!(matches!(outcome, Outcome::Revocation(_)), "{outcome:?}");
        assert_eq!(f.view().record.state, ApprovalState::Revoked);
        drop(f.keyed_writer());
        let log = std::fs::read_to_string(f.core.audit_path()).unwrap();
        assert_eq!(log.matches("\"approval_revoked\"").count(), 1);
    }

    /// The surfaces a revocation answers on: the command in both formats, and
    /// the inbox over HTTP.
    #[derive(Debug, Clone, Copy)]
    enum Answer {
        Json,
        Table,
        Inbox,
    }

    impl Answer {
        const ALL: [Self; 3] = [Self::Json, Self::Table, Self::Inbox];

        /// Revokes the fixture's entry and returns whether the surface reports
        /// success, with the text it answers.
        async fn revoke(self, f: &Fixture) -> (bool, String) {
            let format = match self {
                Self::Inbox => {
                    let (listener, browser) =
                        Browser::start_with_context(f, false, f.serving_context()).await;
                    let response = browser.revoke(&f.entry.approval_nonce).await;
                    let answer = (response.status() == 200, response.text().await.unwrap());
                    listener.shutdown().await;
                    return answer;
                }
                Self::Json => "json",
                Self::Table => "table",
            };
            crate::common::render::take_rendered_raw_for_test();
            let parsed = Command::try_parse_from([
                "approve",
                "revoke",
                "--id",
                &f.entry.approval_nonce,
                "--profile",
                f.core.name(),
                "--output",
                format,
            ])
            .unwrap();
            let code = super::super::dispatch(parsed.args).await;
            let rendered = crate::common::render::take_rendered_raw_for_test();
            (code == 0, rendered.join("\n"))
        }

        /// The answer's line or field for a queued row.
        fn queued(self) -> &'static str {
            match self {
                Self::Table => "audit_row: queued",
                Self::Json | Self::Inbox => "\"audit_row\":\"queued\"",
            }
        }
    }

    /// The JSON text without whitespace, so one pattern matches both the
    /// command's and the inbox's layout.
    fn compact(text: &str) -> String {
        serde_json::from_str::<Value>(text)
            .map_or_else(|_| text.to_owned(), |value| value.to_string())
    }

    /// Beside a draining holder a revocation takes effect and queues its row,
    /// and its answer says so. A second run writes no row and names none. The
    /// holder then writes the row.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_revocation_beside_a_draining_holder_queues_its_row() {
        for answer in Answer::ALL {
            let f = Fixture::new();
            mint_audit_key(f.core.name()).await;
            let mut holder = f.keyed_writer();
            let outbox =
                crate::common::consent::consent_outbox(f.core.profile(), f.core.name()).unwrap();
            outbox
                .append(&AuditEntry::new_profile_resumed("fixture", true, "queued"))
                .unwrap();
            let (revoked, text) = answer.revoke(&f).await;
            assert!(revoked, "{answer:?}: {text}");
            assert!(
                compact(&text).contains(answer.queued()),
                "{answer:?}: {text}"
            );
            assert_eq!(f.view().record.state, ApprovalState::Revoked);
            let queue = std::fs::read(outbox.path()).unwrap();
            // The page of a revoked request offers no second revocation.
            let again = match answer {
                Answer::Inbox => Answer::Json,
                command => command,
            };
            let (revoked, text) = again.revoke(&f).await;
            assert!(revoked, "{answer:?}: {text}");
            assert!(!text.contains("audit_row"), "{answer:?}: {text}");
            assert_eq!(std::fs::read(outbox.path()).unwrap(), queue);
            assert_eq!(holder.drain_outbox().unwrap(), 2);
            let log = std::fs::read_to_string(f.core.audit_path()).unwrap();
            let row: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
            assert_eq!(row["kind"], "approval_revoked");
            assert_eq!(
                row["origin"],
                if matches!(answer, Answer::Inbox) {
                    "serve"
                } else {
                    "cli"
                }
            );
        }
    }

    /// When neither the log nor the outbox takes the row, the approval is
    /// revoked, and the answer names the code and the cause of the failure: a
    /// failed write to the outbox, or a full one.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_revocation_without_a_row_names_the_cause() {
        use stellar_agent_core::audit_log::outbox::{MAX_OUTBOX_ROWS, test_seam};
        for (queued, code, cause) in [
            (0, "audit.chain_key_unavailable", "cannot be audited"),
            (
                MAX_OUTBOX_ROWS,
                "audit.outbox_full",
                "the audit outbox holds ",
            ),
        ] {
            for answer in Answer::ALL {
                let f = Fixture::new();
                mint_audit_key(f.core.name()).await;
                let mut holder = f.keyed_writer();
                let outbox =
                    crate::common::consent::consent_outbox(f.core.profile(), f.core.name())
                        .unwrap();
                for _ in 0..queued {
                    outbox
                        .append(&AuditEntry::new_profile_resumed("fixture", true, "queued"))
                        .unwrap();
                }
                if queued == 0 {
                    test_seam::arm_partial_write(outbox.path(), 5);
                }
                let (revoked, text) = answer.revoke(&f).await;
                test_seam::disarm(outbox.path());
                assert!(!revoked, "{answer:?}: {text}");
                for part in [
                    code,
                    "The approval record is revoked, but its audit row cannot be appended: ",
                    cause,
                    ". Retrying does not repair the audit row.",
                ] {
                    assert!(text.contains(part), "{answer:?} {part}: {text}");
                }
                assert_eq!(f.view().record.state, ApprovalState::Revoked);
                assert_eq!(holder.drain_outbox().unwrap(), queued);
            }
        }
    }

    /// A payment proves its audit log ready before it signs. That proof drains
    /// the queued revocation row and stands.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_payment_after_a_queued_revocation_passes_the_outbox_check() {
        let f = Fixture::from_core(ProtectedConsentFixture::new("revocation-then-payment"));
        let name = f.core.name();
        mint_audit_key(name).await;
        let holder = f.keyed_writer();
        let (revoked, text) = Answer::Json.revoke(&f).await;
        assert!(revoked, "{text}");
        assert!(compact(&text).contains(Answer::Json.queued()), "{text}");
        drop(holder);
        let ready = stellar_agent_network::checked::audit_readiness::audit_readiness(
            f.core.profile(),
            name,
        );
        assert!(ready.is_ok(), "{ready:?}");
        let log = std::fs::read_to_string(f.core.audit_path()).unwrap();
        assert_eq!(log.matches("\"approval_revoked\"").count(), 1);
    }

    /// Revokes through the listener that `serve::run` starts and installs.
    async fn serve_run_revokes() {
        let (f, _files) = signed_fixture();
        mint_audit_key(f.core.name()).await;
        let parsed = Command::try_parse_from([
            "approve",
            "serve",
            "--remote",
            "--confirm-remote-exposure",
            "--profile",
            f.core.name(),
        ])
        .unwrap();
        let Some(super::super::ApproveSubcommand::Serve(args)) = parsed.args.subcommand else {
            panic!("serve arguments")
        };
        // The listener binds port 0; its bound address comes from the test seam.
        let browser = async {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let address = loop {
                if let Some(address) = crate::common::presence::bound_listener::take() {
                    break address;
                }
                assert!(std::time::Instant::now() < deadline, "serve binds");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            };
            let mut browser = Browser::new();
            browser.login_signed(address).await;
            let response = browser.revoke(&f.entry.approval_nonce).await;
            assert_eq!(response.status(), 200);
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["view"]["state"], "revoked");
        };
        tokio::select! {
            exit = super::super::serve::run(args) => panic!("serve exits with {exit}"),
            () = browser => {}
        }
        assert_eq!(f.view().record.state, ApprovalState::Revoked);
    }

    /// The exclusive policy-state guard of `f`'s window-state entry, as a
    /// writer takes it.
    fn window_writer(
        f: &Fixture,
    ) -> impl Fn() -> Result<WindowStoreLock, stellar_agent_core::policy::state_lock::StateLockError>
    + Send
    + 'static {
        let path = f.store.path().to_path_buf();
        let key = f.core.profile().policy_window_state_key_id.clone();
        move || WindowStoreLock::acquire_for(&path, &key)
    }

    /// A writer that holds the policy-state lock before a signed-origin
    /// revocation makes it answer the retriable busy body. The challenge,
    /// the counter, the session, the pending store and the durable record
    /// stay byte-identical, and the same body then revokes.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_busy_revocation_changes_nothing_and_retries() {
        use stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID;
        let (f, _files) = signed_fixture();
        let (listener, browser) = Browser::start(&f, true).await;
        let Listener::Signed(handle) = &listener else {
            panic!("a signed listener")
        };
        let nonce = f.entry.approval_nonce.clone();
        let (csrf, body) = browser.assertion(&nonce, 1, SIGNED_RP_ID).await;
        let credentials =
            stellar_agent_core::approval::RemoteApprovalAuthority::for_profile(f.core.name())
                .unwrap()
                .credentials_path()
                .to_owned();
        let snapshot = || {
            (
                f.bytes(),
                std::fs::read(f.core.store_path()).unwrap(),
                std::fs::read(&credentials).ok(),
                handle
                    .session_for_test()
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|session| session.session_id.to_hex()),
            )
        };
        let before = snapshot();

        let writer = window_writer(&f)().unwrap();
        let response = browser
            .action(&nonce, &csrf, "revoke", &body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 503);
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({
                "error": "store_busy",
                "message": stellar_agent_approval_ui::STORE_BUSY_MESSAGE,
                "retriable": true,
            })
        );
        assert_eq!(snapshot(), before);
        drop(writer);

        let response = browser
            .action(&nonce, &csrf, "revoke", &body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.json::<Value>().await.unwrap()["view"]["state"],
            "revoked"
        );
        assert_eq!(f.view().record.state, ApprovalState::Revoked);
        listener.shutdown().await;
    }

    /// A writer that tries the policy-state lock after a signed-origin
    /// revocation consumed its challenge and recorded its counter cannot
    /// take it. When it takes the lock after the response, the durable
    /// record is already revoked.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_writer_waits_for_the_durable_revocation() {
        use std::sync::mpsc;
        use stellar_agent_approval_ui::decision::revoke_hook;
        use stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID;
        use stellar_agent_core::policy::state_lock::StateLockError;
        let (f, _files) = signed_fixture();
        let (listener, browser) = Browser::start(&f, true).await;
        let nonce = f.entry.approval_nonce.clone();
        let (csrf, body) = browser.assertion(&nonce, 1, SIGNED_RP_ID).await;
        let (go, start) = mpsc::channel::<()>();
        let (report, attempt) = mpsc::channel::<Result<(), StateLockError>>();
        let (release, released) = mpsc::channel::<()>();
        let writer = window_writer(&f);
        let (name, profile, record) = (
            f.core.name().to_owned(),
            f.core.profile().clone(),
            nonce.clone(),
        );
        let thread = std::thread::spawn(move || {
            start.recv().unwrap();
            report.send(writer().map(drop)).unwrap();
            released.recv().unwrap();
            let lock = writer().unwrap();
            let state = ApprovalStatus::new(&PersistedWindowStore::for_profile(&name), &profile)
                .find_by_nonce(&record)
                .unwrap()
                .unwrap()
                .record
                .state;
            drop(lock);
            state
        });
        let (seen, observed) = mpsc::channel();
        revoke_hook::install(move || {
            go.send(()).unwrap();
            seen.send(attempt.recv().unwrap()).unwrap();
        });

        let response = browser
            .action(&nonce, &csrf, "revoke", &body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(observed.recv().unwrap(), Err(StateLockError::WriterLocked));
        release.send(()).unwrap();
        assert_eq!(thread.join().unwrap(), ApprovalState::Revoked);
        listener.shutdown().await;
    }

    pub(in crate::commands::approve) const BLOCKED: &str =
        "Blocked. This request can no longer be approved.";

    /// The page of a blocked request says so and holds nothing of the request.
    pub(in crate::commands::approve) fn assert_blocked_page(html: &str, nonce: &str) {
        for shown in ["<h1>Request blocked</h1>", BLOCKED, "href=\"/inbox\""] {
            assert!(html.contains(shown), "{shown}: {html}");
        }
        for absent in ["<script", "<button", "revoke-note", nonce] {
            assert!(!html.contains(absent), "{absent}: {html}");
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn revocation_control_matches_record_eligibility() {
        for signed in [false, true] {
            let (f, _files) = if signed {
                let (f, files) = signed_fixture();
                (f, Some(files))
            } else {
                (Fixture::new(), None)
            };
            let (listener, browser) = Browser::start(&f, signed).await;
            let html = browser.page(&f.entry.approval_nonce).await;
            for marker in [
                "id=\"presence-reject\"",
                "id=\"revoke-btn\"",
                r#"<p id="revoke-note">Reject and Block both refuse this request. Block also closes its record in the wallet, so that it can never be approved. Nothing is approved yet.</p>"#,
                "id=\"revoke-data\"",
                "/static/revoke.js",
                "/static/revoke.css",
            ] {
                assert!(html.contains(marker), "{marker}");
            }
            assert_eq!(
                island(&html, "revoke-data")["nonce"],
                f.entry.approval_nonce
            );
            for (path, source) in [
                (
                    "/static/revoke.js",
                    include_str!("../../../../stellar-agent-approval-ui/src/web/revoke.js"),
                ),
                (
                    "/static/revoke.css",
                    include_str!("../../../../stellar-agent-approval-ui/src/web/revoke.css"),
                ),
            ] {
                let response = browser.request("GET", path).send().await.unwrap();
                assert_eq!(response.status(), 200);
                assert_eq!(response.text().await.unwrap(), source);
            }
            let nonce = &f.entry.approval_nonce;
            assert!(!html.contains(BLOCKED), "{html}");
            let open = island(&html, "presence-data");
            let response = browser.revoke(nonce).await;
            assert_eq!(response.status(), 200);
            assert_eq!(f.view().record.state, ApprovalState::Revoked);
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["message"], BLOCKED);

            assert_blocked_page(&browser.page(nonce).await, nonce);

            // A page that was open before the block can still post. The loopback page posts a block
            // and a rejection alone; every other request carries an assertion.
            let (status, body) = browser.decide(&open, "revoke", !signed).await;
            assert_eq!((status, &body["message"]), (200, &json!(BLOCKED)));
            let (status, body) = browser.decide(&open, "assertion", false).await;
            assert_eq!(
                (status, body),
                (200, json!({"status": "revoked", "message": BLOCKED}))
            );
            assert!(f.view().record.consent.is_none());
            let (status, body) = browser.decide(&open, "reject", !signed).await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(body["status"], "rejected");
            assert_eq!(
                body["message"],
                "Rejected. The wallet does not carry out this request."
            );
            assert_eq!(f.view().record.state, ApprovalState::Revoked);
            listener.shutdown().await;
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn revocation_authentication_matrix() {
        for signed in [false, true] {
            let (f, _files) = if signed {
                let (f, files) = signed_fixture();
                (f, Some(files))
            } else {
                (Fixture::new(), None)
            };
            let (listener, browser) = Browser::start(&f, signed).await;
            let nonce = &f.entry.approval_nonce;
            let csrf = island(&browser.page(nonce).await, "revoke-data")["csrf"]
                .as_str()
                .unwrap()
                .to_owned();
            let before = f.bytes();
            let audit = std::fs::read(f.core.audit_path()).unwrap();
            for header in ["cookie", "x-stellar-approval-csrf", "x-session-proof"] {
                if signed && header == "x-session-proof" {
                    continue;
                }
                for value in [None, Some("invalid")] {
                    let (csrf, assertion) = if signed {
                        browser
                            .assertion(
                                nonce,
                                0,
                                stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID,
                            )
                            .await
                    } else {
                        (csrf.clone(), json!({}))
                    };
                    let mut request = browser
                        .action(nonce, &csrf, "revoke", &assertion)
                        .build()
                        .unwrap();
                    request.headers_mut().remove(header);
                    if let Some(value) = value {
                        request.headers_mut().insert(header, value.parse().unwrap());
                    }
                    assert!(
                        !browser
                            .client
                            .execute(request)
                            .await
                            .unwrap()
                            .status()
                            .is_success(),
                        "{signed}/{header}/{value:?}"
                    );
                    assert_eq!(f.bytes(), before);
                    assert_eq!(std::fs::read(f.core.audit_path()).unwrap(), audit);
                }
            }
            if signed {
                assert!(
                    !browser
                        .action(nonce, &csrf, "revoke", &json!({}))
                        .send()
                        .await
                        .unwrap()
                        .status()
                        .is_success()
                );
                let (csrf, body) = browser
                    .assertion(
                        nonce,
                        0,
                        stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID,
                    )
                    .await;
                assert!(
                    !browser
                        .action("another-nonce", &csrf, "revoke", &body)
                        .send()
                        .await
                        .unwrap()
                        .status()
                        .is_success()
                );
                assert_eq!(f.bytes(), before);
                assert_eq!(
                    browser
                        .action(nonce, &csrf, "revoke", &body)
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    200
                );
                let after = f.bytes();
                assert!(
                    !browser
                        .action(nonce, &csrf, "revoke", &body)
                        .send()
                        .await
                        .unwrap()
                        .status()
                        .is_success()
                );
                assert_eq!(f.bytes(), after);
            }
            listener.shutdown().await;
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn signed_revocation_keeps_origin_policy_and_counter_checks() {
        use stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID;
        let (mut f, _files) = signed_fixture();
        let (listener, browser) = Browser::start(&f, true).await;
        let nonce = f.entry.approval_nonce.clone();
        let before = f.bytes();
        for header in ["host", "origin"] {
            for value in [
                None,
                Some("https://untrusted.example.invalid"),
                Some("approve.example.invalid"),
            ] {
                let (csrf, assertion) = browser.assertion(&nonce, 0, SIGNED_RP_ID).await;
                let mut request = browser
                    .action(&nonce, &csrf, "revoke", &assertion)
                    .build()
                    .unwrap();
                request.headers_mut().remove(header);
                if let Some(value) = value {
                    request.headers_mut().insert(header, value.parse().unwrap());
                }
                assert!(
                    !browser
                        .client
                        .execute(request)
                        .await
                        .unwrap()
                        .status()
                        .is_success()
                );
                assert_eq!(f.bytes(), before);
            }
        }
        let (csrf, body) = browser.assertion(&nonce, 0, "wrong.example.invalid").await;
        assert!(
            !browser
                .action(&nonce, &csrf, "revoke", &body)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        assert_eq!(f.bytes(), before);
        let credentials =
            stellar_agent_core::approval::RemoteApprovalAuthority::for_profile(f.core.name())
                .unwrap()
                .credentials_path()
                .to_owned();
        let open = island(&browser.page(&nonce).await, "presence-data");
        for (count, accepted) in [
            (0, true),
            (0, true),
            (2, true),
            (2, false),
            (1, false),
            (0, false),
            (3, true),
        ] {
            let (csrf, body) = browser
                .assertion_over(&open, &nonce, count, SIGNED_RP_ID)
                .await;
            let bytes = std::fs::read(&credentials).unwrap();
            let response = browser
                .action(&nonce, &csrf, "revoke", &body)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().is_success(), accepted, "counter {count}");
            let after = std::fs::read(&credentials).unwrap();
            if !accepted {
                assert_eq!(after, bytes);
            }
            assert!(
                !browser
                    .action(&nonce, &csrf, "revoke", &body)
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .is_success()
            );
            assert_eq!(std::fs::read(&credentials).unwrap(), after);
        }
        // A second entry holds the other outstanding challenge. Both
        // assertions verify under the policy the listener holds.
        let second = f.core.payment(300_000);
        PendingApprovalStore::open(f.core.store_path())
            .unwrap()
            .insert(second.clone(), second.created_at_unix_ms)
            .unwrap();
        // Its own durable record makes the removal refusal a policy refusal,
        // not a missing record.
        open_record(&f.store, f.core.profile(), &second, "revocation-second");
        let (stale_csrf, stale) = browser.assertion_over(&open, &nonce, 4, SIGNED_RP_ID).await;
        let (removed_csrf, removed) = browser
            .assertion(&second.approval_nonce, 5, SIGNED_RP_ID)
            .await;
        let fixture = stellar_agent_test_support::webauthn::fixture_authenticator();
        let other = stellar_agent_test_support::webauthn::TestAuthenticator::from_seed(
            [7; 32],
            vec![7; 16],
        );
        let bytes = f.bytes();
        // A new pin and digest leave the listener stale; the credential stays current.
        f.core
            .sign_signed_origin_policy(&[&fixture, &other], &[9; 32]);
        let response = browser
            .action(&nonce, &stale_csrf, "revoke", &stale)
            .send()
            .await
            .unwrap();
        assert!(!response.status().is_success(), "stale listener");
        assert_eq!(f.bytes(), bytes);
        // The policy then names only the other credential.
        f.core.sign_signed_origin_policy(&[&other], &[9; 32]);
        let response = browser
            .action(&second.approval_nonce, &removed_csrf, "revoke", &removed)
            .send()
            .await
            .unwrap();
        // A session whose credential the current policy omits fails
        // authentication, so the refusal precedes the durable lookup; a
        // missing record answers 409 with `approval.not_found`.
        let status = response.status();
        let refusal = response.text().await.unwrap();
        assert_eq!((status.as_u16(), refusal.as_str()), (404, ""));
        assert_eq!(f.bytes(), bytes);
        assert_eq!(
            ApprovalStatus::new(&f.store, f.core.profile())
                .find_by_nonce(&second.approval_nonce)
                .unwrap()
                .unwrap()
                .record
                .state,
            ApprovalState::Pending
        );
        listener.shutdown().await;
    }

    /// The link formatter yields the signed origin's token-free page link,
    /// and the served link redirects to that page alone.
    ///
    /// The ceremony prints through `eprintln!` with no capturable writer;
    /// `cli/tests/cli/presence.rs:872` guards the printed line.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn revocation_link_formatter_and_served_location_use_the_signed_origin() {
        let (f, _files) = signed_fixture();
        let (listener, browser) = Browser::start(&f, true).await;
        let Listener::Signed(handle) = &listener else {
            panic!("signed listener")
        };
        use stellar_agent_core::approval::protected_fixtures::SIGNED_ORIGIN;
        let nonce = &f.entry.approval_nonce;
        // The line the ceremony prints, from the listener's public origin.
        let link = crate::common::presence::signed_approval_link(handle.public_origin(), nonce);
        assert_eq!(link, format!("{SIGNED_ORIGIN}/approvals/{nonce}"));
        assert!(!link.contains(&handle.local_addr().to_string()));
        assert!(!link.contains('?'));
        // The served link names the selected page alone, whatever forwarding
        // headers the request carries.
        let path = link.strip_prefix(SIGNED_ORIGIN).unwrap();
        for forwarded in [None, Some("untrusted.example.invalid")] {
            let mut request = browser.request("GET", path);
            if let Some(host) = forwarded {
                request = request
                    .header("x-forwarded-host", host)
                    .header("forwarded", format!("host={host}"));
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 307);
            assert_eq!(
                response.headers()["location"].to_str().unwrap(),
                format!("/approval/{nonce}")
            );
        }
        listener.shutdown().await;
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn revocation_status_is_revoked_and_read_only() {
        let f = Fixture::new();
        let access = f.access();
        RevocationAccess::revoke(&access, &f.entry.approval_nonce, Surface::Cli, None).unwrap();
        f.clock.set(f.entry.expires_at_unix_ms);
        let bytes = f.bytes();
        let audit = std::fs::read(f.core.audit_path()).unwrap();
        for _ in 0..3 {
            let view = RevocationAccess::lookup(&access, &f.entry.approval_nonce).unwrap();
            assert_eq!(view.state, "revoked");
            assert!(view.expired);
            assert_eq!(f.bytes(), bytes);
            assert_eq!(std::fs::read(f.core.audit_path()).unwrap(), audit);
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn revocation_results_expose_no_consent_payload() {
        let mut f = Fixture::new();
        f.consent();
        let access = f.access();
        let before = f.view();
        let payload = before.record.consent.unwrap().payload.unwrap();
        let view =
            RevocationAccess::revoke(&access, &f.entry.approval_nonce, Surface::Cli, None).unwrap();
        let mut hostile = view.clone();
        hostile.state = "pending\nforged\u{1b}[31m".to_owned();
        let escaped = render_view(&hostile);
        assert_eq!(escaped.lines().count(), 7);
        hostile.audit_row = Some(OperatorRowOutcome::Queued.label());
        assert_eq!(
            render_view(&hostile),
            format!("{escaped}\naudit_row: queued")
        );
        assert!(!escaped.contains('\u{1b}'));
        let output = format!(
            "{}{}{}",
            serde_json::to_string(&view).unwrap(),
            render_view(&view),
            std::fs::read_to_string(f.core.audit_path())
                .unwrap()
                .lines()
                .last()
                .unwrap()
        );
        for secret in [
            B64.encode(payload.attestation),
            payload.receipt.credential_id_b64url(),
            f.entry.approval_nonce.clone(),
        ] {
            assert!(!output.contains(&secret));
        }
        let keys: Vec<_> = serde_json::to_value(view)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(
            keys,
            [
                "closed_at_ms",
                "consent_at_ms",
                "execution_expires_at_ms",
                "expired",
                "revoked_at_ms",
                "state",
                "waiting_expires_at_ms"
            ]
        );
    }
}
