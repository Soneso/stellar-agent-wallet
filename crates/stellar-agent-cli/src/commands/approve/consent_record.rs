//! Commits the consent of a protected value approval to the window when the inbox decides it.

use stellar_agent_approval_ui::decision::{ConsentRecording, ConsentRowSource, VerifiedConsent};
use stellar_agent_core::approval::witness::ApprovedKind;
use stellar_agent_core::audit_log::EvidenceReservation;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::Profile;
use stellar_agent_network::operation_entry::{
    ConsentAdmission, commit_consent, witnessed_completion, witnessed_publication_completion,
};
use stellar_agent_network::policy_state::{ConsentPayload, ConsentRow, PersistedWindowStore};

pub(super) struct DurableConsents {
    store: PersistedWindowStore,
    profile: Profile,
    name: String,
}

impl DurableConsents {
    pub(super) fn new(name: &str, profile: &Profile) -> Self {
        Self {
            store: PersistedWindowStore::for_profile(name),
            profile: profile.clone(),
            name: name.to_owned(),
        }
    }
}

impl DurableConsents {
    /// Reacquires the evidence slot of `entry` when its kind is published.
    ///
    /// `skip_committed` ends the check for a record that already holds consent.
    fn check(
        &self,
        entry: &stellar_agent_core::approval::PendingApproval,
        skip_committed: bool,
    ) -> Result<Option<EvidenceReservation>, WalletError> {
        let record =
            stellar_agent_network::policy_state::ApprovalStatus::new(&self.store, &self.profile)
                .find_by_nonce(&entry.approval_nonce)
                .map_err(stellar_agent_network::operation_entry::operation_refusal)?
                .ok_or_else(|| {
                    WalletError::Approval(stellar_agent_core::ApprovalFailure::NotFound {
                        detail: "no durable approval record for that approval ID".to_owned(),
                    })
                })?
                .record;
        if (skip_committed && record.consent.is_some()) || !self.publishes(record.kind) {
            return Ok(None);
        }
        ConsentAdmission::reacquire(
            &self.store,
            &self.profile,
            record.operation_id,
            &record.facts(),
            &crate::common::consent::consent_outbox(&self.profile, &self.name)?,
        )
        .map(Some)
    }
}

impl ConsentRecording for DurableConsents {
    fn mark_inbox(
        &self,
        views: &mut [stellar_agent_core::approval::PendingApprovalView],
    ) -> Result<(), WalletError> {
        stellar_agent_network::policy_state::ApprovalStatus::new(&self.store, &self.profile)
            .inbox_states(views)
            .map(drop)
            .map_err(stellar_agent_network::operation_entry::operation_refusal)
    }

    fn check_revocation(&self, nonce: &str) -> Result<(), WalletError> {
        use stellar_agent_network::policy_state::{ApprovalState, ApprovalStatus};
        let view = ApprovalStatus::new(&self.store, &self.profile)
            .find_by_nonce(nonce)
            .map_err(stellar_agent_network::operation_entry::operation_refusal)?;
        if view.is_some_and(|view| view.record.state == ApprovalState::Revoked) {
            return Err(WalletError::Approval(
                stellar_agent_core::ApprovalFailure::revoked(),
            ));
        }
        Ok(())
    }

    fn has_protected_origin(&self, nonce: &str) -> Result<bool, WalletError> {
        stellar_agent_network::policy_state::ApprovalStatus::new(&self.store, &self.profile)
            .states_by_nonce()
            .map(|states| states.contains_key(nonce))
            .map_err(stellar_agent_network::operation_entry::operation_refusal)
    }

    /// Takes no window lock and no audit writer: the slot goes through the keyed outbox.
    fn precheck(
        &self,
        entry: &stellar_agent_core::approval::PendingApproval,
    ) -> Result<Option<EvidenceReservation>, WalletError> {
        self.check(entry, false)
    }

    /// A record that already holds consent needs no slot: [`Self::complete`] finds the commit.
    fn precheck_completion(
        &self,
        entry: &stellar_agent_core::approval::PendingApproval,
    ) -> Result<(), WalletError> {
        self.check(entry, true).map(drop)
    }

    fn publishes(&self, kind: ApprovedKind) -> bool {
        self.profile.protection_requirements().is_protected()
            && stellar_agent_network::policy_state::approvals::delivery_enforced(&self.name, kind)
    }

    /// Commits the consent under the window lock alone. The commit checks the witness against the
    /// record.
    ///
    /// A verified publication needs a durable record. A consent without a record and without a
    /// publication succeeds and writes nothing.
    fn complete(&self, consent: VerifiedConsent, row: ConsentRowSource) -> Result<(), WalletError> {
        let payload = ConsentPayload::new(
            consent.attestation,
            consent.receipt,
            consent.process_uid,
            match row {
                ConsentRowSource::Written => ConsentRow::Written,
                ConsentRowSource::Recovered => ConsentRow::Recovered,
            },
        );
        if let Some(publication) = &consent.publication {
            let completion = witnessed_publication_completion(
                &self.store,
                &self.profile,
                consent.witness,
                payload,
                publication,
            )?;
            return commit_consent(&self.store, &self.profile, &completion).map(drop);
        }
        match witnessed_completion(&self.store, &self.profile, consent.witness, payload)? {
            Some(completion) => commit_consent(&self.store, &self.profile, &completion).map(drop),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]

    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use stellar_agent_approval_ui::decision::{
        Decision, Outcome, RequestIdentity, RevocationAccess, apply_decision, presence_approve,
    };
    use stellar_agent_core::approval::witness::ApprovedKind;
    use stellar_agent_core::approval::{
        APPROVED_MESSAGE, ConsentAudit, ConsentAuthorization, PendingApproval,
        PendingApprovalStore, Surface, approval_view_digest, attest::attest_and_persist_with_row,
        attest_and_persist, protected_fixtures::ATTESTATION_KEY,
    };
    use stellar_agent_core::policy::state_lock::{
        WindowStoreReadLock, lock_requests, window_lock_path,
    };
    use stellar_agent_network::checked::CheckedPrecondition;
    use stellar_agent_network::policy_state::approvals::{
        ConsentDeliveryV1, ConsentEvidenceEnforcementGuard, UnreadableSiblingProfile,
    };
    use stellar_agent_network::policy_state::store::commit_faults::{
        COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault,
        observe_commit,
    };
    use stellar_agent_network::policy_state::{RowProvenance, WindowStoreError};

    use super::super::revoke::tests::{
        Browser, Fixture, assert_blocked_page, island, mint_audit_key, signed_fixture,
        signed_fixture_of,
    };
    use super::{ConsentRecording as _, DurableConsents};
    use crate::common::unenforced_fixture::listed_kinds;

    /// The guards of a published consent.
    type Published = (
        ConsentEvidenceEnforcementGuard,
        Option<UnreadableSiblingProfile>,
    );

    /// Publishes `f`'s consents of its kind: the scoped kind capability, an
    /// unreadable sibling profile unless the scope is `ready`, a keyed log
    /// with initialized evidence, and a keyed serving writer.
    async fn publish(f: &mut Fixture, ready: bool) -> Published {
        mint_audit_key(f.core.name()).await;
        f.keyed_writer().initialize_consent_evidence().unwrap();
        f.keyed = true;
        (
            ConsentEvidenceEnforcementGuard::new(f.core.name(), f.kind),
            (!ready).then(UnreadableSiblingProfile::plant),
        )
    }

    /// The direct delivery of `f`'s record.
    fn direct(f: &Fixture) -> Option<ConsentDeliveryV1> {
        Some(ConsentDeliveryV1::direct_anchored(f.view().record.id))
    }

    /// Fills `f`'s evidence scope with `count` foreign reservations.
    fn fill(f: &Fixture, count: usize) {
        crate::common::approval_fixture::seed_foreign_evidence(
            f.core.profile(),
            f.core.name(),
            0xee,
            count,
        );
    }

    /// The challenge options of `nonce` through `browser`, and the page's
    /// CSRF token.
    async fn challenge(browser: &Browser, nonce: &str) -> (Value, String) {
        let page = island(&browser.page(nonce).await, "presence-data");
        let csrf = page["csrf"].as_str().unwrap().to_owned();
        let options = browser
            .action(
                nonce,
                &csrf,
                "challenge",
                &json!({"consent_view_digest": page["consent_view_digest"]}),
            )
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        (options, csrf)
    }

    /// Answers `options` with the fixture passkey and returns the HTTP
    /// status, the response body and the assertion.
    async fn assert_once(
        browser: &Browser,
        nonce: &str,
        options: &Value,
        csrf: &str,
    ) -> (u16, Value, Value) {
        let assertion = browser.signed_assertion(options, 0, options["rp_id"].as_str().unwrap());
        let (status, body) = answer(browser, nonce, csrf, &assertion).await;
        (status, body, assertion)
    }

    /// Posts `assertion` and returns the HTTP status and the response body.
    async fn answer(browser: &Browser, nonce: &str, csrf: &str, assertion: &Value) -> (u16, Value) {
        let response = browser
            .action(nonce, csrf, "assertion", assertion)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// The state an attestation by another handle leaves when that handle
    /// stops before the durable consent: the entry attested through the
    /// production attester with its row, and the record without consent.
    fn attested_without_consent(f: &Fixture) -> PendingApproval {
        let policy = f.core.current_policy();
        let mut store = PendingApprovalStore::open(f.core.store_path()).unwrap();
        attest_and_persist(
            &mut store,
            &f.entry,
            &ATTESTATION_KEY,
            &f.core.binding(),
            Surface::Serve,
            ConsentAudit::Writer(&mut f.core.audit_writer()),
            ConsentAuthorization::Presence {
                presence: f.core.presence(&f.entry, &policy),
                policy: &policy,
            },
            |_, _| Err("no toolset grant in a mainnet consent".to_owned()),
        )
        .unwrap();
        store.get(&f.entry.approval_nonce).unwrap().clone()
    }

    /// The state a strict `approve --id` leaves when it stops before the
    /// durable consent: the entry attested with its anchored row and its
    /// publication handoff, and the record without consent.
    fn strictly_attested_without_consent(f: &Fixture) -> PendingApproval {
        let policy = f.core.current_policy();
        let mut store = PendingApprovalStore::open(f.core.store_path()).unwrap();
        let mut writer = if f.keyed {
            f.keyed_writer()
        } else {
            f.core.audit_writer()
        };
        let (_, reference) = attest_and_persist_with_row(
            &mut store,
            &f.entry,
            &ATTESTATION_KEY,
            &f.core.binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Presence {
                presence: f.presence(),
                policy: &policy,
            },
            |_, _| Err("no toolset grant in a mainnet consent".to_owned()),
        )
        .unwrap();
        assert!(reference.is_none(), "the direct writer anchors the row");
        store.get(&f.entry.approval_nonce).unwrap().clone()
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn durable_consents_uses_shared_completion_refusal() {
        use stellar_agent_network::operation_entry::consent_test_seam::{Stage, refuse_once};
        let mut f = Fixture::new();
        let _published = publish(&mut f, true).await;
        for _ in 0..2 {
            let fault = refuse_once(f.core.name(), Stage::Completion);
            assert_eq!(approve(&f, &f.entry), Outcome::Unavailable);
            assert!(fault.was_used());
            assert!(f.view().record.consent.is_none());
            let pending = PendingApprovalStore::open(f.core.store_path()).unwrap();
            assert!(
                pending
                    .get(&f.entry.approval_nonce)
                    .unwrap()
                    .consent_publication
                    .is_some()
            );
            assert_eq!(attested_rows(&f), 1);
        }
    }

    /// An approve beside a draining holder queues its row with the evidence
    /// reservation of its record, so the drain proves the exact delivery that
    /// the committed consent names.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn an_approve_beside_a_draining_holder_reserves_its_delivery() {
        let mut f = Fixture::new();
        let _published = publish(&mut f, true).await;
        let mut holder = f.keyed_writer();
        let outcome = presence_approve(&f.serving_context(), &f.core, &f.entry);
        assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
        assert_eq!(attested_rows(&f), 0, "the row waits for the holder");
        let record = f.view().record;
        let consent = record.consent.unwrap();
        assert_eq!(consent.delivery, Some(ConsentDeliveryV1::queued(record.id)));
        let reference = consent.payload.unwrap().outbox_row.unwrap();
        crate::common::approval_fixture::assert_last_queued_row(&f.core.audit_path(), &reference);
        assert_eq!(holder.drain_outbox().unwrap(), 1);
        assert_eq!(attested_rows(&f), 1);
        assert!(
            holder
                .outbox_evidence()
                .unwrap()
                .unwrap()
                .contains_delivered(&record.id, &reference)
        );
    }

    /// The window file's bytes.
    fn window(f: &Fixture) -> Vec<u8> {
        std::fs::read(f.store.path()).unwrap()
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn inbox_precheck_requires_a_real_record_in_both_listeners() {
        for signed in [false, true] {
            let (mut f, _tls) = if signed {
                let (f, tls) = signed_fixture();
                (f, Some(tls))
            } else {
                (Fixture::new(), None)
            };
            f.entry = f.core.payment(300_000);
            PendingApprovalStore::open(f.core.store_path())
                .unwrap()
                .insert(f.entry.clone(), f.entry.created_at_unix_ms)
                .unwrap();
            let before = window(&f);
            let (listener, browser) = Browser::start(&f, signed).await;
            let page = browser.page(&f.entry.approval_nonce).await;
            let data = island(&page, "presence-data");
            let response = browser
                .action(
                    &f.entry.approval_nonce,
                    data["csrf"].as_str().unwrap(),
                    "challenge",
                    &json!({"consent_view_digest": data["consent_view_digest"]}),
                )
                .send()
                .await
                .unwrap();
            let status = response.status();
            let body: Value = response.json().await.unwrap();
            assert_eq!(status, 200);
            assert_eq!(
                body["status"], "not_found",
                "real durable precheck refuses before a challenge: {body}"
            );
            assert!(body.get("challenge").is_none());
            assert_eq!(window(&f), before);
            assert_eq!(attested_rows(&f), 0);
            listener.shutdown().await;
        }
    }

    /// Approves `entry` through the context `serve` installs, under a fresh
    /// verified presence, as the loopback inbox's assertion route does.
    fn approve(f: &Fixture, entry: &PendingApproval) -> Outcome {
        presence_approve(&f.context(), &f.core, entry)
    }

    /// The approval rows naming `f`'s entry in its audit log.
    fn attested_rows(f: &Fixture) -> usize {
        std::fs::read_to_string(f.core.audit_path())
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains("\"approval_attested\""))
            .count()
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn retained_testnet_origin_refuses_public_ordinary_consent() {
        use stellar_agent_core::approval::{
            ApprovalContext, protected_fixtures::ProtectedConsentFixture,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        for attested in [false, true] {
            let f = Fixture::from_core_of(
                ProtectedConsentFixture::on_chain("retained-local", Caip2::Testnet),
                ApprovedKind::Payment,
            );
            if attested {
                assert!(matches!(approve(&f, &f.entry), Outcome::Attested { .. }));
            }
            let mut encoded = serde_json::to_value(f.core.profile()).unwrap();
            encoded["protections"] = json!("standard");
            encoded["version"] = json!(2);
            let profile = serde_json::from_value(encoded).unwrap();
            stellar_agent_core::profile::loader::save(f.core.name(), &profile).unwrap();
            let before = std::fs::read(f.store.path()).unwrap();
            let rows = attested_rows(&f);
            {
                let mut context = f.context();
                context.context = ApprovalContext::from_profile(f.core.name(), &profile);
                let result = apply_decision(
                    &context,
                    Decision::Approve {
                        nonce: f.entry.approval_nonce.clone(),
                        shown_view_digest: Some(
                            approval_view_digest(&f.entry, &context.context.binding()).unwrap(),
                        ),
                    },
                    RequestIdentity::Local,
                );
                assert!(
                    matches!(
                        result,
                        Outcome::PresenceRefused {
                            code: "approval.presence_policy_unavailable",
                            ..
                        }
                    ),
                    "{result:?}"
                );
                if attested {
                    assert!(matches!(
                        apply_decision(
                            &context,
                            Decision::Reject {
                                nonce: f.entry.approval_nonce.clone()
                            },
                            RequestIdentity::Local
                        ),
                        Outcome::AlreadyResolved {
                            consent: stellar_agent_approval_ui::ConsentState::NotSettled
                        }
                    ));
                }
            }
            crate::common::render::take_rendered_for_test();
            let code = super::super::run::run(super::super::run::RunArgs {
                id: Some(f.entry.approval_nonce.clone()),
                profile: Some(f.core.name().into()),
                yes: true,
                open_by_operator: false,
            })
            .await;
            let output = crate::common::render::take_rendered_for_test();
            assert_eq!(code, 1, "{output:?}");
            assert_eq!(
                output[0]["error"]["code"],
                "approval.presence_policy_unavailable"
            );
            assert_eq!(std::fs::read(f.store.path()).unwrap(), before);
            assert_eq!(attested_rows(&f), rows);
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn protected_testnet_decision_publishes_all_durable_kinds() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::caip2::Caip2;
        for kind in [
            ApprovedKind::Payment,
            ApprovedKind::Claim,
            ApprovedKind::Trustline,
            ApprovedKind::X402Payment,
        ] {
            let mut f = Fixture::from_core_of(
                ProtectedConsentFixture::on_chain("testnet-record", Caip2::Testnet),
                kind,
            );
            let _published = publish(&mut f, true).await;
            let result = approve(&f, &f.entry);
            assert!(
                matches!(result, Outcome::Attested { .. }),
                "{kind:?}: {result:?}"
            );
            let consent = f.view().record.consent.unwrap();
            assert_eq!(consent.delivery, direct(&f));
            assert_eq!(attested_rows(&f), 1);
            let store = PendingApprovalStore::open(f.core.store_path()).unwrap();
            let entry = store.get(&f.entry.approval_nonce).unwrap();
            assert_eq!(entry.attestation_version, 5);
            assert!(entry.mainnet_presence.is_some());
            drop(store);
            assert!(!matches!(approve(&f, &f.entry), Outcome::Attested { .. }));
            assert_eq!(f.view().record.consent.unwrap(), consent);
            assert_eq!(attested_rows(&f), 1);
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn protected_local_consent_completes_once_before_response() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::caip2::Caip2;
        for kind in [
            ApprovedKind::Payment,
            ApprovedKind::Claim,
            ApprovedKind::Trustline,
            ApprovedKind::X402Payment,
        ] {
            let core = ProtectedConsentFixture::on_chain("local-completion", Caip2::Testnet);
            let mut f = Fixture::from_core_of(core, kind);
            let _published = publish(&mut f, true).await;
            let (listener, browser) = Browser::start(&f, false).await;
            let (options, csrf) = challenge(&browser, &f.entry.approval_nonce).await;
            let (status, body, assertion) =
                assert_once(&browser, &f.entry.approval_nonce, &options, &csrf).await;
            assert_eq!(status, 200, "{kind:?}: {body}");
            assert_eq!(body["status"], "attested");
            let consent = f.view().record.consent.unwrap();
            assert_eq!(consent.delivery, direct(&f));
            assert_eq!(attested_rows(&f), 1);
            let pending = PendingApprovalStore::open(f.core.store_path()).unwrap();
            assert_eq!(
                pending
                    .get(&f.entry.approval_nonce)
                    .unwrap()
                    .attestation_version,
                5
            );
            drop(pending);
            let (_, repeated) = answer(&browser, &f.entry.approval_nonce, &csrf, &assertion).await;
            assert_ne!(repeated["status"], "attested");
            assert_eq!(f.view().record.consent.unwrap(), consent);
            assert_eq!(attested_rows(&f), 1);
            listener.shutdown().await;
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn durable_revocation_probe_refuses_corrupt_state() {
        let f = Fixture::new();
        let recording = DurableConsents::new(f.core.name(), f.core.profile());
        recording.check_revocation(&f.entry.approval_nonce).unwrap();
        let inbox = std::fs::read(f.core.store_path()).unwrap();
        std::fs::write(f.store.path(), b"corrupt durable state").unwrap();
        assert!(recording.check_revocation(&f.entry.approval_nonce).is_err());
        assert_eq!(
            std::fs::read(f.store.path()).unwrap(),
            b"corrupt durable state"
        );
        assert_eq!(std::fs::read(f.core.store_path()).unwrap(), inbox);
        assert_eq!(attested_rows(&f), 0);
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn revoked_consent_refuses_before_attestation_audit() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::caip2::Caip2;
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            for kind in [
                ApprovedKind::Payment,
                ApprovedKind::Claim,
                ApprovedKind::Trustline,
                ApprovedKind::X402Payment,
            ] {
                let f = Fixture::from_core_of(
                    ProtectedConsentFixture::on_chain("revoked-consent", chain),
                    kind,
                );
                let context = f.context();
                let presence = f.core.presence(&f.entry, &f.core.current_policy());
                let access = super::super::revoke::DurableRevocations::new(
                    f.core.name(),
                    f.core.profile(),
                    context.row_sink.clone(),
                );
                assert_eq!(attested_rows(&f), 0);
                let revoked =
                    RevocationAccess::revoke(&access, &f.entry.approval_nonce, Surface::Cli, None)
                        .unwrap();
                assert_eq!(revoked.state, "revoked");
                let audit = std::fs::read(f.core.audit_path()).unwrap();
                let inbox = std::fs::read(f.core.store_path()).unwrap();
                let durable = window(&f);
                assert_eq!(
                    String::from_utf8(audit.clone())
                        .unwrap()
                        .lines()
                        .filter(|line| line.contains("\"approval_revoked\""))
                        .count(),
                    1
                );
                let outcome = apply_decision(
                    &context,
                    Decision::Approve {
                        nonce: f.entry.approval_nonce.clone(),
                        shown_view_digest: Some(
                            approval_view_digest(&f.entry, &context.context.binding()).unwrap(),
                        ),
                    },
                    RequestIdentity::Presence(presence),
                );
                assert_eq!(outcome, Outcome::Revoked);
                assert_eq!(attested_rows(&f), 0);
                assert_eq!(std::fs::read(f.core.audit_path()).unwrap(), audit);
                assert_eq!(std::fs::read(f.core.store_path()).unwrap(), inbox);
                assert_eq!(window(&f), durable);
                assert!(f.view().record.consent.is_none());
            }
        }
    }

    /// The owner blocks an approved request before its durable consent is complete. The page
    /// tries the completion, which refuses, and then shows the page of a blocked request. An
    /// approve that tries it answers that the request is blocked.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn an_approved_entry_with_a_revoked_record_shows_the_blocked_page() {
        let f = Fixture::new();
        attested_without_consent(&f);
        let nonce = &f.entry.approval_nonce;
        let revoked = RevocationAccess::revoke(&f.access(), nonce, Surface::Cli, None).unwrap();
        assert_eq!(revoked.state, "revoked");
        let (listener, browser) = Browser::start(&f, false).await;
        assert_blocked_page(&browser.page(nonce).await, nonce);
        let poll: serde_json::Value = browser
            .request("GET", "/pending.json")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(poll["settled"][0]["approval_nonce"], *nonce);
        assert_eq!(poll["settled"][0]["revoked"], true);
        listener.shutdown().await;

        let policy = f.core.current_policy();
        let repeated = apply_decision(
            &f.context(),
            Decision::Approve {
                nonce: nonce.clone(),
                shown_view_digest: Some(approval_view_digest(&f.entry, &f.core.binding()).unwrap()),
            },
            RequestIdentity::Presence(f.core.presence(&f.entry, &policy)),
        );
        assert_eq!(repeated, Outcome::Revoked);
        assert!(f.view().record.consent.is_none());
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn protected_local_revocation_survives_switch_and_race() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::caip2::Caip2;
        for disabled in [false, true] {
            let f = Fixture::from_core_of(
                ProtectedConsentFixture::on_chain("local-revoke", Caip2::Testnet),
                ApprovedKind::Payment,
            );
            let context = f.context();
            let row_sink = context.row_sink.clone();
            let (listener, browser) = Browser::start_with_context(&f, false, context).await;
            let (options, csrf) = challenge(&browser, &f.entry.approval_nonce).await;
            let mut profile = f.core.profile().clone();
            if disabled {
                let mut encoded = serde_json::to_value(&profile).unwrap();
                encoded["protections"] = json!("standard");
                encoded["version"] = json!(2);
                profile = serde_json::from_value(encoded).unwrap();
                stellar_agent_core::profile::loader::save_to_dir(
                    f.core.name(),
                    &profile,
                    &stellar_agent_core::profile::schema::default_profile_dir().unwrap(),
                )
                .unwrap();
            }
            let access =
                super::super::revoke::DurableRevocations::new(f.core.name(), &profile, row_sink);
            let before = f.view().record;
            let revoked =
                RevocationAccess::revoke(&access, &f.entry.approval_nonce, Surface::Cli, None)
                    .unwrap();
            assert_eq!(revoked.state, "revoked");
            let (status, body, _) =
                assert_once(&browser, &f.entry.approval_nonce, &options, &csrf).await;
            // The check of the policy comes before the check of the record, and a standard profile
            // does not match the signed policy.
            if disabled {
                assert_eq!(status, 503, "{body}");
                assert_eq!(body["error"], "approval.presence_policy_unavailable");
            } else {
                assert_eq!((status, &body["status"]), (200, &json!("revoked")));
            }
            assert!(f.view().record.consent.is_none());
            assert_eq!(f.view().record.provenance, before.provenance);
            assert_eq!(
                f.view().record.waiting_expires_at_ms,
                before.waiting_expires_at_ms
            );
            assert_eq!(attested_rows(&f), 0);
            listener.shutdown().await;
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn operator_status_of_local_protected_consent_is_read_only() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::caip2::Caip2;
        let f = Fixture::from_core_of(
            ProtectedConsentFixture::on_chain("local-status", Caip2::Testnet),
            ApprovedKind::Payment,
        );
        let (listener, browser) = Browser::start(&f, false).await;
        let (options, csrf) = challenge(&browser, &f.entry.approval_nonce).await;
        let (status, body, _) =
            assert_once(&browser, &f.entry.approval_nonce, &options, &csrf).await;
        assert_eq!(status, 200, "{body}");
        listener.shutdown().await;
        let paths = [
            f.store.path().to_path_buf(),
            f.core.store_path(),
            f.core.audit_path(),
            f.core.policy_path(),
        ];
        let before: Vec<_> = paths
            .iter()
            .map(|path| std::fs::read(path).unwrap())
            .collect();
        for _ in 0..2 {
            crate::common::render::take_rendered_for_test();
            let code = super::super::status::run(super::super::status::StatusArgs {
                approval_id: Some(f.entry.approval_nonce.clone()),
                id: None,
                profile: Some(f.core.name().into()),
            })
            .await;
            let output = crate::common::render::take_rendered_for_test();
            assert_eq!(code, 0, "{output:?}");
            assert_eq!(output[0]["data"]["state"], "attested");
            assert_eq!(output[0]["data"]["reusable"], false);
            assert_eq!(output[0]["data"]["reuse_kind"], "none");
            assert_eq!(
                paths
                    .iter()
                    .map(|path| std::fs::read(path).unwrap())
                    .collect::<Vec<_>>(),
                before
            );
        }
    }

    /// The tool and the command read a request that the owner rejected on a
    /// protected profile as rejected.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_rejected_protected_request_reads_rejected_on_both_surfaces() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        let f = Fixture::from_core_of(
            ProtectedConsentFixture::on_chain(
                "status-rejected",
                stellar_agent_core::profile::caip2::Caip2::Testnet,
            ),
            ApprovedKind::Payment,
        );
        let mut server =
            stellar_agent_mcp::server::WalletServer::new(f.core.profile().clone()).unwrap();
        server.set_policy_engine_for_test(Arc::new(stellar_agent_core::policy::NoopPolicyEngine));
        for expected in ["pending", "rejected"] {
            if expected == "rejected" {
                assert!(
                    PendingApprovalStore::open(f.core.store_path())
                        .unwrap()
                        .reject(
                            &f.entry.approval_nonce,
                            stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                            stellar_agent_core::approval::DEFAULT_TTL_MS,
                        )
                        .unwrap()
                );
            }
            crate::common::render::take_rendered_for_test();
            let code = super::super::status::run(super::super::status::StatusArgs {
                approval_id: Some(f.entry.approval_nonce.clone()),
                id: None,
                profile: Some(f.core.name().into()),
            })
            .await;
            let output = crate::common::render::take_rendered_for_test();
            assert_eq!(code, 0, "{output:?}");
            assert_eq!(output[0]["data"]["state"], expected, "{output:?}");
            let result = server
                .approval_status_for_test(f.entry.approval_nonce.clone())
                .await
                .unwrap();
            let tool: Value =
                serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
            assert_eq!(tool["data"], output[0]["data"]);
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn local_decision_status_is_read_only_on_both_surfaces() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::caip2::Caip2;
        let f = Fixture::from_core_of(
            ProtectedConsentFixture::on_chain("status-local-decision", Caip2::Testnet),
            ApprovedKind::Payment,
        );
        assert!(matches!(approve(&f, &f.entry), Outcome::Attested { .. }));
        let original = f.core.profile().clone();
        let mut server = stellar_agent_mcp::server::WalletServer::new(original.clone()).unwrap();
        server.set_policy_engine_for_test(Arc::new(stellar_agent_core::policy::NoopPolicyEngine));
        for disabled in [false, true, false] {
            let mut encoded = serde_json::to_value(&original).unwrap();
            if disabled {
                encoded["protections"] = json!("standard");
                encoded["version"] = json!(2);
            }
            let profile = serde_json::from_value(encoded).unwrap();
            stellar_agent_core::profile::loader::save(f.core.name(), &profile).unwrap();
            stellar_agent_core::profile::halt::write_halt(
                f.core.home(),
                f.core.name(),
                &stellar_agent_core::profile::halt::HaltMarker::now(Some("status test".into()))
                    .unwrap(),
            )
            .unwrap();
            // The running read-only server retains its selected profile while disk settings change.
            let before = crate::common::test_support::tree(f.core.home());
            for _ in 0..2 {
                crate::common::render::take_rendered_for_test();
                let code = super::super::status::run(super::super::status::StatusArgs {
                    approval_id: Some(f.entry.approval_nonce.clone()),
                    id: None,
                    profile: Some(f.core.name().into()),
                })
                .await;
                let output = crate::common::render::take_rendered_for_test();
                assert_eq!(code, 0, "{output:?}");
                let result = server
                    .approval_status_for_test(f.entry.approval_nonce.clone())
                    .await
                    .unwrap();
                let remote: Value =
                    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
                assert_eq!(output[0]["data"], remote["data"]);
                assert_eq!(remote["data"]["state"], "attested");
                assert_eq!(remote["data"]["reusable"], false);
                assert_eq!(remote["data"]["reuse_kind"], "none");
                assert_eq!(
                    remote["data"]["verification"]["reason"],
                    if disabled {
                        "verification_unavailable"
                    } else {
                        "ok"
                    }
                );
                assert_eq!(crate::common::test_support::tree(f.core.home()), before);
            }
        }
        struct DenyStatus;
        impl stellar_agent_core::policy::PolicyEngine for DenyStatus {
            fn evaluate(
                &self,
                tool: &stellar_agent_core::policy::ToolDescriptor,
                _: &Value,
                _: &stellar_agent_core::profile::Profile,
                _: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
                _: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
                _: Option<&dyn stellar_agent_core::policy::v1::CounterpartyCacheView>,
                _: Option<&dyn stellar_agent_core::policy::v1::Sep10SessionView>,
                _: Option<&dyn stellar_agent_core::policy::v1::Sep45SessionView>,
                _: u64,
            ) -> Result<stellar_agent_core::policy::Decision, stellar_agent_core::policy::PolicyError>
            {
                assert_eq!(tool.name, "stellar_approval_status");
                Ok(stellar_agent_core::policy::Decision::Deny(
                    stellar_agent_core::policy::DenyReason::NoMatchingRule,
                ))
            }
        }
        let expiry = f
            .view()
            .record
            .consent
            .unwrap()
            .execution_expires_at_ms
            .max(f.entry.expires_at_unix_ms);
        for stage in ["deny", "expiry", "revoked", "collected"] {
            let now = if matches!(stage, "expiry" | "collected") {
                expiry + 1
            } else {
                stellar_agent_core::timefmt::now_unix_ms().unwrap()
            };
            f.clock.set(now);
            let fixed = Arc::new(stellar_agent_core::timefmt::MockClock::new(move || Ok(now)));
            let _clock = stellar_agent_core::timefmt::test_clock::install(fixed.clone());
            let mut server =
                stellar_agent_mcp::server::WalletServer::new(original.clone()).unwrap();
            server.set_clock_for_test(fixed);
            if stage == "deny" {
                server.set_policy_engine_for_test(Arc::new(DenyStatus));
            } else {
                server.set_policy_engine_for_test(Arc::new(
                    stellar_agent_core::policy::NoopPolicyEngine,
                ));
            }
            if stage == "revoked" {
                RevocationAccess::revoke(&f.access(), &f.entry.approval_nonce, Surface::Cli, None)
                    .unwrap();
            }
            if stage == "collected" {
                crate::common::render::take_rendered_for_test();
                assert_eq!(
                    super::super::gc::run(super::super::gc::GcArgs {
                        profile: Some(f.core.name().into()),
                        include_consumed: true,
                    })
                    .await,
                    0
                );
                assert!(
                    PendingApprovalStore::open(f.core.store_path())
                        .unwrap()
                        .get(&f.entry.approval_nonce)
                        .is_none()
                );
            }
            let before = crate::common::test_support::tree(f.core.home());
            for _ in 0..2 {
                crate::common::render::take_rendered_for_test();
                assert_eq!(
                    super::super::status::run(super::super::status::StatusArgs {
                        approval_id: Some(f.entry.approval_nonce.clone()),
                        id: None,
                        profile: Some(f.core.name().into()),
                    })
                    .await,
                    0
                );
                let output = crate::common::render::take_rendered_for_test();
                let result = server
                    .approval_status_for_test(f.entry.approval_nonce.clone())
                    .await
                    .unwrap();
                let remote: Value =
                    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
                assert_eq!(
                    output[0]["data"]["state"],
                    match stage {
                        "deny" => "attested",
                        "expiry" => "expired",
                        _ => "revoked",
                    },
                    "{stage}: {output:?}"
                );
                if stage == "deny" {
                    assert_eq!(
                        remote["error"]["code"], "policy.deny.no_matching_rule",
                        "{remote:?}"
                    );
                } else {
                    assert_eq!(output[0]["data"], remote["data"], "{stage}");
                }
                assert_eq!(output[0]["data"]["reusable"], false);
                assert_eq!(output[0]["data"]["reuse_kind"], "none");
                assert_eq!(
                    crate::common::test_support::tree(f.core.home()),
                    before,
                    "{stage}"
                );
            }
        }
    }

    /// A consent through either listener that `serve` starts commits to the
    /// durable record before the attestation response. The record names its
    /// row `written`, and its first mint then succeeds. A published consent
    /// also commits its verified direct delivery; a compatibility consent
    /// commits none.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn serve_installs_the_consent_adapter_for_both_listeners() {
        for (signed, published) in [(false, false), (true, false), (false, true), (true, true)] {
            let (mut f, _files) = if signed {
                let (f, files) = signed_fixture();
                (f, Some(files))
            } else {
                (Fixture::new(), None)
            };
            let _published = if published {
                Some(publish(&mut f, true).await)
            } else {
                None
            };
            let nonce = f.entry.approval_nonce.clone();
            let (listener, browser) = Browser::start(&f, signed).await;
            let page = island(&browser.page(&nonce).await, "presence-data");
            let csrf = page["csrf"].as_str().unwrap().to_owned();
            let options: Value = browser
                .action(
                    &nonce,
                    &csrf,
                    "challenge",
                    &json!({"consent_view_digest": page["consent_view_digest"]}),
                )
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let assertion =
                browser.signed_assertion(&options, 0, options["rp_id"].as_str().unwrap());
            let response = browser
                .action(&nonce, &csrf, "assertion", &assertion)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200, "{signed}");
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["status"], "attested", "{signed}: {body}");
            let consent = f.view().record.consent.expect("durable consent");
            assert_eq!(
                consent.payload.as_ref().unwrap().row_provenance,
                Some(RowProvenance::Written),
                "{signed}"
            );
            assert_eq!(
                consent.delivery,
                if published { direct(&f) } else { None },
                "{signed}: the published route commits its verified delivery"
            );
            f.clock.set(consent.consent_at_ms);
            f.store
                .mint_authorization(f.core.profile(), &f.mint())
                .unwrap();
            listener.shutdown().await;
        }
    }

    /// The consent commit runs after the inbox store is released: inside the
    /// window commit, another handle opens the inbox store.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn consent_paths_hold_no_inbox_lock_across_the_window_commit() {
        let f = Fixture::new();
        let opened = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let seen = std::rc::Rc::clone(&opened);
        let path = f.core.store_path();
        let observed = observe_commit(move |point| {
            if point == COMMIT_FAULT_AFTER_PREPARED {
                seen.borrow_mut()
                    .push(PendingApprovalStore::open(path.clone()).is_ok());
            }
        });
        let outcome = approve(&f, &f.entry);
        drop(observed);
        assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
        assert_eq!(*opened.borrow(), [true]);
        assert!(f.view().record.consent.is_some());
    }

    /// A crash inside the consent commit leaves an attested entry and a record
    /// without consent, and the approve reports no attestation. A repeated
    /// approve completes the consent from the stored receipt as `recovered`,
    /// writes no second row, and keeps its refusal.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn a_crashed_consent_commit_recovers_without_a_second_row() {
        let f = Fixture::new();
        let crash = arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED);
        assert_eq!(approve(&f, &f.entry), Outcome::Unavailable);
        drop(crash);
        let stored = PendingApprovalStore::open(f.core.store_path())
            .unwrap()
            .get(&f.entry.approval_nonce)
            .unwrap()
            .clone();
        assert!(stored.attestation_blob_b64.is_some());
        assert!(f.view().record.consent.is_none());
        assert_eq!(attested_rows(&f), 1);
        let outcome = approve(&f, &f.entry);
        assert!(
            matches!(
                outcome,
                Outcome::PresenceRefused {
                    code: "approval.presence_consumed",
                    ..
                }
            ),
            "{outcome:?}"
        );
        let consent = f.view().record.consent.expect("recovered consent");
        assert_eq!(
            consent.consent_at_ms,
            stored.mainnet_presence.unwrap().verified_at_unix_ms()
        );
        assert_eq!(
            consent.payload.unwrap().row_provenance,
            Some(RowProvenance::Recovered)
        );
        assert_eq!(attested_rows(&f), 1);
    }

    /// No consent path requests the window lock while it holds the inbox
    /// store or the policy admission: a fresh approve through the loopback
    /// listener, a retry of its assertion, the stored page and a repeated
    /// approve, compatibility and published alike. The observer sees every
    /// request for the fixture's window lock and tries the inbox store and
    /// the lock itself at that moment, so the completion's commit finds both
    /// released.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn consent_requests_no_window_lock_while_the_inbox_is_held() {
        for published in [true, false] {
            consent_window_lock_order(published).await;
        }
    }

    async fn consent_window_lock_order(published: bool) {
        let mut f = Fixture::new();
        let _published = if published {
            Some(publish(&mut f, true).await)
        } else {
            None
        };
        let nonce = f.entry.approval_nonce.clone();
        let lock = window_lock_path(f.store.path(), &f.core.profile().policy_window_state_key_id);
        let inbox = f.core.store_path();
        let requests = Arc::new(Mutex::new((0_usize, 0_usize, 0_usize)));
        let seen = Arc::clone(&requests);
        let observed = lock_requests::observe(move |path| {
            if path == lock {
                let held = PendingApprovalStore::open(inbox.clone()).is_err();
                // The policy admission is a guard of this lock file, so a
                // request it still holds finds the file locked.
                let admitted =
                    std::fs::File::open(&lock).is_ok_and(|file| file.try_lock().is_err());
                let mut counts = seen.lock().unwrap();
                counts.0 += 1;
                counts.1 += usize::from(held);
                counts.2 += usize::from(admitted);
            }
        });
        let (listener, browser) = Browser::start(&f, false).await;
        let page = island(&browser.page(&nonce).await, "presence-data");
        let csrf = page["csrf"].as_str().unwrap().to_owned();
        let options: Value = browser
            .action(
                &nonce,
                &csrf,
                "challenge",
                &json!({"consent_view_digest": page["consent_view_digest"]}),
            )
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let assertion = browser.signed_assertion(&options, 0, options["rp_id"].as_str().unwrap());
        let fresh = browser
            .action(&nonce, &csrf, "assertion", &assertion)
            .send()
            .await
            .unwrap();
        assert_eq!(fresh.status(), 200);
        let retry = browser
            .action(&nonce, &csrf, "assertion", &assertion)
            .send()
            .await
            .unwrap();
        assert_ne!(retry.status(), 200);
        browser.page(&nonce).await;
        listener.shutdown().await;
        // The repeat opens its own serving writer once the listener's is gone.
        let repeated = approve(&f, &f.entry);
        assert!(
            matches!(
                repeated,
                Outcome::PresenceRefused {
                    code: "approval.presence_consumed",
                    ..
                }
            ),
            "{repeated:?}"
        );
        drop(observed);
        let (requested, while_held, while_admitted) = *requests.lock().unwrap();
        assert!(requested > 0, "the observer sees the window lock");
        assert_eq!(
            while_held, 0,
            "window lock requests while the inbox is held"
        );
        assert_eq!(
            while_admitted, 0,
            "window lock requests, the completion's commit among them, while the admission is held"
        );
        let consent = f.view().record.consent.expect("durable consent");
        assert_eq!(consent.delivery, if published { direct(&f) } else { None });
    }

    /// A crash after the consent row and before the attestation leaves one row,
    /// an unattested entry and a record without consent. The next approve
    /// attests and commits one consent; the two rows name the same nonce.
    /// A published consent behaves the same and commits its direct delivery.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_crash_after_the_row_approves_again_with_one_consent() {
        for published in [false, true] {
            let mut f = Fixture::new();
            let _published = if published {
                Some(publish(&mut f, true).await)
            } else {
                None
            };
            stellar_agent_core::approval::attest::consent_test_seam::on_written(
                &f.core.store_path(),
                || panic!("the process stops after the consent row"),
            );
            let crashed =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| approve(&f, &f.entry)));
            assert!(crashed.is_err(), "{published}");
            assert_eq!(attested_rows(&f), 1, "{published}");
            assert!(f.view().record.consent.is_none(), "{published}");
            let outcome = approve(&f, &f.entry);
            assert!(
                matches!(
                    outcome,
                    Outcome::Attested {
                        attestation: None,
                        ..
                    }
                ),
                "{published}: {outcome:?}"
            );
            let consent = f.view().record.consent.expect("one durable consent");
            assert_eq!(
                consent.payload.as_ref().unwrap().row_provenance,
                Some(RowProvenance::Written),
                "{published}"
            );
            assert_eq!(
                consent.delivery,
                if published { direct(&f) } else { None },
                "{published}"
            );
            assert_eq!(attested_rows(&f), 2, "{published}");
        }
    }

    /// A crash after the attestation and before the consent commit leaves an
    /// attested entry. The stored page recovers the consent from the stored
    /// receipt once; a second page writes nothing and no route writes a row.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_crash_after_the_attestation_recovers_once() {
        let f = Fixture::new();
        let stored = attested_without_consent(&f);
        assert!(f.view().record.consent.is_none());
        let (listener, browser) = Browser::start(&f, false).await;
        assert!(
            browser
                .page(&f.entry.approval_nonce)
                .await
                .contains(APPROVED_MESSAGE)
        );
        let consent = f.view().record.consent.expect("recovered consent");
        assert_eq!(
            consent.consent_at_ms,
            stored.mainnet_presence.unwrap().verified_at_unix_ms()
        );
        assert_eq!(
            consent.payload.unwrap().row_provenance,
            Some(RowProvenance::Recovered)
        );
        let bytes = window(&f);
        assert!(
            browser
                .page(&f.entry.approval_nonce)
                .await
                .contains(APPROVED_MESSAGE)
        );
        assert_eq!(window(&f), bytes);
        assert_eq!(attested_rows(&f), 1);
        listener.shutdown().await;
    }

    /// While another process shares the window lock, the stored page of an
    /// attested entry and a fresh assertion answer the busy status, because
    /// neither can commit the durable consent. The same requests commit it
    /// after the release; the repeated assertion finds its challenge used.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_held_window_lock_answers_busy_until_the_consent_commits() {
        let hold = |f: &Fixture| {
            WindowStoreReadLock::acquire_for_with_retry(
                f.store.path(),
                &f.core.profile().policy_window_state_key_id,
            )
            .unwrap()
        };
        {
            let f = Fixture::new();
            attested_without_consent(&f);
            let (listener, browser) = Browser::start(&f, false).await;
            let held = hold(&f);
            let response = browser
                .request("GET", &format!("/approval/{}", f.entry.approval_nonce))
                .send()
                .await
                .unwrap();
            let (status, headers) = (response.status(), response.headers().clone());
            stellar_agent_approval_ui::presence::test_support::assert_busy_page(
                status,
                &headers,
                &response.text().await.unwrap(),
                stellar_agent_loopback_http::brand::TRUST_LINE_LOOPBACK,
                &f.entry.approval_nonce,
            );
            assert!(f.view().record.consent.is_none());
            drop(held);
            assert!(
                browser
                    .page(&f.entry.approval_nonce)
                    .await
                    .contains(APPROVED_MESSAGE)
            );
            assert!(f.view().record.consent.is_some());
            listener.shutdown().await;
        }
        let f = Fixture::new();
        let nonce = &f.entry.approval_nonce;
        let (listener, browser) = Browser::start(&f, false).await;
        let (options, csrf) = challenge(&browser, nonce).await;
        let held = hold(&f);
        let (status, body, assertion) = assert_once(&browser, nonce, &options, &csrf).await;
        assert_eq!(status, 503, "{body}");
        assert_eq!(body["error"], "store_busy", "{body}");
        assert!(f.view().record.consent.is_none());
        drop(held);
        let (status, body) = answer(&browser, nonce, &csrf, &assertion).await;
        assert_eq!(status, 409, "{body}");
        assert_eq!(body["error"], "approval.presence_consumed", "{body}");
        assert!(f.view().record.consent.is_some());
        assert_eq!(attested_rows(&f), 1);
        listener.shutdown().await;
    }

    /// A crash after the generation commit leaves the consent durable, and
    /// the approve reports no attestation. A repeated approve changes nothing
    /// and keeps its refusal.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn a_crash_after_the_commit_keeps_one_consent() {
        let f = Fixture::new();
        let crash = arm_accounting_fault(COMMIT_FAULT_AFTER_COUNTER);
        assert_eq!(approve(&f, &f.entry), Outcome::Unavailable);
        drop(crash);
        let consent = f.view().record.consent.expect("the committed consent");
        let bytes = window(&f);
        let outcome = approve(&f, &f.entry);
        assert!(
            matches!(
                outcome,
                Outcome::PresenceRefused {
                    code: "approval.presence_consumed",
                    ..
                }
            ),
            "{outcome:?}"
        );
        assert_eq!(f.view().record.consent, Some(consent));
        assert_eq!(window(&f), bytes);
        assert_eq!(attested_rows(&f), 1);
    }

    /// A restart with a clock earlier than the record, or later than both of
    /// its windows, recovers the consent at the stored receipt's time, never
    /// at the restart clock. Under the earlier clock no mint admits it yet;
    /// under the later one the record reads expired and no mint admits it.
    /// Neither writes a row.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_restart_clock_neither_revives_nor_releases_early() {
        for later in [false, true] {
            let f = Fixture::new();
            let stored = attested_without_consent(&f);
            let verified_at = stored.mainnet_presence.unwrap().verified_at_unix_ms();
            f.clock.set(if later {
                verified_at + 900_001
            } else {
                f.entry.created_at_unix_ms - 1
            });
            let (listener, browser) = Browser::start(&f, false).await;
            assert!(
                browser
                    .page(&f.entry.approval_nonce)
                    .await
                    .contains(APPROVED_MESSAGE)
            );
            let view = f.view();
            assert_eq!(view.expired, later, "{later}");
            let consent = view.record.consent.expect("recovered consent");
            assert_eq!(consent.consent_at_ms, verified_at, "{later}");
            let refused = f.store.mint_authorization(f.core.profile(), &f.mint());
            assert!(
                matches!(
                    refused,
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::ApprovalExpired
                    })
                ),
                "{later}: {refused:?}"
            );
            assert_eq!(attested_rows(&f), 1);
            listener.shutdown().await;
        }
    }

    /// Two stored pages served at once both recover the same consent: one
    /// consent, both pages say `Approved`, and no row is written.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn competing_recoveries_record_one_consent() {
        let f = Fixture::new();
        let stored = attested_without_consent(&f);
        let (listener, browser) = Browser::start(&f, false).await;
        let (first, second) = tokio::join!(
            browser.page(&f.entry.approval_nonce),
            browser.page(&f.entry.approval_nonce)
        );
        assert!(first.contains(APPROVED_MESSAGE) && second.contains(APPROVED_MESSAGE));
        let consent = f.view().record.consent.expect("one consent");
        assert_eq!(
            consent.consent_at_ms,
            stored.mainnet_presence.unwrap().verified_at_unix_ms()
        );
        assert_eq!(attested_rows(&f), 1);
        listener.shutdown().await;
    }

    /// A record that can no longer take consent (revoked after the
    /// attestation) refuses the recovery: the stored page does not say `Approved` and
    /// the record keeps every lifecycle path, a revocation lookup and a no-op
    /// repeat, while its mint refuses as revoked.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn an_unusable_record_does_not_say_approved_and_keeps_its_lifecycle() {
        let f = Fixture::new();
        attested_without_consent(&f);
        RevocationAccess::revoke(&f.access(), &f.entry.approval_nonce, Surface::Cli, None).unwrap();
        let bytes = window(&f);
        let (listener, browser) = Browser::start(&f, false).await;
        assert!(
            !browser
                .page(&f.entry.approval_nonce)
                .await
                .contains(APPROVED_MESSAGE)
        );
        assert_eq!(window(&f), bytes);
        assert!(f.view().record.consent.is_none());
        listener.shutdown().await;
        let access = f.access();
        let view = RevocationAccess::lookup(&access, &f.entry.approval_nonce).unwrap();
        assert_eq!(view.state, "revoked");
        assert_eq!(
            RevocationAccess::revoke(&access, &f.entry.approval_nonce, Surface::Cli, None).unwrap(),
            view
        );
        assert_eq!(window(&f), bytes);
        assert!(matches!(
            f.store.mint_authorization(f.core.profile(), &f.mint()),
            Err(WindowStoreError::AuthorizationRefused {
                precondition: CheckedPrecondition::ApprovalRevoked
            })
        ));
    }

    /// A published value entry gets a challenge in either listener only while
    /// its record's evidence reservation can be reacquired. An unready scope
    /// and a full scope issue none and leave the window file unchanged. With
    /// one free slot, the first challenge reserves it and a repeated one
    /// reacquires the same slot at capacity. A refused challenge answers
    /// HTTP 503 with status `unavailable`. Pins are not repeated here: the precheck refuses them
    /// in `ConsentAdmission::reacquire`, which the network test
    /// `routed_admission_refuses_pins_and_orphans` pins. The missing record
    /// is `inbox_precheck_requires_a_real_record_in_both_listeners`.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn inbox_challenge_requires_reservation_in_both_listeners() {
        for kind in listed_kinds() {
            inbox_challenge_requires_reservation_for(kind).await;
        }
    }

    async fn inbox_challenge_requires_reservation_for(kind: ApprovedKind) {
        for signed in [false, true] {
            for mode in ["unready", "capacity", "reserved"] {
                let (mut f, _files) = if signed {
                    let (f, files) = signed_fixture_of(kind);
                    (f, Some(files))
                } else {
                    (Fixture::of(kind), None)
                };
                let _published = publish(&mut f, mode != "unready").await;
                let max = stellar_agent_core::audit_log::MAX_EVIDENCE_ENTRIES;
                fill(&f, if mode == "capacity" { max } else { max - 1 });
                let before = window(&f);
                let (listener, browser) = Browser::start(&f, signed).await;
                let nonce = &f.entry.approval_nonce;
                for _ in 0..2 {
                    let page = island(&browser.page(nonce).await, "presence-data");
                    let response = browser
                        .action(
                            nonce,
                            page["csrf"].as_str().unwrap(),
                            "challenge",
                            &json!({"consent_view_digest": page["consent_view_digest"]}),
                        )
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(
                        response.status(),
                        if mode == "reserved" { 200 } else { 503 },
                        "{signed} {mode}"
                    );
                    let options: Value = response.json().await.unwrap();
                    assert_eq!(
                        options.get("challenge").is_some(),
                        mode == "reserved",
                        "{signed} {mode}: a challenge needs the reservation: {options}"
                    );
                    if mode != "reserved" {
                        assert_eq!(
                            options["status"], "unavailable",
                            "{signed} {mode}: a refused admission answers unavailable"
                        );
                    }
                }
                assert_eq!(window(&f), before, "{signed} {mode}");
                assert_eq!(attested_rows(&f), 0);
                listener.shutdown().await;
            }
        }
    }

    /// The listener rows of the activation matrix: each listed kind runs
    /// under the compiled kind list with no enforcement guard. An unready
    /// scope answers the challenge `unavailable` and writes no attested row;
    /// a ready scope issues it, the consent answers `attested`, and its
    /// record holds direct delivery.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn activation_matrix_listener_rows() {
        use stellar_agent_network::policy_state::approvals::delivery_enforced;
        for kind in listed_kinds() {
            for ready in [false, true] {
                let mut f = Fixture::of(kind);
                f.enforce_listed();
                assert!(
                    delivery_enforced(f.core.name(), kind),
                    "{kind:?}: the compiled kind list enforces"
                );
                mint_audit_key(f.core.name()).await;
                f.keyed_writer().initialize_consent_evidence().unwrap();
                f.keyed = true;
                let _unready = (!ready).then(UnreadableSiblingProfile::plant);
                let nonce = f.entry.approval_nonce.clone();
                let (listener, browser) = Browser::start(&f, false).await;
                if ready {
                    let (options, csrf) = challenge(&browser, &nonce).await;
                    let (_, body, _) = assert_once(&browser, &nonce, &options, &csrf).await;
                    assert_eq!(body["status"], "attested", "{kind:?}: {body}");
                    assert_eq!(
                        f.view().record.consent.unwrap().delivery,
                        direct(&f),
                        "{kind:?}: the consent answers with its delivery"
                    );
                } else {
                    let page = island(&browser.page(&nonce).await, "presence-data");
                    let response = browser
                        .action(
                            &nonce,
                            page["csrf"].as_str().unwrap(),
                            "challenge",
                            &json!({"consent_view_digest": page["consent_view_digest"]}),
                        )
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(
                        response.status(),
                        503,
                        "{kind:?}: an unready scope refuses the challenge"
                    );
                    assert_eq!(attested_rows(&f), 0, "{kind:?}");
                }
                listener.shutdown().await;
            }
        }
    }

    /// A fresh published consent in either listener attests strictly and
    /// answers `attested` only after its direct delivery commits. A failed
    /// publication answers without the next step and commits no consent, while
    /// the entry keeps its attestation and verified handoff. A scope that
    /// becomes unready after the challenge refuses before the row and the
    /// attestation.
    #[tokio::test]
    #[serial_test::serial]
    async fn inbox_fresh_publication_precedes_the_answer() {
        for kind in listed_kinds() {
            inbox_fresh_publication_for(kind).await;
        }
    }

    async fn inbox_fresh_publication_for(kind: ApprovedKind) {
        for signed in [false, true] {
            for mode in ["published", "fault", "unready"] {
                let fail = mode == "fault";
                let (mut f, _files) = if signed {
                    let (f, files) = signed_fixture_of(kind);
                    (f, Some(files))
                } else {
                    (Fixture::of(kind), None)
                };
                let _published = publish(&mut f, true).await;
                let nonce = f.entry.approval_nonce.clone();
                let (listener, browser) = Browser::start(&f, signed).await;
                let (options, csrf) = challenge(&browser, &nonce).await;
                let _unready = (mode == "unready").then(UnreadableSiblingProfile::plant);
                let fault = fail.then(|| arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED));
                let (_, body, _) = assert_once(&browser, &nonce, &options, &csrf).await;
                drop(fault);
                listener.shutdown().await;
                let stored = PendingApprovalStore::open(f.core.store_path())
                    .unwrap()
                    .get(&nonce)
                    .unwrap()
                    .clone();
                if mode == "unready" {
                    assert_ne!(body["status"], "attested", "{signed}: {body}");
                    assert!(
                        stored.attestation_blob_b64.is_none(),
                        "{signed}: the repeated admission check precedes the attestation"
                    );
                    assert_eq!(attested_rows(&f), 0);
                    continue;
                }
                assert!(
                    stored.consent_publication.is_some(),
                    "{signed} {fail}: strict attestation"
                );
                let consent = f.view().record.consent;
                if fail {
                    assert_ne!(body["status"], "attested", "{signed}: {body}");
                    assert!(body.get("message").is_none(), "{signed}: {body}");
                    assert!(consent.is_none(), "{signed}");
                } else {
                    assert_eq!(
                        body["status"], "attested",
                        "{signed}: a published consent answers after its delivery commits: {body}"
                    );
                    assert_eq!(consent.unwrap().delivery, direct(&f), "{signed}");
                }
                assert_eq!(attested_rows(&f), 1);
            }
        }
    }

    /// A repeated approve of a published, attested entry without durable
    /// consent completes it from the verified handoff before its unchanged
    /// consumed refusal: original receipt time, direct delivery, no new row.
    /// A scope that becomes unready after the attestation fails the
    /// reacquisition with `audit.outbox_evidence_unusable`, so the repeat
    /// answers unavailable and commits no consent.
    #[tokio::test]
    #[serial_test::serial]
    async fn inbox_repeat_publishes_before_consumed() {
        for kind in listed_kinds() {
            inbox_repeat_publishes_for(kind).await;
        }
    }

    async fn inbox_repeat_publishes_for(kind: ApprovedKind) {
        let mut f = Fixture::of(kind);
        let _published = publish(&mut f, true).await;
        let stored = strictly_attested_without_consent(&f);
        let unready = UnreadableSiblingProfile::plant();
        assert_eq!(
            DurableConsents::new(f.core.name(), f.core.profile())
                .precheck(&stored)
                .unwrap_err()
                .code(),
            "audit.outbox_evidence_unusable"
        );
        let outcome = approve(&f, &f.entry);
        assert!(matches!(outcome, Outcome::Unavailable), "{outcome:?}");
        assert!(
            f.view().record.consent.is_none(),
            "unready: the repeat reacquires before it publishes"
        );
        assert_eq!(attested_rows(&f), 1);
        drop(unready);
        let outcome = approve(&f, &f.entry);
        assert!(
            matches!(
                outcome,
                Outcome::PresenceRefused {
                    code: "approval.presence_consumed",
                    ..
                }
            ),
            "{outcome:?}"
        );
        let consent = f
            .view()
            .record
            .consent
            .expect("the repeat publishes before its refusal");
        assert_eq!(consent.delivery, direct(&f));
        assert_eq!(
            consent.consent_at_ms,
            stored.mainnet_presence.unwrap().verified_at_unix_ms()
        );
        assert_eq!(attested_rows(&f), 1);
    }

    /// A consumed assertion retry in either listener completes a published
    /// grant whose first publication failed, once, before the consumed
    /// refusal: no challenge is issued and one row remains.
    #[tokio::test]
    #[serial_test::serial]
    async fn inbox_consumed_retry_publishes_once() {
        for kind in listed_kinds() {
            inbox_consumed_retry_for(kind).await;
        }
    }

    async fn inbox_consumed_retry_for(kind: ApprovedKind) {
        for signed in [false, true] {
            let (mut f, _files) = if signed {
                let (f, files) = signed_fixture_of(kind);
                (f, Some(files))
            } else {
                (Fixture::of(kind), None)
            };
            let _published = publish(&mut f, true).await;
            let nonce = f.entry.approval_nonce.clone();
            let (listener, browser) = Browser::start(&f, signed).await;
            let (options, csrf) = challenge(&browser, &nonce).await;
            let fault = arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED);
            let (_, first, assertion) = assert_once(&browser, &nonce, &options, &csrf).await;
            drop(fault);
            assert_ne!(first["status"], "attested", "{signed}: {first}");
            assert!(f.view().record.consent.is_none());
            let (status, retry) = answer(&browser, &nonce, &csrf, &assertion).await;
            listener.shutdown().await;
            assert_ne!(
                status, 200,
                "{signed}: the retry keeps its refusal: {retry}"
            );
            assert!(retry.get("challenge").is_none());
            let consent = f
                .view()
                .record
                .consent
                .expect("the consumed retry publishes the grant");
            assert_eq!(consent.delivery, direct(&f), "{signed}");
            assert_eq!(attested_rows(&f), 1);
        }
    }

    /// The stored page of a published, attested entry says `Approved` in
    /// either listener only after the verified handoff publishes. A missing
    /// or edited handoff and a failed commit hide that and commit
    /// nothing; a later page with the authentic handoff publishes without a
    /// second row. A scope that becomes unready after the attestation fails
    /// the reacquisition, so the page does not say so until it is ready again.
    /// A scope that becomes unready after the commit leaves a committed
    /// consent shown: a later page says `Approved` and a repeated approve
    /// answers `approval.presence_consumed`, as the CLI recovery does.
    #[tokio::test]
    #[serial_test::serial]
    async fn stored_page_requires_exact_publication() {
        for kind in listed_kinds() {
            stored_page_publication_for(kind).await;
        }
    }

    async fn stored_page_publication_for(kind: ApprovedKind) {
        for signed in [false, true] {
            for mode in [
                "authentic",
                "missing",
                "edited",
                "fault",
                "unready",
                "committed",
            ] {
                let commits = matches!(mode, "authentic" | "committed");
                let (mut f, _files) = if signed {
                    let (f, files) = signed_fixture_of(kind);
                    (f, Some(files))
                } else {
                    (Fixture::of(kind), None)
                };
                let _published = publish(&mut f, true).await;
                let authentic = strictly_attested_without_consent(&f);
                let replace = |entry: PendingApproval| {
                    let mut store = PendingApprovalStore::open(f.core.store_path()).unwrap();
                    store.remove(&entry.approval_nonce).unwrap();
                    let created = entry.created_at_unix_ms;
                    store.insert(entry, created).unwrap();
                };
                let mut changed = authentic.clone();
                match mode {
                    "missing" => changed.consent_publication = None,
                    "edited" => {
                        let mut raw = serde_json::to_value(&changed.consent_publication).unwrap();
                        raw["tag"] = json!("00".repeat(32));
                        changed.consent_publication = Some(serde_json::from_value(raw).unwrap());
                    }
                    _ => {}
                }
                replace(changed);
                let mut unready = (mode == "unready").then(UnreadableSiblingProfile::plant);
                let (listener, browser) = Browser::start(&f, signed).await;
                let fault =
                    (mode == "fault").then(|| arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED));
                let shown = browser
                    .page(&f.entry.approval_nonce)
                    .await
                    .contains(APPROVED_MESSAGE);
                drop(fault);
                assert_eq!(shown, commits, "{signed} {mode}");
                assert_eq!(
                    f.view().record.consent.is_some(),
                    commits,
                    "{signed} {mode}"
                );
                if mode == "committed" {
                    unready = Some(UnreadableSiblingProfile::plant());
                    assert!(
                        browser
                            .page(&f.entry.approval_nonce)
                            .await
                            .contains(APPROVED_MESSAGE),
                        "{signed}: a committed consent shows in an unready scope"
                    );
                } else if !commits {
                    drop(unready.take());
                    replace(authentic.clone());
                    assert!(
                        browser
                            .page(&f.entry.approval_nonce)
                            .await
                            .contains(APPROVED_MESSAGE)
                    );
                }
                listener.shutdown().await;
                if mode == "committed" {
                    let committed = f.view().record.consent;
                    let context = f.context();
                    let outcome = apply_decision(
                        &context,
                        Decision::Approve {
                            nonce: f.entry.approval_nonce.clone(),
                            shown_view_digest: Some(
                                approval_view_digest(&f.entry, &context.context.binding()).unwrap(),
                            ),
                        },
                        RequestIdentity::Presence(f.presence()),
                    );
                    assert!(
                        matches!(
                            outcome,
                            Outcome::PresenceRefused {
                                code: "approval.presence_consumed",
                                ..
                            }
                        ),
                        "{signed}: {outcome:?}"
                    );
                    assert_eq!(f.view().record.consent, committed, "{signed}");
                }
                assert_eq!(
                    f.view().record.consent.unwrap().delivery,
                    direct(&f),
                    "{signed} {mode}"
                );
                assert_eq!(attested_rows(&f), 1);
            }
        }
    }
}
