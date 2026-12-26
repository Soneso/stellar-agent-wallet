//! Committed operation transitions.
//!
//! Recorders collect the state edges whose generation commit succeeded in a
//! [`CommittedBatch`]. The caller drains it after the step returns, so it never
//! reports an edge that was not committed.

use super::operations::{BusinessId, OperationId, OperationState, WireOperation};

/// One committed state edge of an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedTransition {
    operation_id: OperationId,
    business_id: Option<BusinessId>,
    state: OperationState,
    attempt_index: Option<u32>,
    at_ms: u64,
    approval_record_id: Option<[u8; 32]>,
}

impl CommittedTransition {
    /// The edge to `state` that `record` holds as its latest history entry,
    /// audited under `attempt_index`.
    pub(super) fn from_record(
        record: &WireOperation,
        attempt_index: Option<u32>,
        state: OperationState,
    ) -> Self {
        Self {
            operation_id: record.id,
            business_id: record.business_id.clone(),
            state,
            attempt_index,
            at_ms: record
                .history
                .last()
                .map_or(record.updated_at_ms, |entry| entry.at_ms),
            approval_record_id: record.approval_record_id,
        }
    }

    /// A transition with these fields, for tests outside this crate.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn for_test(
        operation_id: OperationId,
        business_id: Option<BusinessId>,
        state: OperationState,
        attempt_index: Option<u32>,
        at_ms: u64,
        approval_record_id: Option<[u8; 32]>,
    ) -> Self {
        Self {
            operation_id,
            business_id,
            state,
            attempt_index,
            at_ms,
            approval_record_id,
        }
    }

    /// The operation's identity.
    #[cfg(test)]
    #[must_use]
    pub fn operation_id(&self) -> OperationId {
        self.operation_id
    }

    /// The caller's business id, verbatim, or `None` for an ephemeral
    /// operation.
    #[cfg(test)]
    #[must_use]
    pub fn business_id(&self) -> Option<&BusinessId> {
        self.business_id.as_ref()
    }

    /// The state the edge reaches.
    #[cfg(test)]
    #[must_use]
    pub fn state(&self) -> OperationState {
        self.state
    }

    /// The attempt the edge's audit row names; `None` before the first
    /// attempt.
    #[cfg(test)]
    #[must_use]
    pub fn attempt_index(&self) -> Option<u32> {
        self.attempt_index
    }

    /// The edge's history time, in Unix milliseconds.
    #[cfg(test)]
    #[must_use]
    pub fn at_ms(&self) -> u64 {
        self.at_ms
    }

    /// The durable approval record the operation links, when it links one.
    #[cfg(test)]
    #[must_use]
    pub fn approval_record_id(&self) -> Option<[u8; 32]> {
        self.approval_record_id
    }
}

/// The committed transitions of one or more steps, in commit order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommittedBatch {
    entries: Vec<CommittedTransition>,
}

impl CommittedBatch {
    /// Whether the batch holds no transition.
    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The number of transitions.
    #[cfg(test)]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Moves every transition of `other` to the end of this batch.
    pub(crate) fn append(&mut self, mut other: CommittedBatch) {
        self.entries.append(&mut other.entries);
    }

    pub(super) fn push(&mut self, transition: CommittedTransition) {
        self.entries.push(transition);
    }
}

impl IntoIterator for CommittedBatch {
    type Item = CommittedTransition;
    type IntoIter = std::vec::IntoIter<CommittedTransition>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serial_test::serial;

    use super::super::WindowStoreError;
    use super::super::operations::{OperationStatus, SlotKind, WireTombstone};
    use super::*;

    /// Protected testnet records and tombstones stay readable across
    /// protection setting toggles without mutating the file, and image
    /// corruption surfaces the typed protected integrity refusal instead of
    /// returning an absent view.
    #[test]
    #[serial(clock)]
    #[serial]
    fn watch_integrity_and_notices_follow_retained_state() {
        use OperationState as S;
        use stellar_agent_core::profile::{Profile, ProtectionSetting};
        use stellar_agent_test_support::keyring_mock;
        use tempfile::TempDir;

        use super::super::operations::tests::Sink;
        use super::super::operations::{
            IntentSlot, OpenOutcome, OpenRequest, OperationKind, OperationProvenance,
            OperationRecorder, OperationTool, TERMINAL_RETENTION_MS, TransitionEvidence,
        };
        use super::super::{PersistedWindowStore, StateDefect};
        use crate::clock::set_now_ms_for_test;

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();

        let t0: u64 = 1_800_000_000_000;
        let boundary = t0 + 10;
        let clock = set_now_ms_for_test(t0);
        let dir = TempDir::new().unwrap();
        let make_profile = |setting: ProtectionSetting| {
            let mut profile = Profile::builder_testnet_named(
                "watch-protected",
                "stellar-agent-signer-watch-protected",
                "acct",
                "n-svc",
                "n-acct",
            )
            .protections(setting)
            .build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            profile
        };
        let protected = make_profile(ProtectionSetting::MainnetEquivalent);
        let mut standard = make_profile(ProtectionSetting::Standard);
        standard.policy_window_state_key_id = protected.policy_window_state_key_id.clone();
        let store = PersistedWindowStore::at_path(dir.path().join("watch-protected.window"));
        let mut sink = Sink::default();
        let request_id = "6f9619ff-8b86-4d11-b42d-00c04fc964ff";
        let open_req = |name: &str, seed: u8| OpenRequest {
            business_id: Some(BusinessId::parse(name).unwrap()),
            tool: OperationTool::CliPay,
            kind: OperationKind::Pay,
            envelope_xdr: Some("AAAAWATCH".to_owned()),
            intent: IntentSlot::Canonical {
                intent_digest: [seed; 32],
                intent: serde_json::json!({ "seed": seed }),
            },
            prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
            rule_ttl_ms: None,
        };
        let expected_prov =
            OperationProvenance::for_requirements(protected.protection_requirements());

        // Create two protected-testnet records that compact into tombstones:
        // one Expired before `boundary` and one Expired at `boundary`.
        let (tomb_before, tomb_at) = {
            let mut recorder = OperationRecorder::new(&store, &protected, &mut sink, request_id);
            let OpenOutcome::New(first) = recorder.open(&open_req("tomb-before", 1)).unwrap()
            else {
                panic!("expected New");
            };
            assert_eq!(first.provenance(), expected_prov);
            recorder
                .transition(first.id(), None, S::Expired, &TransitionEvidence::default())
                .unwrap();

            clock.set(boundary);
            let OpenOutcome::New(second) = recorder.open(&open_req("tomb-at", 2)).unwrap() else {
                panic!("expected New");
            };
            assert_eq!(second.provenance(), expected_prov);
            recorder
                .transition(
                    second.id(),
                    None,
                    S::Expired,
                    &TransitionEvidence::default(),
                )
                .unwrap();

            let batch: Vec<_> = recorder.take_committed().into_iter().collect();
            assert_eq!(batch.len(), 4);
            assert!(recorder.take_committed().is_empty());
            assert_eq!(
                batch[0].business_id().map(BusinessId::as_str),
                Some("tomb-before")
            );
            assert_eq!(batch[3].state(), S::Expired);
            (first.id(), second.id())
        };

        // Compact the first two records into tombstones, then add a live open
        // record and a closed full record after the compaction point.
        let later = boundary + TERMINAL_RETENTION_MS + 100;
        clock.set(later);
        let (open_id, closed_id) = {
            let mut recorder = OperationRecorder::new(&store, &protected, &mut sink, request_id);
            recorder.expire_due(later).unwrap();
            let OpenOutcome::New(open) = recorder.open(&open_req("live-open", 3)).unwrap() else {
                panic!("expected New");
            };
            let OpenOutcome::New(closed) = recorder.open(&open_req("closed-rec", 4)).unwrap()
            else {
                panic!("expected New");
            };
            recorder
                .transition(
                    closed.id(),
                    None,
                    S::Expired,
                    &TransitionEvidence::default(),
                )
                .unwrap();
            (open.id(), closed.id())
        };

        // Add an Attention (Cancelled) tombstone carrying explicit protected
        // provenance at `boundary` so both Pending and Attention classes are
        // verified across setting toggles.
        let attn_tomb = OperationId::from_bytes([0x61; 16]);
        {
            let mut wire = store.read_for_inspection(&protected).unwrap().unwrap();
            wire.operations
                .as_mut()
                .unwrap()
                .tombstones
                .push(WireTombstone {
                    id: attn_tomb,
                    business_id: Some(BusinessId::parse("attn-tomb").unwrap()),
                    provenance: Some(expected_prov),
                    state: S::Cancelled,
                    result: None,
                    intent_digest: [0x61; 32],
                    slot_kind: SlotKind::Canonical,
                    closed_at_ms: boundary,
                });
            store.seal_unchecked_for_test(&protected, &wire);
        }

        let clean_bytes = std::fs::read(store.path()).unwrap();
        let stored = [
            ("tomb-before", tomb_before, S::Expired, true),
            ("tomb-at", tomb_at, S::Expired, true),
            ("attn-tomb", attn_tomb, S::Cancelled, true),
            ("live-open", open_id, S::Prepared, false),
            ("closed-rec", closed_id, S::Expired, false),
        ];

        // Switching protected -> standard -> protected preserves every stored
        // operation view and the stored byte sequence.
        for (phase, profile) in [
            ("initial protected", &protected),
            ("disabled standard", &standard),
            ("re-enabled protected", &protected),
        ] {
            let status = OperationStatus::new(&store, profile);
            for (name, id, state, compacted) in stored {
                let business_id = BusinessId::parse(name).unwrap();
                let view = status
                    .view(&business_id)
                    .unwrap()
                    .unwrap_or_else(|| panic!("{phase}: missing {name}"));
                assert_eq!(view.operation_id, id, "{phase}: {name} id");
                assert_eq!(view.state, state, "{phase}: {name} state");
                assert_eq!(view.compacted, compacted, "{phase}: {name} compacted");
            }
            assert_eq!(
                std::fs::read(store.path()).unwrap(),
                clean_bytes,
                "{phase}: status read must not mutate the file"
            );
        }

        // Tampered HMAC refuses with typed HmacInvalid on protected testnet and
        // generic HmacMismatch on standard testnet, never an absent view.
        let probe_id = BusinessId::parse("live-open").unwrap();
        let mut tampered = clean_bytes.clone();
        let idx = tampered.len() - 2;
        tampered[idx] ^= 0x01;
        std::fs::write(store.path(), &tampered).unwrap();
        let prot_hmac = OperationStatus::new(&store, &protected)
            .view(&probe_id)
            .unwrap_err();
        assert!(
            matches!(
                prot_hmac,
                WindowStoreError::ProtectedStateUnverifiable {
                    defect: StateDefect::HmacInvalid
                }
            ),
            "protected HMAC tamper must return typed HmacInvalid: {prot_hmac:?}"
        );
        let std_hmac = OperationStatus::new(&store, &standard)
            .view(&probe_id)
            .unwrap_err();
        assert!(
            matches!(std_hmac, WindowStoreError::HmacMismatch),
            "standard HMAC tamper must return generic HmacMismatch: {std_hmac:?}"
        );
        assert_eq!(std::fs::read(store.path()).unwrap(), tampered);

        // Malformed file bytes refuse with typed Malformed on protected testnet
        // and generic Invalid on standard testnet.
        let malformed = b"{not a signed window file";
        std::fs::write(store.path(), malformed).unwrap();
        let prot_malformed = OperationStatus::new(&store, &protected)
            .view(&probe_id)
            .unwrap_err();
        assert!(
            matches!(
                prot_malformed,
                WindowStoreError::ProtectedStateUnverifiable {
                    defect: StateDefect::Malformed
                }
            ),
            "protected malformed file must return typed Malformed: {prot_malformed:?}"
        );
        let std_malformed = OperationStatus::new(&store, &standard)
            .view(&probe_id)
            .unwrap_err();
        assert!(
            matches!(std_malformed, WindowStoreError::Invalid { .. }),
            "standard malformed file must return generic Invalid: {std_malformed:?}"
        );
        assert_eq!(std::fs::read(store.path()).unwrap(), malformed);
    }
}
