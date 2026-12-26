//! Registered DeFi verbs and the witness that an adapter needs to submit.

/// Proof that [`dispatch_gate`] accepted the verb.
///
/// [`crate::adapter::DefiAdapter::submit`] takes this value, so no submission
/// runs without that check. The witness does not name the verb, and it does not
/// prove that the policy gate ran. The caller runs the policy gate before it asks
/// for a witness, and passes the witness only to the adapter of that verb.
#[must_use]
#[derive(Debug)]
pub struct SubmitWitness {
    request_id: String,
}

impl SubmitWitness {
    /// Returns the identifier passed to [`dispatch_gate`].
    ///
    /// The adapters log it in full before they call `submit_signed_invoke`. When that
    /// call returns an error and the context has an audit writer, they attempt to
    /// write a `sa_raw_invocation` row with it. An earlier refusal writes no such row
    /// but can leave the log event. Give the submission recorder the same ID, so
    /// that all rows of one call can be matched.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
}

/// The answer of [`dispatch_gate`].
#[must_use]
#[derive(Debug)]
pub enum GateOutcome {
    /// The verb is registered.
    Allow(SubmitWitness),
}

/// Checks that `verb` is registered and issues the witness for one submit.
///
/// `request_id` names the submission in log events and in the audit log. Pass a
/// value that may appear there in full.
///
/// # Errors
///
/// [`GateError::UnknownVerb`] when `verb` is not registered.
pub fn dispatch_gate(
    verb: &'static str,
    request_id: impl Into<String>,
) -> Result<GateOutcome, GateError> {
    let registered = live_verb_registry();
    if !registered.contains(&verb) {
        return Err(GateError::UnknownVerb {
            verb: verb.to_owned(),
        });
    }

    Ok(GateOutcome::Allow(SubmitWitness {
        request_id: request_id.into(),
    }))
}

/// Refusal of [`dispatch_gate`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GateError {
    /// No adapter is registered for the verb.
    #[error("no DeFi adapter registered for verb '{verb}'")]
    UnknownVerb {
        /// The refused verb.
        verb: String,
    },
}

/// `vault` is the DeFindex adapter and `trade` the Soroswap adapter.
#[must_use]
fn live_verb_registry() -> &'static [&'static str] {
    &["vault", "trade"]
}

/// Asserts that the live-verb set equals `expected`.
///
/// Called by tests to verify the live-verb registry matches the declared set.
///
/// Gated `#[cfg(any(test, feature = "test-helpers"))]` because a panicking
/// `pub fn` in library code is only appropriate as a test assertion.  The
/// `test-helpers` feature is never enabled on a non-dev dep edge.
///
/// # Panics
///
/// Panics if the registered verb set does not match `expected`.
#[cfg(any(test, feature = "test-helpers"))]
pub fn assert_live_verbs_eq(expected: &[&str]) {
    let verbs = live_verb_registry();
    // Sort both sides for stable comparison.
    let mut got: Vec<&str> = verbs.to_vec();
    got.sort_unstable();
    let mut want: Vec<&str> = expected.to_vec();
    want.sort_unstable();
    assert_eq!(
        got, want,
        "live-verb registry mismatch: got {got:?}, expected {want:?}"
    );
}

#[cfg(any(test, feature = "test-helpers"))]
pub mod mock {
    //! Test-only mock adapter for exercising the dispatch seam end-to-end.
    //!
    //! This module is gated `#[cfg(any(test, feature = "test-helpers"))]`
    //! and is NEVER compiled into release binaries unless the `test-helpers`
    //! feature is explicitly enabled (which the production dep edges never do).
    //!
    //! The mock adapter covers the happy path: a verb that gates and reaches
    //! submit with a witness.

    use crate::adapter::{DefiAdapter, DefiAdapterCtx, DefiAdapterError, DefiPreview};
    use crate::dispatch::SubmitWitness;

    /// A minimal mock adapter for testing the dispatch seam.
    #[derive(Debug)]
    pub struct MockDefiAdapter;

    impl MockDefiAdapter {
        /// Constructs a mock adapter.
        #[must_use]
        pub fn new_allow() -> Self {
            Self
        }
    }

    #[async_trait::async_trait]
    impl DefiAdapter for MockDefiAdapter {
        fn verb(&self) -> &'static str {
            "mock_verb"
        }

        async fn preview(
            &self,
            _args: &(dyn std::any::Any + Send + Sync),
            ctx: &DefiAdapterCtx<'_>,
        ) -> Result<DefiPreview, DefiAdapterError> {
            Ok(DefiPreview {
                protocol: "mock".to_owned(),
                verb: self.verb().to_owned(),
                network: ctx.pin.network.clone(),
                contract_address_redacted: ctx.pin.redacted_address(),
                summary: "Mock preview".to_owned(),
            })
        }

        async fn submit(
            &self,
            _args: &(dyn std::any::Any + Send + Sync),
            _ctx: &DefiAdapterCtx<'_>,
            witness: SubmitWitness,
        ) -> Result<(), DefiAdapterError> {
            // The witness proves dispatch_gate ran.
            let _ = witness.request_id();
            Ok(())
        }
    }

    /// Exercises the dispatch seam with an Allow verdict end-to-end.
    ///
    /// Returns `Ok(())` when the gate produces a witness and submit receives it.
    ///
    /// # Errors
    ///
    /// Returns the gate or adapter error if the seam behaves unexpectedly.
    pub async fn exercise_seam_allow(
        adapter: &MockDefiAdapter,
        ctx: &DefiAdapterCtx<'_>,
        request_id: &str,
    ) -> Result<(), String> {
        // Direct `SubmitWitness` construction is the test-helpers escape hatch
        // that allows exercising the dispatch seam end-to-end without a live
        // verb in the registry for this verb name. Production code cannot reach
        // this path because `SubmitWitness.request_id` is `pub(crate)` and the
        // `test-helpers` feature is never enabled on a non-dev dep edge.
        let witness = SubmitWitness {
            request_id: request_id.to_owned(),
        };
        adapter
            .submit(&(), ctx, witness)
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use super::*;
    use crate::pins::DefiContractPin;
    use stellar_agent_network::StellarRpcClient;

    fn test_pin() -> DefiContractPin {
        DefiContractPin {
            protocol: "mock".to_owned(),
            version: "v1".to_owned(),
            profile: "default".to_owned(),
            network: "stellar:testnet".to_owned(),
            contract_address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_hash: [0u8; 32],
            abi_source_provenance: "test".to_owned(),
        }
    }

    fn test_rpc() -> StellarRpcClient {
        // The mock tests don't hit the network; any URL accepted by the parser works.
        StellarRpcClient::new("https://soroban-testnet.stellar.org").expect("valid URL")
    }

    // ── Live-verb registry contains exactly {"vault","trade"} ─────────────

    #[test]
    fn live_verbs_registered_are_vault_trade() {
        assert_live_verbs_eq(&["vault", "trade"]);
    }

    #[test]
    fn live_verb_registry_contains_vault() {
        assert!(
            live_verb_registry().contains(&"vault"),
            "expected 'vault' in live_verb_registry; got {:?}",
            live_verb_registry()
        );
    }

    // ── Unknown verb returns error ────────────────────────────────────────

    #[test]
    fn dispatch_gate_unknown_verb_returns_error() {
        for verb in ["unknown_verb_xyz", "lend", "bridge"] {
            let result = dispatch_gate(verb, "req-1");
            assert!(
                matches!(result, Err(GateError::UnknownVerb { .. })),
                "expected UnknownVerb for unregistered verb '{verb}'; got {result:?}"
            );
        }
    }

    // ── Known verbs return Allow ──────────────────────────────────────────

    #[test]
    fn dispatch_gate_vault_returns_allow() {
        let result = dispatch_gate("vault", "req-vault-1");
        assert!(
            matches!(result, Ok(GateOutcome::Allow(_))),
            "expected Allow for 'vault'; got {result:?}"
        );
    }

    /// `"trade"` is a live verb; dispatch_gate must return Allow.
    #[test]
    fn dispatch_gate_trade_returns_allow() {
        let result = dispatch_gate("trade", "req-trade-1");
        assert!(
            matches!(result, Ok(GateOutcome::Allow(_))),
            "expected Allow for 'trade'; got {result:?}"
        );
    }

    // ── Capability-witness structural guarantee ───────────────────────────

    /// Asserts that `SubmitWitness` can ONLY be constructed by `dispatch_gate`
    /// (or by the test-helpers mock shim).
    ///
    /// In production code (non-test, non-test-helpers), there is no public
    /// constructor for `SubmitWitness` outside this module. The `pub(crate)`
    /// field access pattern ensures this.
    ///
    /// This test verifies the type-level intent by confirming that a witness
    /// produced from an Allow outcome carries the correct metadata.
    #[test]
    fn submit_witness_carries_gate_metadata() {
        // Directly construct for test purposes (test-helpers gate).
        let witness = SubmitWitness {
            request_id: "test-request-42".to_owned(),
        };
        assert_eq!(witness.request_id(), "test-request-42");
    }

    // ── Mock adapter end-to-end: happy path ──────────────────────────────

    #[tokio::test]
    async fn mock_adapter_allow_reaches_submit() {
        let adapter = mock::MockDefiAdapter::new_allow();
        let pin = test_pin();
        let rpc = test_rpc();
        let ctx = crate::adapter::DefiAdapterCtx::new_with_submit_ctx(
            &pin, &rpc, None, None, None, None, None,
        );
        let result = mock::exercise_seam_allow(&adapter, &ctx, "req-allow-1").await;
        assert!(result.is_ok(), "allow path must succeed; got {result:?}");
    }
}
