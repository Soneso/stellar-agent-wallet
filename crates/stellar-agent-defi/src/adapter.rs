//! DeFi adapter trait surface and typed-preview type.
//!
//! # What this module does
//!
//! Defines the thin substrate that the DeFi protocol crates implement:
//!
//! - [`DefiPreview`]: the typed, JSON-default, human-renderable preview
//!   produced at approval. No raw-vector or opaque-calldata signing is
//!   representable; this is a type-level guarantee (no `raw: Vec<Val>` field,
//!   no `extra: serde_json::Value` escape hatch).
//!
//! - [`DefiAdapterCtx`]: the context handle passed to adapters at preview and
//!   submit time. Carries the resolved `DefiContractPin` for the verb and an
//!   RPC accessor. `#[non_exhaustive]` so further fields grow additively
//!   without a breaking trait change.
//!
//! - [`DefiAdapter`]: the adapter trait. Declares verb identity, produces a
//!   `DefiPreview`, and hands off to submit. Guards are existing `Criterion`
//!   impls (no new policy engine added).
//!
//! # No-opaque-calldata discipline
//!
//! `DefiPreview` has NO escape-hatch field.  This is a TYPE-LEVEL guarantee,
//! not a convention.  A `DefiPreview` instance is safe to present to a user for
//! approval because every field is typed and human-renderable; there is no
//! opaque byte vector or raw JSON blob that could hide contract call data.
//!
//! # EvalContext views
//!
//! No concrete `EvalContext` view is added in this substrate.  Protocol crates
//! add their views via the existing `EvalContext` extension pattern in
//! `stellar-agent-core`'s policy engine.

use crate::dispatch::SubmitWitness;
use crate::pins::DefiContractPin;
use std::time::Duration;
pub use stellar_agent_core::error::DefiAdapterError;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::schema::DEFAULT_SUBMIT_TIMEOUT_SECS;
use stellar_agent_core::protocol_consts::ESTIMATED_LEDGER_CLOSE_SECONDS;
use stellar_agent_network::signing::ledger_witness::{
    AUTH_VALIDITY_LEDGERS, checked_secondary_rpc_url,
};
use stellar_agent_network::{Signer, StellarRpcClient, refuse_mainnet_write};

// ─────────────────────────────────────────────────────────────────────────────
// DefiPreview (typed, serde, no escape hatch)
// ─────────────────────────────────────────────────────────────────────────────

/// Typed preview produced by a `DefiAdapter` at approval time.
///
/// All fields are typed; there is **no escape-hatch field** (`raw: Vec<Val>`,
/// `extra: serde_json::Value`, or any opaque byte blob).  This is a type-level
/// guarantee of the no-opaque-calldata discipline.
///
/// Every field is human-renderable and JSON-serializable, making the preview
/// safe to present to a user for approval without risk of hidden calldata.
///
/// Protocol-specific fields are added by each protocol crate.  This type
/// defines the common identity fields only.
///
/// Protocol crates add `schemars::JsonSchema` on their MCP wrapper types when
/// they consume `rmcp` (which activates the schemars derive).  This substrate
/// type is serde-only to avoid the rmcp transitive dep at the foundational
/// layer.
///
/// # Examples
///
/// ```
/// use stellar_agent_defi::adapter::DefiPreview;
///
/// let preview = DefiPreview::new(
///     "defindex", "deposit", "stellar:testnet",
///     "CAAAA\u{2026}AAAAB", "Deposit 100 USDC into a DeFindex vault",
/// );
/// assert_eq!(preview.verb, "deposit");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct DefiPreview {
    /// Protocol identifier (e.g. `"defindex"`, `"soroswap"`).
    pub protocol: String,
    /// Verb identifier (e.g. `"deposit"`, `"withdraw"`, `"trade"`).
    pub verb: String,
    /// Network (e.g. `"stellar:testnet"`, `"stellar:pubnet"`).
    pub network: String,
    /// First-5-last-5 redacted contract address for display.
    ///
    /// The full address is NOT included in `DefiPreview` to avoid leaking it
    /// into approval UI surfaces per the redaction rules.
    pub contract_address_redacted: String,
    /// Human-readable one-line summary for display in the approval UI.
    pub summary: String,
}

impl DefiPreview {
    /// Constructs a `DefiPreview` with all required fields.
    ///
    /// Provided because `DefiPreview` is `#[non_exhaustive]`; external callers
    /// cannot use struct-literal syntax and must use this constructor.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_defi::adapter::DefiPreview;
    ///
    /// let p = DefiPreview::new(
    ///     "defindex",
    ///     "deposit",
    ///     "stellar:testnet",
    ///     "CAAAA\u{2026}AAAAB",
    ///     "Deposit 100 USDC",
    /// );
    /// assert_eq!(p.protocol, "defindex");
    /// ```
    #[must_use]
    pub fn new(
        protocol: impl Into<String>,
        verb: impl Into<String>,
        network: impl Into<String>,
        contract_address_redacted: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            protocol: protocol.into(),
            verb: verb.into(),
            network: network.into(),
            contract_address_redacted: contract_address_redacted.into(),
            summary: summary.into(),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// DefiAdapterCtx (context handle for adapters)
// ─────────────────────────────────────────────────────────────────────────────

/// Context passed to [`DefiAdapter::preview`] and [`DefiAdapter::submit`].
///
/// Carries the structural context required by protocol adapters: the resolved
/// `DefiContractPin` for the verb, primary RPC accessor, and the submission
/// context, including its signer, network, witness endpoint, timeout, and
/// checked recorder.
///
/// `#[non_exhaustive]` so further fields grow additively without breaking
/// the trait signature.
///
/// # Submit context fields
///
/// The signer, network passphrase, chain identifier, secondary endpoint,
/// timeout, and submission recorder supply the shared signing flow.
/// The recorder provides checked admission before any signature.
///
/// Preview calls can omit submission fields. A missing recorder or secondary
/// refuses with [`DefiAdapterError::SigningRefusal`] before network access.
/// Other missing required fields return [`DefiAdapterError::InvalidArguments`]. If the call has
/// a second fault, in its arguments, its network or its mainnet target, `submit`
/// can report that fault instead.
#[non_exhaustive]
pub struct DefiAdapterCtx<'a> {
    /// Resolved contract pin for the verb being previewed or submitted.
    pub pin: &'a DefiContractPin,
    /// Primary Stellar RPC client for on-chain reads and submit.
    pub primary_rpc: &'a StellarRpcClient,
    /// Signer for the smart-account auth-digest and source-account envelope.
    ///
    /// `None` during preview-only calls where signing is not performed.
    /// `submit` requires `Some`. It returns `InvalidArguments` otherwise, or the
    /// error of a second fault in the call.
    pub signer: Option<&'a (dyn Signer + Send + Sync)>,
    /// Stellar network passphrase (e.g. `"Test SDF Network ; September 2015"`).
    ///
    /// Required by `submit_signed_invoke`; `None` during preview-only calls.
    pub network_passphrase: Option<&'a str>,
    /// CAIP-2 chain identifier (e.g. `"stellar:testnet"`, `"stellar:mainnet"`).
    ///
    /// Required by `submit_signed_invoke`; `None` during preview-only calls.
    pub chain_id: Option<&'a str>,
    /// Optional secondary Stellar RPC for the two-RPC cross-check.
    ///
    /// A read with `None` uses the primary RPC for both sides of a two-RPC
    /// check. A smart-account submit requires a secondary on a host other than
    /// the primary's and refuses with [`DefiAdapterError::SigningRefusal`]
    /// otherwise.
    pub secondary_rpc: Option<&'a StellarRpcClient>,
    /// Phase timeout for vault and swap reads and submission. The default is
    /// 60 seconds. Authorization lifetime and swap expiry can shorten it.
    pub timeout: Option<std::time::Duration>,
    /// Audit writer for the `sa_raw_invocation` row a failed submit writes.
    ///
    /// `None` for preview-only calls and any caller that does not record
    /// audit rows. A confirmed submit writes no row, because the recorder owns
    /// the submission's rows. The writer MUST have been opened with the
    /// profile's audit chain-root HMAC key so `audit verify` covers the row.
    pub audit_writer:
        Option<std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>>,
    /// Confirmed-sequence floor hook, threaded through to
    /// `SubmitInvokeArgs::sequence_floor` at the adapter's `submit_signed_invoke`
    /// call site.
    ///
    /// `Some` for MCP tool call sites (wired to the server's process-local
    /// `SequenceFloorTracker`): the adapter's own account fetch inside
    /// `submit_signed_invoke` benefits from the bounded catch-up poll, and a
    /// confirmed submit records its consumed sequence back into the tracker.
    /// `None` for CLI call sites and preview-only contexts, because CLI
    /// processes are short-lived and hold no cross-call history to track
    /// against, matching `stellar_agent_mcp::sequence_floor`'s CLI discipline
    /// for the classic commit verbs.
    pub sequence_floor: Option<&'a dyn stellar_agent_network::SequenceFloorHook>,
    /// Checked admission and durable submission recorder for smart-account signing.
    ///
    /// Adapters pass this recorder through `SubmitInvokeArgs::admission`.
    /// A missing recorder refuses before signing with `submission.intent_record_unavailable`.
    /// The recorder owns value-action rows and the retained intent charge.
    pub submission_recorder: Option<&'a dyn stellar_agent_network::SubmissionRecorder>,
}

impl<'a> DefiAdapterCtx<'a> {
    /// Binds the operation's pin and endpoints to the selected network and profile timeout.
    ///
    /// The caller refuses a protected profile before this call.
    #[must_use]
    pub fn for_profile(
        pin: &'a DefiContractPin,
        primary: &'a StellarRpcClient,
        secondary: Option<&'a StellarRpcClient>,
        network: &stellar_agent_network::NetworkContext,
        profile: &stellar_agent_core::profile::Profile,
    ) -> Self {
        Self::new_with_submit_ctx(
            pin,
            primary,
            None,
            Some(network.network_passphrase()),
            Some(&pin.network),
            secondary,
            Some(profile.submit_timeout()),
        )
    }

    /// Constructs a `DefiAdapterCtx` with optional submit context.
    ///
    /// Pass `None` for submit-only fields when building a preview-only context.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use stellar_agent_defi::adapter::DefiAdapterCtx;
    /// use stellar_agent_defi::pins::DefiContractPin;
    /// use stellar_agent_network::{Signer, StellarRpcClient};
    ///
    /// // (signer obtained from signer_from_keyring in production)
    /// # fn example(pin: &DefiContractPin, rpc: &StellarRpcClient, signer: &(dyn Signer + Send + Sync)) {
    /// let ctx = DefiAdapterCtx::new_with_submit_ctx(
    ///     pin, rpc,
    ///     Some(signer),
    ///     Some("Test SDF Network ; September 2015"),
    ///     Some("stellar:testnet"),
    ///     None, // secondary_rpc
    ///     Some(Duration::from_secs(60)),
    /// );
    /// # }
    /// ```
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_submit_ctx(
        pin: &'a DefiContractPin,
        primary_rpc: &'a StellarRpcClient,
        signer: Option<&'a (dyn Signer + Send + Sync)>,
        network_passphrase: Option<&'a str>,
        chain_id: Option<&'a str>,
        secondary_rpc: Option<&'a StellarRpcClient>,
        timeout: Option<std::time::Duration>,
    ) -> Self {
        Self {
            pin,
            primary_rpc,
            signer,
            network_passphrase,
            chain_id,
            secondary_rpc,
            timeout,
            audit_writer: None,
            sequence_floor: None,
            submission_recorder: None,
        }
    }
}

/// How long the authorization of a call stays valid if every ledger takes the
/// estimated close time. The authorization counts ledgers, so faster ledgers end
/// it earlier. The envelope itself carries no time bound.
const AUTHORIZATION_LIFETIME: Duration =
    Duration::from_secs(AUTH_VALIDITY_LEDGERS as u64 * ESTIMATED_LEDGER_CLOSE_SECONDS as u64);

/// Returns the signer, passphrase, chain id and bounded phase timeout.
///
/// # Errors
/// Returns invalid arguments if a required submission field is absent.
pub fn extract_submit_ctx<'a>(
    ctx: &'a DefiAdapterCtx<'_>,
) -> Result<(&'a (dyn Signer + Send + Sync), &'a str, &'a str, Duration), DefiAdapterError> {
    let signer = ctx
        .signer
        .ok_or_else(|| DefiAdapterError::InvalidArguments {
            reason: "submit ctx missing signer (use DefiAdapterCtx::new_with_submit_ctx)"
                .to_owned(),
        })?;
    let network_passphrase =
        ctx.network_passphrase
            .ok_or_else(|| DefiAdapterError::InvalidArguments {
                reason: "submit ctx missing network_passphrase".to_owned(),
            })?;
    let chain_id = ctx
        .chain_id
        .ok_or_else(|| DefiAdapterError::InvalidArguments {
            reason: "submit ctx missing chain_id".to_owned(),
        })?;
    Ok((signer, network_passphrase, chain_id, phase_timeout(ctx)))
}

/// The time each phase of a call may take: the inspection, the second read, the
/// steps before the send, and the send with the confirmation poll.
///
/// It is the context's timeout, at most the estimated authorization lifetime. Each phase
/// counts from its own start, so the poll can wait beyond the end of the
/// authorization.
#[must_use]
pub fn phase_timeout(ctx: &DefiAdapterCtx<'_>) -> Duration {
    ctx.timeout
        .unwrap_or(Duration::from_secs(DEFAULT_SUBMIT_TIMEOUT_SECS))
        .min(AUTHORIZATION_LIFETIME)
}

/// Checks the network binding and witness endpoints without a request.
///
/// # Errors
/// Refuses a mainnet target, a foreign chain id or a missing, invalid or same-host witness.
pub fn refuse_request(ctx: &DefiAdapterCtx<'_>) -> Result<(), DefiAdapterError> {
    let passphrase = ctx.network_passphrase.unwrap_or_default();
    refuse_mainnet_write(passphrase, ctx.primary_rpc.url())
        .map_err(|_| DefiAdapterError::MainnetWriteForbidden)?;
    let chain = ctx.chain_id.and_then(|chain_id| chain_id.parse().ok());
    if chain.is_none() || chain != Caip2::from_passphrase(passphrase) {
        return Err(DefiAdapterError::InvalidArguments {
            reason: "chain_id does not belong to the network passphrase".to_owned(),
        });
    }
    let secondary = checked_secondary_rpc_url(
        ctx.primary_rpc.url(),
        ctx.secondary_rpc.map(StellarRpcClient::url),
        passphrase,
    )
    .map_err(|e| DefiAdapterError::SigningRefusal {
        wire_code: "smart_account.ledger_witness_unavailable",
        message: format!("ledger witness unavailable: {e}"),
    })?;
    refuse_mainnet_write(passphrase, secondary).map_err(|_| DefiAdapterError::MainnetWriteForbidden)
}

// ─────────────────────────────────────────────────────────────────────────────
// DefiAdapter (the adapter trait)
// ─────────────────────────────────────────────────────────────────────────────

/// The DeFi adapter trait implemented by each protocol crate.
///
/// Declares verb identity, produces a [`DefiPreview`] from typed arguments and
/// a [`DefiAdapterCtx`], and hands off to submit via the [`SubmitWitness`] seam.
/// Guards are existing `Criterion` impls (no new policy engine).
///
/// # Context handle
///
/// The `&DefiAdapterCtx<'_>` parameter carries the structural context required
/// by protocol adapters (pin, RPC accessor, submit context) without forcing a
/// trait-signature change as adapters are added.
#[async_trait::async_trait]
pub trait DefiAdapter: Send + Sync + std::fmt::Debug {
    /// The verb identifier this adapter handles (e.g. `"vault"`, `"trade"`).
    ///
    /// Must be a stable, snake_case identifier unique within the dispatch
    /// registry.
    fn verb(&self) -> &'static str;

    /// Produces a typed [`DefiPreview`] from the supplied typed arguments and
    /// context.
    ///
    /// Called at the simulate step before the sign-time gate runs.  The preview
    /// is presented to the user for approval.
    ///
    /// # Errors
    ///
    /// Returns [`DefiAdapterError`] when preview construction fails (e.g. RPC
    /// error fetching oracle price, invalid argument combination).
    async fn preview(
        &self,
        args: &(dyn std::any::Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<DefiPreview, DefiAdapterError>;

    /// Executes the adapter's submit logic, consuming the [`SubmitWitness`].
    ///
    /// The `witness` was constructed by the dispatch seam from a
    /// `GateOutcome::Allow`; its existence proves that the gate ran.
    /// Skip-the-gate is structurally unrepresentable because `SubmitWitness`
    /// is only constructible by the seam.
    ///
    /// # Errors
    ///
    /// Returns [`DefiAdapterError`] when the submit step fails.
    async fn submit(
        &self,
        args: &(dyn std::any::Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
        witness: SubmitWitness,
    ) -> Result<(), DefiAdapterError>;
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
        reason = "test-only fixture construction"
    )]

    use super::*;

    #[test]
    fn defi_preview_new_constructor() {
        let p = DefiPreview::new(
            "blend",
            "supply",
            "stellar:testnet",
            "CAAAA\u{2026}AAAAB",
            "Supply 100 USDC",
        );
        assert_eq!(p.protocol, "blend");
        assert_eq!(p.verb, "supply");
        assert_eq!(p.network, "stellar:testnet");
        assert_eq!(p.contract_address_redacted, "CAAAA\u{2026}AAAAB");
        assert_eq!(p.summary, "Supply 100 USDC");
    }

    #[test]
    fn defi_adapter_ctx_new_with_submit_ctx() {
        use crate::pins::DefiContractPin;
        use stellar_agent_network::StellarRpcClient;

        let pin = DefiContractPin {
            protocol: "blend".to_owned(),
            version: "v2".to_owned(),
            profile: "default".to_owned(),
            network: "stellar:testnet".to_owned(),
            contract_address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_hash: [0u8; 32],
            abi_source_provenance: "test".to_owned(),
        };
        let rpc = StellarRpcClient::new("https://soroban-testnet.stellar.org").expect("valid URL");
        let ctx = super::DefiAdapterCtx::new_with_submit_ctx(
            &pin,
            &rpc,
            None,
            Some("Test SDF Network ; September 2015"),
            Some("stellar:testnet"),
            None,
            Some(std::time::Duration::from_secs(60)),
        );
        assert!(ctx.signer.is_none());
        assert_eq!(
            ctx.network_passphrase,
            Some("Test SDF Network ; September 2015")
        );
        assert_eq!(ctx.chain_id, Some("stellar:testnet"));
        assert!(ctx.secondary_rpc.is_none());
        assert_eq!(ctx.timeout, Some(std::time::Duration::from_secs(60)));
    }

    #[test]
    fn defi_preview_is_serde_roundtrip() {
        let preview = DefiPreview {
            protocol: "blend".to_owned(),
            verb: "supply".to_owned(),
            network: "stellar:testnet".to_owned(),
            contract_address_redacted: "CAAAA\u{2026}AAAAB".to_owned(),
            summary: "Supply 100 USDC to Blend pool".to_owned(),
        };
        let json = serde_json::to_string(&preview).expect("serialize");
        let back: DefiPreview = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(preview, back);
    }

    #[test]
    fn defi_preview_has_no_extra_opaque_field() {
        // The DefiPreview type must NOT have any field that would allow opaque
        // calldata to be smuggled through approval.  This test builds a DefiPreview
        // and verifies the JSON schema contains only the declared named fields.
        let preview = DefiPreview {
            protocol: "blend".to_owned(),
            verb: "supply".to_owned(),
            network: "stellar:testnet".to_owned(),
            contract_address_redacted: "CAAAA\u{2026}AAAAB".to_owned(),
            summary: "Supply 100 USDC".to_owned(),
        };
        let json = serde_json::to_value(&preview).expect("to_value");
        let obj = json.as_object().expect("is object");
        // Only the declared fields must appear.
        let allowed_keys: std::collections::BTreeSet<&str> = [
            "protocol",
            "verb",
            "network",
            "contract_address_redacted",
            "summary",
        ]
        .iter()
        .copied()
        .collect();
        for key in obj.keys() {
            assert!(
                allowed_keys.contains(key.as_str()),
                "unexpected field '{key}' in DefiPreview, no escape-hatch fields allowed"
            );
        }
    }
}
