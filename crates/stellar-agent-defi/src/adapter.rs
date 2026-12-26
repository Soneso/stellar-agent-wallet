//! The adapter trait of the DeFi protocol crates, its context and its preview.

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

/// Preview of a call, for display and for JSON output.
///
/// It has no field for raw call data. The text of `summary` comes from the
/// adapter, which must name every amount and party the user has to judge.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct DefiPreview {
    /// Protocol identifier, such as `defindex` or `soroswap`.
    pub protocol: String,
    /// Operation, such as `deposit`, `withdraw` or `trade`.
    pub verb: String,
    /// Network identifier of the pin, such as `stellar:testnet`.
    pub network: String,
    /// Contract address, first five and last five characters.
    pub contract_address_redacted: String,
    /// One line that describes the operation.
    pub summary: String,
}

impl DefiPreview {
    /// Builds a preview. The caller shortens the contract address.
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

/// What an adapter needs for a preview or a submission.
///
/// A preview context may leave the optional fields at `None`, except where the
/// adapter reads one. A submission needs the signer, the passphrase, the chain
/// id, the secondary endpoint and the recorder. A missing one refuses before
/// any request.
///
/// The caller makes the parts belong together. The pin must name the contract in
/// the arguments, on the network of the chain id, and the policy gate must have
/// judged this same call. The adapters do not compare the pin with the arguments.
#[non_exhaustive]
pub struct DefiAdapterCtx<'a> {
    /// The contract to call, with the code hash it must have.
    pub pin: &'a DefiContractPin,
    /// Client for reads and for the submission.
    pub primary_rpc: &'a StellarRpcClient,
    /// Signs the smart-account authorization and the transaction envelope.
    pub signer: Option<&'a (dyn Signer + Send + Sync)>,
    /// Passphrase of the target network.
    pub network_passphrase: Option<&'a str>,
    /// CAIP-2 chain id. It must belong to `network_passphrase`.
    pub chain_id: Option<&'a str>,
    /// Second endpoint, on another host, that must agree with the primary one.
    ///
    /// A submission refuses without it. A read without it trusts the primary
    /// endpoint alone.
    pub secondary_rpc: Option<&'a StellarRpcClient>,
    /// Time limit for each phase, see [`phase_timeout`].
    pub timeout: Option<std::time::Duration>,
    /// Writes the `sa_raw_invocation` audit row of a failed submission.
    ///
    /// A confirmed submission writes its rows through `submission_recorder`.
    /// Open the writer with the profile's audit chain key, so that
    /// `audit verify` covers the row.
    pub audit_writer:
        Option<std::sync::Arc<std::sync::Mutex<stellar_agent_core::audit_log::AuditWriter>>>,
    /// Floor for the source account's sequence number, shared between calls.
    ///
    /// A submission waits a bounded time for the endpoint to reach the floor, then
    /// goes on with what it reports. When `submit_signed_invoke` confirms a
    /// submission, it records its sequence number here. This reduces stale
    /// reads.
    /// The MCP server sets the floor. The CLI passes `None`, because its processes
    /// keep no history between calls.
    pub sequence_floor: Option<&'a dyn stellar_agent_network::SequenceFloorHook>,
    /// Admits the signature before it is made and records the submission.
    pub submission_recorder: Option<&'a dyn stellar_agent_network::SubmissionRecorder>,
}

impl<'a> DefiAdapterCtx<'a> {
    /// Builds a context without signer, writer and recorder, with the profile's
    /// timeout.
    ///
    /// It checks no profile. The caller refuses a protected profile before this
    /// call, because DeFi calls support standard profiles only.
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

    /// Builds a context without audit writer, sequence floor and recorder.
    ///
    /// A caller that submits must set the recorder afterwards. Without the audit
    /// writer, a failed submission leaves no `sa_raw_invocation` row.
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

/// How long a signed authorization stays valid if every ledger takes the
/// estimated close time.
///
/// The authorization counts ledgers, so faster ledgers end it earlier. The
/// envelope itself carries no time bound.
const AUTHORIZATION_LIFETIME: Duration =
    Duration::from_secs(AUTH_VALIDITY_LEDGERS as u64 * ESTIMATED_LEDGER_CLOSE_SECONDS as u64);

/// Returns the signer, passphrase, chain id and phase timeout of a submission.
///
/// # Errors
///
/// [`DefiAdapterError::InvalidArguments`] when the signer, the passphrase or the
/// chain id is absent.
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

/// Returns the time limit of each phase of a call: the inspection, the second
/// read, the steps before the send, and the send with its confirmation.
///
/// It is the context's timeout, or the default submit timeout. It is at most the
/// estimated authorization lifetime. Each phase counts from its own start, so the
/// wait for confirmation can go past the end of the authorization.
#[must_use]
pub fn phase_timeout(ctx: &DefiAdapterCtx<'_>) -> Duration {
    ctx.timeout
        .unwrap_or(Duration::from_secs(DEFAULT_SUBMIT_TIMEOUT_SECS))
        .min(AUTHORIZATION_LIFETIME)
}

/// Refuses a submission that the wallet can judge without a request.
///
/// Call it before the first request of a submission.
///
/// # Errors
///
/// - [`DefiAdapterError::MainnetWriteForbidden`] for the mainnet passphrase
///   or when one of the two endpoints is recognized as mainnet.
/// - [`DefiAdapterError::InvalidArguments`] when the chain id is absent or
///   belongs to another network than the passphrase.
/// - [`DefiAdapterError::SigningRefusal`] when the secondary endpoint is absent,
///   when either URL is not usable, or when both name the same host. One host
///   would then confirm its own answers.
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

/// A DeFi protocol as the CLI and the MCP server call it.
#[async_trait::async_trait]
pub trait DefiAdapter: Send + Sync + std::fmt::Debug {
    /// Verb of this adapter: a stable `snake_case` name that no other adapter uses
    /// and that [`crate::dispatch::dispatch_gate`] knows.
    fn verb(&self) -> &'static str;

    /// Describes the call. It can send read requests, but signs nothing and submits
    /// no transaction.
    ///
    /// The type behind `args` is the one the adapter names.
    ///
    /// # Errors
    ///
    /// [`DefiAdapterError`] when the arguments are invalid or a read that the
    /// preview needs fails.
    async fn preview(
        &self,
        args: &(dyn std::any::Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<DefiPreview, DefiAdapterError>;

    /// Signs and submits the call.
    ///
    /// The caller runs the policy gate before this call. The witness proves only
    /// that some verb is registered, so the caller must have checked the verb of
    /// this adapter.
    ///
    /// The implementation declares the complete invocation tree that it expects
    /// and refuses any other before signing. A signed authorization entry is not
    /// bound to one transaction, so the signed tree is what limits its use.
    ///
    /// # Errors
    ///
    /// [`DefiAdapterError`] when the call is refused, fails or has an unknown
    /// outcome. In the last case the call can still execute. Look up its receipt
    /// before you submit it again.
    async fn submit(
        &self,
        args: &(dyn std::any::Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
        witness: SubmitWitness,
    ) -> Result<(), DefiAdapterError>;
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
