//! Sealed composition of checked proofs and durable authorization records.

use super::authorization::{EndpointBinding, Header, SignerBinding};
use super::{MainnetAuthorizationError, SignerRole};
use crate::policy_state::{MintRequest, MintedRecord};
use stellar_agent_core::mainnet::enablement::EnablementRecord;

/// The header of an authorization the enrolled agent signer acts under,
/// bound to the endpoint identity the resolver established.
///
/// A transaction header also carries its
/// [`OracleScope`](super::authorization::OracleScope) from `context` and
/// `enablement`, and its submission anchor when `witness` yields one.
#[allow(
    clippy::too_many_arguments,
    reason = "the header binds every independently checked proof"
)]
pub(crate) fn header<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    store: &crate::policy_state::PersistedWindowStore,
    request: &MintRequest,
    minted: MintedRecord,
    endpoint: &crate::endpoint_identity::EndpointIdentity,
    signer: &crate::keyring::EnrolledSigner,
    enablement: &EnablementRecord,
    witness: Option<&crate::cross_check::CrossCheckWitness>,
    audit: super::audit_readiness::AuditReadiness,
) -> Result<Header<C>, MainnetAuthorizationError> {
    let mut header = assemble(
        context,
        store,
        request,
        minted,
        Some(EndpointBinding {
            authority: endpoint.authority().to_owned(),
            client_id: endpoint.client_id(),
        }),
        SignerBinding {
            public_key: signer.public_key(),
            role: SignerRole::AgentSigner,
        },
        enablement,
        witness.and_then(|w| w.subject()),
        audit,
    )?;
    if let crate::policy_state::DomainBinding::Transaction { tx_hash, .. } = &request.binding {
        // Every transaction authorization carries its oracle scope, with or
        // without an anchor: the checked profile's chain and protection, and
        // the oracle host the owner signed into the verified enablement.
        header.oracle_scope = Some(super::authorization::OracleScope::new(
            context.profile().protection_requirements(),
            enablement.oracle_host().to_owned(),
        ));
        header.submission_anchor = witness.and_then(|witness| {
            crate::policy_state::SubmissionAnchor::from_witness(
                crate::policy_state::ChainScope::for_chain(context.chain()),
                witness,
                *tx_hash,
                header.issued_at_ms,
            )
        });
    }
    Ok(header)
}

/// The Message arm: the authorization of a minted zero-value message record.
///
/// The record binds no endpoint, because a message signing reaches no RPC
/// endpoint, and its signer is the SEP-10 ephemeral key in the
/// [`SignerRole::Sep10Ephemeral`] role, not an enrolled signer. It binds no
/// witness subject. The binding moves out of `request` into the
/// authorization.
#[allow(
    clippy::too_many_arguments,
    reason = "the header binds every independently checked proof"
)]
#[cfg(feature = "mainnet-write")]
pub(crate) fn message(
    context: &crate::MainnetWriteContext,
    store: &crate::policy_state::PersistedWindowStore,
    request: MintRequest,
    minted: MintedRecord,
    ephemeral_public_key: [u8; 32],
    enablement: &EnablementRecord,
    audit: super::audit_readiness::AuditReadiness,
) -> Result<super::authorization::MainnetMessageSignAuthorization, MainnetAuthorizationError> {
    use super::authorization::{MainnetMessageSignAuthorization, MessageSignInner};
    let header = assemble(
        context,
        store,
        &request,
        minted,
        None,
        SignerBinding {
            public_key: ephemeral_public_key,
            role: SignerRole::Sep10Ephemeral,
        },
        enablement,
        None,
        audit,
    )?;
    Ok(MainnetMessageSignAuthorization {
        header,
        payload: MessageSignInner {
            binding: request.binding,
        },
    })
}

/// Delegates assembly to the checked chain's existing Header boundary.
/// The verified enablement supplies its nonce digest; the remaining proofs
/// and minted record pass through unchanged.
#[allow(
    clippy::too_many_arguments,
    reason = "the header binds every independently checked proof"
)]
fn assemble<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    store: &crate::policy_state::PersistedWindowStore,
    request: &MintRequest,
    minted: MintedRecord,
    endpoint: Option<EndpointBinding>,
    signer: SignerBinding,
    enablement: &EnablementRecord,
    witness_subject: Option<[u8; 32]>,
    audit: super::audit_readiness::AuditReadiness,
) -> Result<Header<C>, MainnetAuthorizationError> {
    Header::assemble(
        context,
        store,
        request,
        minted,
        endpoint,
        signer,
        *enablement.nonce_digest(),
        witness_subject,
        audit,
    )
}
