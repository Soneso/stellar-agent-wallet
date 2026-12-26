//! Assembles authorizations from a minted ledger record and the checked proofs.

use super::authorization::{EndpointBinding, Header, SignerBinding};
use super::{CheckedAuthorizationError, SignerRole};
use crate::policy_state::{MintRequest, MintedRecord};
use stellar_agent_core::protected::enablement::EnablementRecord;

/// The header of an authorization that the enrolled agent signer uses.
///
/// A transaction header also gets the oracle that may confirm a missing
/// transaction, and the submission anchor that `witness` supports.
#[allow(
    clippy::too_many_arguments,
    reason = "the header binds every independently checked proof"
)]
pub(in crate::checked) fn header<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    store: &crate::policy_state::PersistedWindowStore,
    request: &MintRequest,
    minted: MintedRecord,
    endpoint: &crate::endpoint_identity::EndpointIdentity,
    signer: &crate::keyring::EnrolledSigner,
    enablement: &EnablementRecord,
    witness: Option<&crate::cross_check::CrossCheckWitness>,
    audit: super::audit_readiness::AuditReadiness,
) -> Result<Header<C>, CheckedAuthorizationError> {
    let mut header = Header::assemble(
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
        *enablement.nonce_digest(),
        witness.and_then(|w| w.subject()),
        audit,
    )?;
    if let crate::policy_state::DomainBinding::Transaction { tx_hash, .. } = &request.binding {
        // The oracle host comes from the signed enablement, not from the
        // profile, so an edited profile cannot choose who confirms a negative
        // answer. It is set with or without an anchor.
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

/// The authorization of a minted message record.
///
/// It binds no endpoint and no witness, because signing a message reads no
/// endpoint. Its signer is the ephemeral SEP-10 key, which is not enrolled.
#[allow(
    clippy::too_many_arguments,
    reason = "the header binds every independently checked proof"
)]
pub(in crate::checked) fn message<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    store: &crate::policy_state::PersistedWindowStore,
    request: MintRequest,
    minted: MintedRecord,
    ephemeral_public_key: [u8; 32],
    enablement: &EnablementRecord,
    audit: super::audit_readiness::AuditReadiness,
) -> Result<
    super::authorization::Authorization<C, super::authorization::MessageSign>,
    CheckedAuthorizationError,
> {
    use super::authorization::{Authorization, MessageSignInner};
    let header = Header::assemble(
        context,
        store,
        &request,
        minted,
        None,
        SignerBinding {
            public_key: ephemeral_public_key,
            role: SignerRole::Sep10Ephemeral,
        },
        *enablement.nonce_digest(),
        None,
        audit,
    )?;
    Ok(Authorization {
        header,
        payload: MessageSignInner {
            binding: request.binding,
        },
    })
}
