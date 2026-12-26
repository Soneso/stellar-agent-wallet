//! Stable, redacted MPP errors.

use stellar_agent_core::error::{NetworkError, RPC_CREDENTIAL_REFUSED};
use thiserror::Error;

/// Stable MPP error code used by CLI and MCP adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MppErrorCode {
    /// An input exceeded a named bound.
    InputTooLarge,
    /// An input file or stream could not be read.
    InputUnreadable,
    /// A challenge was malformed.
    ChallengeInvalid,
    /// More than one supported challenge remained after selection.
    ChallengeAmbiguous,
    /// A challenge was expired or too close to expiry.
    ChallengeExpired,
    /// A challenge did not bind to its request context.
    ChallengeMismatch,
    /// The payment method is unsupported.
    UnsupportedMethod,
    /// The payment intent is unsupported.
    UnsupportedIntent,
    /// The requested payment mode is unsupported.
    UnsupportedMode,
    /// The selected network is forbidden.
    NetworkForbidden,
    /// Approval is required before authorization.
    ApprovalRequired,
    /// The approval is missing, expired, or inconsistent with the prepared charge.
    ApprovalInvalid,
    /// Approval surfaces report inconsistent terms before attestation.
    /// MPP commit reports all approval mismatches as [`Self::ApprovalInvalid`].
    EntryInconsistent,
    /// No authorization matches the supplied identifier.
    AuthorizationNotFound,
    /// The state of the authorization does not allow the step: it was already
    /// consumed, or a ledger result names a charge that was never signed.
    AuthorizationReplayed,
    /// Authorization outcome cannot safely be retried.
    AuthorizationIndeterminate,
    /// Durable authorization state was unavailable.
    StateUnavailable,
    /// Transaction simulation failed validation.
    SimulationFailed,
    /// Authorization signing failed.
    SigningFailed,
    /// The constructed credential exceeded its bound.
    CredentialTooLarge,
    /// A receipt was malformed.
    ReceiptInvalid,
    /// A receipt or a ledger result contradicted the recorded one.
    ReceiptConflict,
    /// Ledger reconciliation could not establish an outcome.
    ReconciliationUnavailable,
}

impl MppErrorCode {
    /// Returns the stable dotted wire code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputTooLarge => "mpp.input_too_large",
            Self::InputUnreadable => "mpp.input_unreadable",
            Self::ChallengeInvalid => "mpp.challenge_invalid",
            Self::ChallengeAmbiguous => "mpp.challenge_ambiguous",
            Self::ChallengeExpired => "mpp.challenge_expired",
            Self::ChallengeMismatch => "mpp.challenge_mismatch",
            Self::UnsupportedMethod => "mpp.unsupported_method",
            Self::UnsupportedIntent => "mpp.unsupported_intent",
            Self::UnsupportedMode => "mpp.unsupported_mode",
            Self::NetworkForbidden => "mpp.network_forbidden",
            Self::ApprovalRequired => "mpp.approval_required",
            Self::ApprovalInvalid => "mpp.approval_invalid",
            Self::EntryInconsistent => "approval.entry_inconsistent",
            Self::AuthorizationNotFound => "mpp.authorization_not_found",
            Self::AuthorizationReplayed => "mpp.authorization_replayed",
            Self::AuthorizationIndeterminate => "mpp.authorization_indeterminate",
            Self::StateUnavailable => "mpp.state_unavailable",
            Self::SimulationFailed => "mpp.simulation_failed",
            Self::SigningFailed => "mpp.signing_failed",
            Self::CredentialTooLarge => "mpp.credential_too_large",
            Self::ReceiptInvalid => "mpp.receipt_invalid",
            Self::ReceiptConflict => "mpp.receipt_conflict",
            Self::ReconciliationUnavailable => "mpp.reconciliation_unavailable",
        }
    }
}

/// Bounded error returned by the MPP library.
#[derive(Debug, Error)]
#[error("{code}: {}", self.message())]
pub struct MppError {
    code: &'static str,
    message: &'static str,
    pub(crate) request: Option<stellar_agent_core::error::SignedRequest>,
}

impl MppError {
    /// Creates a redacted error from a stable code and static message.
    #[must_use]
    pub const fn new(code: MppErrorCode, message: &'static str) -> Self {
        Self {
            code: code.as_str(),
            message,
            request: None,
        }
    }

    /// The error of a failed RPC read. A credential that the endpoint refused
    /// keeps the code of `error`, and every other failure gives `otherwise`.
    ///
    /// The message leaves out the endpoint, because MPP errors name no URL.
    pub(crate) fn from_read(error: &NetworkError, otherwise: fn() -> Self) -> Self {
        match error {
            NetworkError::RpcCredentialRejected { .. } => Self {
                code: error.code(),
                message: RPC_CREDENTIAL_REFUSED,
                request: None,
            },
            _ => otherwise(),
        }
    }

    /// Returns the stable dotted wire code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the bounded, redacted diagnostic.
    #[must_use]
    pub fn message(&self) -> String {
        match &self.request {
            Some(request) => format!(
                "{}. {}",
                self.message,
                stellar_agent_core::error::signed_retry(request.ledger)
            ),
            None => self.message.to_owned(),
        }
    }

    /// Preserves the public identifiers of a withheld charge on both surfaces.
    #[must_use]
    pub fn envelope(&self) -> stellar_agent_core::Envelope<()> {
        let envelope = stellar_agent_core::Envelope::err_raw(self.code, self.message);
        envelope.after_signed_request(self.request.as_ref())
    }

    /// The refusal of an input that is longer than its limit.
    #[must_use]
    pub const fn input_too_large() -> Self {
        Self::new(
            MppErrorCode::InputTooLarge,
            "MPP input exceeds the size limit",
        )
    }

    /// The refusal of an input file or stream that cannot be read. It names no
    /// path.
    #[must_use]
    pub const fn input_unreadable() -> Self {
        Self::new(
            MppErrorCode::InputUnreadable,
            "MPP input is missing, a link, no regular file, or unreadable",
        )
    }

    /// The uniform refusal for an identifier the profile holds no
    /// authorization for.
    ///
    /// Every surface that answers an identifier lookup returns this exact
    /// value: the store's own not-found arms and the adapters' first-run path,
    /// where the profile has never minted MPP state. An unknown authorization
    /// is the same answer whether the store is absent, empty, or simply lacks
    /// the identifier, so the caller cannot use the refusal to probe which of
    /// those it is.
    #[must_use]
    pub const fn authorization_not_found() -> Self {
        Self::new(
            MppErrorCode::AuthorizationNotFound,
            "no MPP authorization matches the supplied identifier",
        )
    }

    /// The generic refusal when MPP authorization state is unavailable.
    ///
    /// Shared across the store, service, CLI, and MCP adapters. A state
    /// failure with its own remedy has its own text.
    #[must_use]
    pub const fn state_unavailable() -> Self {
        Self::new(
            MppErrorCode::StateUnavailable,
            "MPP authorization state is unavailable",
        )
    }

    /// The refusal when another holder has the lock of the MPP state or of the
    /// approval store.
    #[must_use]
    pub const fn state_locked() -> Self {
        Self::new(
            MppErrorCode::StateUnavailable,
            "The MPP state or the approval store is locked",
        )
    }

    /// The refusal when MPP charge is invoked on a network other than Stellar
    /// testnet.
    #[must_use]
    pub const fn network_forbidden() -> Self {
        Self::new(
            MppErrorCode::NetworkForbidden,
            "MPP charge is enabled only on Stellar testnet",
        )
    }

    /// The uniform refusal when MPP approval is missing, invalid, or expired.
    #[must_use]
    pub const fn approval_invalid() -> Self {
        Self::new(
            MppErrorCode::ApprovalInvalid,
            "MPP approval is missing, invalid, or expired",
        )
    }

    /// The uniform refusal when sponsored authorization signing fails.
    #[must_use]
    pub const fn signing_failed() -> Self {
        Self::new(
            MppErrorCode::SigningFailed,
            "sponsored authorization signing failed",
        )
    }
}

/// The refusal of a step that the state of the authorization no longer allows.
pub(crate) const fn replay_error() -> MppError {
    MppError::new(
        MppErrorCode::AuthorizationReplayed,
        "MPP authorization has already been consumed",
    )
}

/// The refusal of a ledger result for a charge that has no signature of this
/// wallet, so no transaction can have settled it.
pub(crate) const fn never_signed_error() -> MppError {
    MppError::new(
        MppErrorCode::AuthorizationReplayed,
        "this MPP charge was never signed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_code_has_a_stable_wire_name() {
        let cases = [
            (MppErrorCode::InputTooLarge, "mpp.input_too_large"),
            (MppErrorCode::InputUnreadable, "mpp.input_unreadable"),
            (MppErrorCode::ChallengeInvalid, "mpp.challenge_invalid"),
            (MppErrorCode::ChallengeAmbiguous, "mpp.challenge_ambiguous"),
            (MppErrorCode::ChallengeExpired, "mpp.challenge_expired"),
            (MppErrorCode::ChallengeMismatch, "mpp.challenge_mismatch"),
            (MppErrorCode::UnsupportedMethod, "mpp.unsupported_method"),
            (MppErrorCode::UnsupportedIntent, "mpp.unsupported_intent"),
            (MppErrorCode::UnsupportedMode, "mpp.unsupported_mode"),
            (MppErrorCode::NetworkForbidden, "mpp.network_forbidden"),
            (MppErrorCode::ApprovalRequired, "mpp.approval_required"),
            (MppErrorCode::ApprovalInvalid, "mpp.approval_invalid"),
            (
                MppErrorCode::EntryInconsistent,
                "approval.entry_inconsistent",
            ),
            (
                MppErrorCode::AuthorizationNotFound,
                "mpp.authorization_not_found",
            ),
            (
                MppErrorCode::AuthorizationReplayed,
                "mpp.authorization_replayed",
            ),
            (
                MppErrorCode::AuthorizationIndeterminate,
                "mpp.authorization_indeterminate",
            ),
            (MppErrorCode::StateUnavailable, "mpp.state_unavailable"),
            (MppErrorCode::SimulationFailed, "mpp.simulation_failed"),
            (MppErrorCode::SigningFailed, "mpp.signing_failed"),
            (MppErrorCode::CredentialTooLarge, "mpp.credential_too_large"),
            (MppErrorCode::ReceiptInvalid, "mpp.receipt_invalid"),
            (MppErrorCode::ReceiptConflict, "mpp.receipt_conflict"),
            (
                MppErrorCode::ReconciliationUnavailable,
                "mpp.reconciliation_unavailable",
            ),
        ];
        for (code, expected) in cases {
            assert_eq!(code.as_str(), expected);
        }
        let error = MppError::new(MppErrorCode::SigningFailed, "redacted");
        assert_eq!(error.code(), "mpp.signing_failed");
        assert_eq!(error.message(), "redacted");
        assert_eq!(error.to_string(), "mpp.signing_failed: redacted");
    }

    /// The shared constructor is the single source of the identifier-lookup
    /// refusal: every surface returns these exact bytes, so a caller cannot
    /// tell a store that lacks the identifier from a profile that has no
    /// store yet.
    #[test]
    fn the_not_found_constructor_carries_the_authorization_not_found_code() {
        let error = MppError::authorization_not_found();
        assert_eq!(error.code(), MppErrorCode::AuthorizationNotFound.as_str());
        assert_eq!(error.code(), "mpp.authorization_not_found");
        assert_eq!(
            error.message(),
            "no MPP authorization matches the supplied identifier"
        );
    }

    /// The shared constructors return the exact wire codes and messages that
    /// every MPP adapter and store surface shares.
    #[test]
    fn shared_error_constructors_carry_their_wire_codes_and_messages() {
        let cases = [
            (
                MppError::input_too_large(),
                "mpp.input_too_large",
                "MPP input exceeds the size limit",
            ),
            (
                MppError::input_unreadable(),
                "mpp.input_unreadable",
                "MPP input is missing, a link, no regular file, or unreadable",
            ),
            (
                MppError::state_unavailable(),
                "mpp.state_unavailable",
                "MPP authorization state is unavailable",
            ),
            (
                MppError::state_locked(),
                "mpp.state_unavailable",
                "The MPP state or the approval store is locked",
            ),
            (
                MppError::network_forbidden(),
                "mpp.network_forbidden",
                "MPP charge is enabled only on Stellar testnet",
            ),
            (
                MppError::approval_invalid(),
                "mpp.approval_invalid",
                "MPP approval is missing, invalid, or expired",
            ),
            (
                MppError::signing_failed(),
                "mpp.signing_failed",
                "sponsored authorization signing failed",
            ),
        ];
        for (error, code, message) in cases {
            assert_eq!(error.code(), code);
            assert_eq!(error.message(), message);
        }
    }
}
