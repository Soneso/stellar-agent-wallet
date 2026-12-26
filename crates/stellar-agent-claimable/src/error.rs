//! The error type of this crate.

use thiserror::Error;

/// Why a claimable balance cannot be read, evaluated or claimed.
///
/// The messages of the `claim.*` variants carry only public ledger data and
/// reasons, so a caller may show them unchanged.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClaimError {
    /// The input is none of the forms that [`crate::id::BalanceId::parse`] accepts.
    #[error("claim.invalid_balance_id: {detail}")]
    InvalidBalanceId {
        /// The reason, without the rejected input. A caller can paste a
        /// credential by mistake, and the message must not repeat it.
        detail: String,
    },

    /// The ledger holds no claimable balance with this id.
    #[error(
        "claim.balance_not_found: no claimable balance exists for this id; \
         it may already have been claimed, or the id may be incorrect"
    )]
    BalanceNotFound,

    /// The source account is not a claimant of the balance.
    #[error("claim.not_claimant: the source account must appear as a claimant on this balance")]
    NotClaimant,

    /// The predicate of the matched claimant is not satisfied at the evaluated time.
    #[error("claim.predicate_not_satisfied: {hint}")]
    PredicateNotSatisfied {
        /// What the known time bounds require, or a general sentence when there are
        /// none.
        hint: String,
    },

    /// The predicate has a form that [`crate::predicate`] refuses to evaluate.
    #[error("claim.predicate_unsupported: {detail}")]
    PredicateUnsupported {
        /// The reason for the refusal.
        detail: String,
    },

    /// The claiming account has no trustline for the issued asset.
    #[error(
        "claim.trustline_missing: no trustline for {code}:{issuer}; run the trustline verb first"
    )]
    TrustlineMissing {
        /// The asset code.
        code: String,
        /// The asset issuer G-strkey.
        issuer: String,
    },

    /// The trustline lacks full authorization. One that is authorized only to
    /// maintain liabilities cannot receive the asset either.
    #[error(
        "claim.trustline_not_authorized: the issuer has not authorized this account to hold {code}:{issuer}"
    )]
    TrustlineNotAuthorized {
        /// The asset code.
        code: String,
        /// The asset issuer G-strkey.
        issuer: String,
    },

    /// The amount does not fit in the room left on the trustline.
    #[error(
        "claim.trustline_limit: claiming {amount_stroops} stroops of {code}:{issuer} would exceed \
         the trustline limit ({headroom_stroops} stroops of headroom remain)"
    )]
    TrustlineLimit {
        /// The asset code.
        code: String,
        /// The asset issuer G-strkey.
        issuer: String,
        /// The amount of the balance, in stroops.
        amount_stroops: i64,
        /// `limit - balance - buying liabilities` of the trustline, in stroops.
        /// Negative when the endpoint reports a trustline above its limit.
        headroom_stroops: i64,
    },

    /// A network, decoding or validation error of the wallet crates.
    #[error("claim.wallet_error: {0}")]
    Wallet(#[from] stellar_agent_core::error::WalletError),
}

impl ClaimError {
    /// Returns the stable wire code. [`ClaimError::Wallet`] keeps the code of
    /// the error it wraps.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidBalanceId { .. } => "claim.invalid_balance_id",
            Self::BalanceNotFound => "claim.balance_not_found",
            Self::NotClaimant { .. } => "claim.not_claimant",
            Self::PredicateNotSatisfied { .. } => "claim.predicate_not_satisfied",
            Self::PredicateUnsupported { .. } => "claim.predicate_unsupported",
            Self::TrustlineMissing { .. } => "claim.trustline_missing",
            Self::TrustlineNotAuthorized { .. } => "claim.trustline_not_authorized",
            Self::TrustlineLimit { .. } => "claim.trustline_limit",
            Self::Wallet(e) => e.code(),
        }
    }
}

#[cfg(test)]
mod tests {
    use stellar_agent_core::error::{NetworkError, WalletError};

    use super::*;

    #[test]
    fn code_covers_every_direct_variant() {
        assert_eq!(
            ClaimError::InvalidBalanceId {
                detail: "x".to_owned()
            }
            .code(),
            "claim.invalid_balance_id"
        );
        assert_eq!(
            ClaimError::BalanceNotFound.code(),
            "claim.balance_not_found"
        );
        assert_eq!(ClaimError::NotClaimant.code(), "claim.not_claimant");
        assert_eq!(
            ClaimError::PredicateNotSatisfied {
                hint: "x".to_owned()
            }
            .code(),
            "claim.predicate_not_satisfied"
        );
        assert_eq!(
            ClaimError::PredicateUnsupported {
                detail: "x".to_owned()
            }
            .code(),
            "claim.predicate_unsupported"
        );
        assert_eq!(
            ClaimError::TrustlineMissing {
                code: "USDC".to_owned(),
                issuer: "GABC".to_owned()
            }
            .code(),
            "claim.trustline_missing"
        );
        assert_eq!(
            ClaimError::TrustlineNotAuthorized {
                code: "USDC".to_owned(),
                issuer: "GABC".to_owned()
            }
            .code(),
            "claim.trustline_not_authorized"
        );
        assert_eq!(
            ClaimError::TrustlineLimit {
                code: "USDC".to_owned(),
                issuer: "GABC".to_owned(),
                amount_stroops: 100,
                headroom_stroops: 50,
            }
            .code(),
            "claim.trustline_limit"
        );
    }

    #[test]
    fn wallet_passthrough_delegates_code() {
        let err = ClaimError::from(WalletError::Network(NetworkError::AccountNotFound {
            account_id: "GABC".to_owned(),
        }));
        assert_eq!(err.code(), "network.account_not_found");
    }

    #[test]
    fn display_messages_are_prefixed_with_code() {
        let err = ClaimError::BalanceNotFound;
        assert!(format!("{err}").starts_with("claim.balance_not_found"));
    }
}
