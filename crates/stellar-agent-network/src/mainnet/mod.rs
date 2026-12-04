//! Mainnet write authorization: the proofs network produces, the shared
//! digests, the one clock, and the authorization types that compose the
//! proofs into signing authority.
//!
//! - [`audit_readiness`]: the audit readiness proof and its producer.
//! - [`authority`]: the authority an action proceeds under, an operator
//!   approval or the verified policy's own decision.
//! - [`authorization`]: sealed chain/use authority with shared typed Header
//!   storage, compatible mainnet aliases, and shared binding, expiry, claim and
//!   consumption-expectation checks. Protected Testnet execution stays latched;
//!   Mainnet authority remains unconstructible without mainnet write support.
//! - [`canonical`]: the match of a rebuilt classic envelope against its
//!   stored canonical intent.
//! - [`clock`]: [`crate::clock`], the clock the ledger, the signing points, and
//!   the submit gate share.
//! - [`consumed`]: the proof a mainnet send depends on, that the submission
//!   consumed its authorization.
//! - [`digest`]: the content, entries, and bindings digests, and the shared
//!   subjects and labels by the names their consumers use.
//! - [`message`]: the SEP-10 message facts, the message use receipt, and the
//!   check of a challenge against the receipt before the ephemeral key signs.
//! - [`restriction`]: the live toolset grant evidence a restricted classic
//!   payment binds.
//! - [`soroban`]: the check of a Soroban authorization preimage against an
//!   intent authorization.
//!
//! The authorization ledger lives in the window-state store,
//! [`crate::policy_state::ledger`]. The proofs core owns are in
//! `stellar_agent_core::mainnet` and `stellar_agent_core::approval::witness`.

pub mod audit_readiness;
pub mod authority;
pub mod authorization;
pub mod canonical;
pub mod consumed;
pub mod digest;
#[cfg(all(feature = "mainnet-write", any(test, feature = "test-helpers")))]
pub(crate) mod fixtures;
pub mod holds;
pub mod message;
#[cfg(feature = "mainnet-write")]
pub(crate) mod mint;
pub(crate) mod refusal;
pub mod resolve;
pub mod restriction;
pub mod soroban;
#[cfg(all(feature = "mainnet-write", feature = "test-helpers"))]
#[doc(hidden)]
pub mod test_support;
pub(crate) mod types;

pub use crate::clock;
pub use refusal::{
    AccountingRefusal, MainnetAuthorizationError, MainnetPrecondition, TotalEpochRefusal,
};
pub use types::{
    AuditFacts, AuthorizationDomain, AuthorizationId, ConsumeBindingKind, HoldOwner,
    MainnetConsumer, MessageDomain, RecomputedFacts, SignerRole,
};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use serial_test::serial;

    /// An override installed through either path is read through the other.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn the_mainnet_path_reads_the_crate_clock() {
        let guard = crate::clock::set_now_ms_for_test(5);
        assert_eq!(super::clock::now_ms().unwrap(), 5);
        guard.set(9);
        assert_eq!(crate::mainnet::clock::now_ms().unwrap(), 9);
        drop(guard);

        let guard = super::clock::set_now_ms_for_test(11);
        assert_eq!(crate::clock::now_ms().unwrap(), 11);
        drop(guard);
    }

    /// A clock failure installed through either path refuses through the other.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_clock_failure_reaches_both_paths() {
        let guard = super::clock::set_clock_error_for_test();
        assert_eq!(
            crate::clock::now_ms().unwrap_err().code(),
            "wallet.clock_error"
        );
        drop(guard);

        let guard = crate::clock::set_clock_error_for_test();
        assert_eq!(
            super::clock::now_ms().unwrap_err().code(),
            "wallet.clock_error"
        );
        drop(guard);
        assert!(crate::clock::now_ms().unwrap() > 1_700_000_000_000);
    }
}
