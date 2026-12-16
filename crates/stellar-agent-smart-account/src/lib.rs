//! Smart-account orchestration layer for the Stellar agent wallet.
//!
//! # What this crate does
//!
//! Wraps the OpenZeppelin `stellar-accounts` v0.7.2 contract surface in typed primitives.
//! These support smart-account deployment,
//! context-rule install + auth-digest binding, WebAuthn passkey signer, atomic
//! signer-threshold updates, signer-set baseline checks before signing, wasm-hash
//! pinning, verifier migration,
//! active-rule enumeration, multicall, and upgrade timelock (configurable on-chain execution delay).
//!
//! Every signed submission signs the caller's own host function as the root
//! of the authorized invocation tree, with only the sub-invocations the caller
//! declares under it (see [`submit::DeclaredSubInvocations`]). A simulated
//! tree outside that is refused before anything is signed, so the RPC that
//! answers the simulation cannot choose what the wallet authorizes.
//!
//! # What this crate does NOT do
//!
//! - Submit transactions or connect to a network (that is `stellar-agent-network`).
//! - Evaluate wallet policy rules (that is `stellar-agent-core::policy`).
//! - Manage keypairs, signing keys, or the platform keyring (that is
//!   `stellar-agent-core::wallet` and `stellar-agent-network::signing`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
// `SaError::SignerSetDiverged` carries two `SignerSetView` values, the optional
// transaction hash and forensic `String` fields, which exceeds the 128-byte
// default threshold. The variant is intentionally rich: operators need the full
// signer-set state to diagnose divergence without a separate audit-log query.
// The error is always converted to `Box<dyn Error>` or serialised before
// crossing ABI boundaries.
#![allow(
    clippy::result_large_err,
    reason = "SaError::SignerSetDiverged carries full SignerSetView diagnostic state by design"
)]

pub mod bindings;
#[cfg(any(test, feature = "test-helpers"))]
pub mod cap85_beacon;
pub mod deployment;
pub mod ed25519_verifier;
pub mod error;
pub mod managers;
pub mod multicall;
pub mod signers;
pub mod signing;
pub mod simple_threshold_policy;
pub mod spending_limit_policy;
pub mod submit;
// Manager builders for tests and live suites: a rule manager and its signers
// manager over one audit writer, as production wires them. Gated at the
// module so the builders never reach the public rustdoc of a release build.
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_helpers;
// Typed signing payloads for the signer tests.
#[cfg(test)]
mod test_payloads;
pub mod timelock;
pub(crate) mod timelock_submit;
pub mod verifier_allowlist;
pub mod verifiers;
// Binds every embedded Wasm constant, pinned digest, and allowlist entry to
// one vendored file.
#[cfg(test)]
mod vendored_wasm_tests;
pub mod webauthn;
pub mod webauthn_verifier;
pub mod weighted_threshold_policy;

pub use error::{AdminOrOwnerKey, SaError, SubmissionUnresolvedKind};
pub use managers::migration::{
    MigrationPlan, MigrationPlanner, MigrationSubmitResult, PendingAddStep, RuleMigration,
    SignerMigrationStep, SignerStepSubmitOutcome,
};
pub use submit::{MulticallCheck, ResolvedFeePerOp};
pub use verifier_allowlist::{VERIFIER_ALLOWLIST, VerifierAllowlistEntry, VerifierAuditStatus};

/// RPC and submission timeout of a smart-account command, in seconds, when
/// the caller sets none.
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 60;

// Full-fidelity OZ `Signer` ScVal decoder, always compiled at `pub` in
// `managers/signers.rs`; the crate-root re-export is gated here so
// integration tests compiled with `features = ["test-helpers"]` import it
// from the crate root. The decoder returns `SignerDecodeError` for a signer
// the wallet cannot represent, and every read of a rule's signer set refuses
// the observation on that error: an observed signer set always holds every
// signer of the rule.
//
// Gate visibility at the re-export, not the definition — `#[doc(hidden)] pub fn`
// leaks the symbol into public rustdoc.
#[cfg(any(test, feature = "test-helpers"))]
pub use managers::signers::{DecodedOnChainSigner, SignerDecodeError, decode_signer_scval_full};

// `derive_schedule_salt` in `timelock.rs` is split into a private `_impl`
// (always compiled, used by the production call site) and a feature-gated
// `pub fn` wrapper (only compiled under `test-helpers` or `cfg(test)`).
// Adversarial fixture tests that need to call it directly reach the public
// wrapper via this re-export.
//
// Test-only public helpers MUST be feature-gated; `#[doc(hidden)] pub fn`
// leaks the symbol into public rustdoc.
#[cfg(any(test, feature = "test-helpers"))]
pub use timelock::derive_schedule_salt;
