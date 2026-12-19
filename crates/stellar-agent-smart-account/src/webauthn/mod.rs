//! WebAuthn passkey signer for smart-account authentication.
//!
//! The module is structured as a directory with the following submodules:
//!
//! | Submodule        | Contents                                                           |
//! |------------------|--------------------------------------------------------------------|
//! | `sig_data`       | XDR encoders (`WebAuthnAssertion` re-export from `stellar-agent-network::signing`) |
//! | `sig_normalize`  | DER → compact + low-S normalisation                               |
//! | `passkey_signer` | `PasskeySignHandle` + `AssertionInput` type                       |
//! | `verifiers`      | Verifier-contract address registry (pending)                      |
//!
//! WebAuthn ceremony bytes are produced by the browser-handoff path
//! (`stellar-agent-webauthn-bridge`) and stored in the approval spine before
//! this signer pipeline runs.
pub mod passkey_signer;
pub mod sig_data;
pub mod sig_normalize;

pub use passkey_signer::{AssertionInput, PasskeyCredentialRecord, PasskeySignHandle};
pub use sig_data::{WebAuthnAssertion, encode_webauthn_sig_data_scval};
pub use sig_normalize::{NormalisedSignature, normalize_der_to_compact_low_s};
