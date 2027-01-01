//! Verification of a posted WebAuthn assertion, with the origin check that the shared primitive leaves to its caller.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};
use stellar_agent_core::approval::webauthn::{
    ClientDataOrigin, SIGN_COUNT_RANGE, normalize_der_to_compact_low_s, pre_verify_assertion,
};

use crate::wire::AssertionWire;

#[derive(Debug, Clone)]
pub(super) struct VerifiedAssertion {
    /// The authenticator's signature counter; `0` when it keeps none.
    pub(super) sign_count: u32,
}

/// The one error of every failed step.
///
/// It names no cause, so no caller can answer a prober whether the credential,
/// the challenge or the signature was wrong.
#[derive(Debug, thiserror::Error)]
#[error("webauthn assertion invalid")]
pub(super) struct VerifyAssertionError;

/// Verifies `wire` over `challenge` for the relying party `rp_id` and returns its counter.
///
/// `expected_origin` must be the origin the listener fixed at start, never a value from the request.
/// Another origin, a cross-origin ceremony or any top origin refuses, so an assertion
/// collected at another origin is useless here.
/// [`pre_verify_assertion`] documents the remaining checks, user verification among them.
///
/// The caller consumes `challenge` before the call and checks the returned counter after it;
/// this function does neither.
///
/// # Errors
///
/// Returns [`VerifyAssertionError`] when any step fails.
pub(super) fn verify_wire_assertion(
    wire: &AssertionWire,
    challenge: &[u8; 32],
    rp_id: &str,
    pubkey_uncompressed: &[u8; 65],
    expected_origin: &str,
) -> Result<VerifiedAssertion, VerifyAssertionError> {
    let authenticator_data = URL_SAFE_NO_PAD
        .decode(&wire.response.authenticator_data)
        .map_err(|_| VerifyAssertionError)?;
    let client_data_json = URL_SAFE_NO_PAD
        .decode(&wire.response.client_data_json)
        .map_err(|_| VerifyAssertionError)?;
    let signature_der = URL_SAFE_NO_PAD
        .decode(&wire.response.signature)
        .map_err(|_| VerifyAssertionError)?;

    let client_data: ClientDataOrigin =
        serde_json::from_slice(&client_data_json).map_err(|_| VerifyAssertionError)?;
    if !client_data.matches(expected_origin) {
        return Err(VerifyAssertionError);
    }

    let (normalised_sig, _was_high_s) =
        normalize_der_to_compact_low_s(&signature_der).map_err(|_| VerifyAssertionError)?;

    let rp_id_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();

    pre_verify_assertion(
        challenge,
        pubkey_uncompressed,
        &authenticator_data,
        &client_data_json,
        normalised_sig.as_bytes(),
        &rp_id_hash,
    )
    .map_err(|_| VerifyAssertionError)?;

    let sign_count = authenticator_data
        .get(SIGN_COUNT_RANGE)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_be_bytes)
        .ok_or(VerifyAssertionError)?;

    Ok(VerifiedAssertion { sign_count })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test-only")]
    use super::*;

    #[test]
    fn malformed_base64_is_refused() {
        let wire = AssertionWireForTest::malformed().into_wire();
        let err = verify_wire_assertion(
            &wire,
            &[0u8; 32],
            "wallet.internal",
            &[0x04u8; 65],
            "https://wallet.internal",
        );
        assert!(err.is_err());
    }

    /// Minimal local builder so this unit test does not depend on the
    /// crate's `test-helpers`-gated software authenticator (that helper is
    /// exercised end-to-end in `tests/` integration tests instead).
    struct AssertionWireForTest;
    impl AssertionWireForTest {
        fn malformed() -> Self {
            Self
        }
        fn into_wire(self) -> crate::wire::AssertionWire {
            crate::wire::AssertionWire {
                id: "not-valid-base64url!!".to_owned(),
                response: crate::wire::AssertionResponseWire {
                    authenticator_data: "***".to_owned(),
                    client_data_json: "***".to_owned(),
                    signature: "***".to_owned(),
                },
            }
        }
    }
}
