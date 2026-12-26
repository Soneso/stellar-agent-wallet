//! Per-request ephemeral ed25519 signing flow for SEP-10 authentication.
//!
//! [`auth_with_ephemeral_key`] is the production entry point for the SEP-10
//! client-side flow on every network except mainnet:
//!
//! 1. Generate a fresh `ed25519_dalek::SigningKey` via `rand_core::OsRng` (one
//!    key per call; never reused or persisted).
//! 2. Fetch and validate the SEP-10 challenge via
//!    [`Sep10Client::fetch_challenge`].
//! 3. Check the time bounds of the challenge again, then sign it: compute the
//!    `TransactionSignaturePayload` SHA-256 hash and produce a
//!    `DecoratedSignature` with the ephemeral pub-key hint (last 4 bytes of the
//!    32-byte public key).
//! 4. Attach the `DecoratedSignature` to the envelope and re-encode to base64.
//! 5. Submit the signed challenge via
//!    [`Sep10Client::submit_signed_challenge`] → return `Sep10Session`.
//! 6. The `SigningKey` drops at end of function scope and is zeroed automatically
//!    via `ed25519_dalek::SigningKey`'s `ZeroizeOnDrop` impl (dalek 3.0.0).
//!
//! Checked authentication on Testnet and Mainnet has two steps.
//! [`prepare_ephemeral_auth`] generates the key and seals the validated
//! challenge in a [`PreparedEphemeralAuth`]. The caller obtains and consumes
//! a message authorization for its facts. [`complete_ephemeral_auth_authorized`]
//! checks the receipt, signs once, verifies the signature and submits it.
//!
//! # Memory discipline
//!
//! The ephemeral key lifetime is bounded to one authentication: the stack
//! frame of [`auth_with_ephemeral_key`], or the [`PreparedEphemeralAuth`]
//! value that [`complete_ephemeral_auth_authorized`] consumes. The key is
//! throwaway one-shot and is zeroed automatically on drop via
//! `ZeroizeOnDrop`. No mlock is required for a per-request throwaway key.

use crate::challenge::{
    Challenge, ChallengeEnvelopeDecodeError, decode_v1_challenge_envelope, signature_payload_hash,
};
use crate::client::{
    ChallengeRequest, Sep10Client, system_time_unix_secs, web_auth_domain_for_endpoint,
};
use crate::error::Sep10Error;
use crate::session::Sep10Session;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use stellar_agent_core::error::{MAINNET_SIGNING_REFUSAL_DETAIL, NetworkError, WalletError};
use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
use stellar_agent_core::protocol_consts::MAX_TRANSACTION_SIGNATURES;
#[cfg(any(test, feature = "test-helpers"))]
use stellar_agent_network::checked::AuthorizationId;
use stellar_agent_network::checked::MessageDomain;
use stellar_agent_network::checked::message::MessageFacts;
use stellar_agent_network::checked::message::{
    ChallengeFacts, MessageUseReceipt, check_challenge_against_receipt,
};
use stellar_agent_network::checked::{
    CheckedAuthorizationError, CheckedConsumer, CheckedPrecondition,
};
use stellar_agent_network::{CheckedChain, quote_server_text};
use stellar_xdr::{
    DecoratedSignature, Limits, SignatureHint, TransactionEnvelope, TransactionV1Envelope, WriteXdr,
};

/// Derives the G-key strkey for an ed25519 `VerifyingKey`.
fn ephemeral_account_id(signing_key: &SigningKey) -> String {
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let pk = stellar_strkey::ed25519::PublicKey(pubkey_bytes);
    // stellar-strkey to_string() returns heapless::String<N>; format! via
    // Display coerces it to heap-allocated String.
    format!("{pk}")
}

#[cfg(test)]
thread_local! {
    /// Keys generated on this thread, so a test can show that a refusal
    /// precedes key generation.
    static GENERATED_KEYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Signatures produced on this thread, so a test can show that a refusal
    /// precedes signing.
    static SIGNATURES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Generates the one-shot ephemeral key of one authentication.
///
/// The only production key generation of this crate. `OsRng` is the OS
/// CSPRNG (getrandom on Linux, `SecRandomCopyBytes` on macOS,
/// `BCryptGenRandom` on Windows). `SigningKey` implements `ZeroizeOnDrop`, so
/// the key material is zeroed when the key drops.
fn generate_ephemeral_key() -> SigningKey {
    #[cfg(test)]
    GENERATED_KEYS.with(|count| count.set(count.get() + 1));
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut *seed);
    SigningKey::from_bytes(&seed)
}

/// The refusal of a signing path on a mainnet client that holds no mainnet
/// authorization.
fn mainnet_signing_forbidden() -> Sep10Error {
    Sep10Error::MainnetSigningForbidden {
        detail: MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
    }
}

/// Maps a reported authorization error to its SEP-10 error.
///
/// `network.mainnet_write_forbidden` stays the signing refusal; every other
/// error is the generic authorization refusal, which names no precondition.
fn authorization_error(error: &WalletError) -> Sep10Error {
    match error {
        WalletError::Network(NetworkError::MainnetWriteForbidden) => mainnet_signing_forbidden(),
        _ => Sep10Error::ProtectedAuthorizationRefused,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// auth_with_ephemeral_key
// ─────────────────────────────────────────────────────────────────────────────

/// Authenticates against the SEP-10 server at `web_auth_endpoint` using a
/// fresh per-request ephemeral ed25519 key.
///
/// Generates a one-shot ephemeral keypair and derives its G-key strkey as the
/// `account_id`. Because the ephemeral account does not exist on the Stellar
/// ledger, the server follows SEP-10 v3.4.1 and accepts the challenge signed
/// by the master key of the ephemeral G-key, which is the ephemeral signing
/// key itself. The session JWT `sub` claim will be the ephemeral G-key.
///
/// Using a non-existent ephemeral account gives per-request credential
/// isolation: each call produces a distinct JWT bound to a distinct one-shot
/// G-key, preventing session reuse across requests.
///
/// `web_auth_domain` is the expected `web_auth_domain` of the challenge.
/// Pass `None` to derive it from the host of `web_auth_endpoint` with
/// [`web_auth_domain_for_endpoint`].
///
/// This entry refuses the mainnet passphrase before key generation or any
/// request. Mainnet requires [`prepare_ephemeral_auth`] followed by
/// [`complete_ephemeral_auth_authorized`].
///
/// # Steps
///
/// 1. Refuse the mainnet passphrase.
/// 2. Resolve the expected web auth domain.
/// 3. Generate fresh `SigningKey` via `OsRng` (CSPRNG; per-request unique).
/// 4. Derive `account_id` = G-key strkey of the ephemeral pubkey.
/// 5. Fetch + validate challenge for the ephemeral `account_id` (13-point
///    SEP-10 validation; server signature verified against
///    `expected_server_signing_key`; account and absent memo compared with the
///    request).
/// 6. Check the time bounds of the challenge again.
/// 7. Sign `TransactionSignaturePayload` SHA-256 with ephemeral key; attach
///    `DecoratedSignature` (hint = last 4 bytes of ephemeral pubkey).
/// 8. Re-encode signed envelope to base64.
/// 9. POST to server; parse JWT session.
/// 10. Assert `session.sub` is exactly the ephemeral G-key. This rejects a
///     server that issues the JWT for a different account or adds a memo.
/// 11. The ephemeral `SigningKey` drops here, and `ZeroizeOnDrop` zeroes the key.
///
/// # Errors
///
/// - [`Sep10Error::MainnetSigningForbidden`] when the client's passphrase is
///   the mainnet passphrase.
/// - [`Sep10Error::InvalidWebAuthEndpoint`] when `web_auth_domain` is `None`
///   and `web_auth_endpoint` has no host.
/// - Any [`Sep10Error`] from [`Sep10Client::fetch_challenge`] on
///   challenge fetch/validation failure.
/// - [`Sep10Error::HttpError`] on network failure or non-200 HTTP status on GET,
///   or when the system clock cannot be read before the signature.
/// - [`Sep10Error::ChallengeExpired`] or [`Sep10Error::ChallengeNotYetValid`]
///   when the challenge left its time bounds after the fetch; nothing is signed.
/// - [`Sep10Error::XdrDecodeError`] if the challenge XDR cannot be re-decoded
///   (should not occur if `fetch_challenge` succeeded).
/// - [`Sep10Error::ChallengePosted`] around a POST failure, JWT parse failure or
///   [`Sep10Error::SessionAccountMismatch`] after the signed challenge left.
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_sep10::{Sep10Client, ephemeral::auth_with_ephemeral_key};
///
/// # async fn example() -> Result<(), stellar_agent_sep10::Sep10Error> {
/// let client = Sep10Client::new("Test SDF Network ; September 2015");
/// let session = auth_with_ephemeral_key(
///     &client,
///     "https://testanchor.stellar.org/auth",
///     "testanchor.stellar.org",
///     "GCHLHDBOKG2JWMJQBTLSL5XG6NO7ESXI2TAQKZXCXWXB5WI2X6W233PR",
///     None,
/// )
/// .await?;
/// assert!(!session.is_expired(0));
/// # Ok(())
/// # }
/// ```
pub async fn auth_with_ephemeral_key(
    client: &Sep10Client,
    web_auth_endpoint: &str,
    home_domain: &str,
    expected_server_signing_key: &str,
    web_auth_domain: Option<&str>,
) -> Result<Sep10Session, Sep10Error> {
    if client.network_passphrase() == MAINNET_PASSPHRASE {
        return Err(mainnet_signing_forbidden());
    }
    let derived_domain;
    let web_auth_domain = match web_auth_domain {
        Some(domain) => domain,
        None => {
            derived_domain = web_auth_domain_for_endpoint(web_auth_endpoint)?;
            &derived_domain
        }
    };
    let prepared = prepare_ephemeral_auth(
        client,
        web_auth_endpoint,
        home_domain,
        expected_server_signing_key,
        web_auth_domain,
    )
    .await?;
    complete_ephemeral_auth(client, prepared).await
}

// ─────────────────────────────────────────────────────────────────────────────
// The prepared authentication
// ─────────────────────────────────────────────────────────────────────────────

/// A fetched and validated challenge with the ephemeral key that will sign
/// it, before any signature.
///
/// [`prepare_ephemeral_auth`] seals the validated network and endpoint here.
/// [`complete_ephemeral_auth_authorized`] consumes this value and checks the
/// sealed network against the receipt and the completing client's network.
/// The value is neither `Clone` nor serializable, so the key signs at most once.
pub struct PreparedEphemeralAuth {
    /// The one-shot key, zeroed on drop.
    key: SigningKey,
    /// The G-key strkey of `key`.
    account_id: String,
    /// The challenge, validated for `account_id`.
    challenge: Challenge,
    /// The endpoint the challenge came from and the signed challenge goes to.
    web_auth_endpoint: String,
    /// The home domain the challenge was validated for.
    home_domain: String,
    /// SHA-256 of the challenge's `TransactionSignaturePayload` XDR under the
    /// passphrase it was validated under.
    content_digest: [u8; 32],
    /// SHA-256 of the passphrase the challenge was validated under.
    validated_network_id: [u8; 32],
}

impl std::fmt::Debug for PreparedEphemeralAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedEphemeralAuth")
            .field("account_id", &self.account_id)
            .field("home_domain", &self.home_domain)
            .finish_non_exhaustive()
    }
}

impl PreparedEphemeralAuth {
    /// The ephemeral public key the challenge is for.
    #[must_use]
    pub fn ephemeral_public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// The home domain, web auth domain and server key the challenge was
    /// validated against.
    #[must_use]
    pub fn message_domain(&self) -> MessageDomain {
        MessageDomain {
            home_domain: self.home_domain.clone(),
            web_auth_domain: self.challenge.web_auth_domain.clone(),
            server_key: self.challenge.server_account.0,
        }
    }

    /// The message facts an authorization of this challenge binds.
    #[must_use]
    pub fn message_facts(&self) -> MessageFacts {
        MessageFacts {
            domain: self.message_domain(),
            content_digest: self.content_digest,
            ephemeral_public_key: self.ephemeral_public_key(),
        }
    }

    /// Checks the time bounds of the challenge again at `now_unix`.
    ///
    /// A caller checks before it spends an authorization on the challenge. Each
    /// completion checks again before it signs.
    ///
    /// # Errors
    ///
    /// Those of [`Challenge::check_time`].
    pub fn check_time(&self, now_unix: u64) -> Result<(), Sep10Error> {
        self.challenge.check_time(now_unix)
    }
}

/// Prepares the authentication of a fresh ephemeral key against the SEP-10
/// server at `web_auth_endpoint`, without signing.
///
/// Generates the one-shot key, fetches and validates the challenge for its
/// account with `web_auth_domain` as the expected web auth domain, and
/// computes the content digest under the client's passphrase. The server
/// signature was verified under this passphrase, so it is the validated
/// network the prepared value seals.
///
/// The caller must match the host of `web_auth_endpoint` to `web_auth_domain`
/// using [`web_auth_domain_for_endpoint`]. The receipt binds the domain but
/// omits the endpoint where [`complete_ephemeral_auth_authorized`] submits
/// the signed challenge.
///
/// # Errors
///
/// - Any [`Sep10Error`] from [`Sep10Client::fetch_challenge`], which refuses a
///   challenge for another account or with a memo; the key drops unused.
/// - [`Sep10Error::XdrDecodeError`] when the validated envelope cannot be
///   re-decoded.
pub async fn prepare_ephemeral_auth(
    client: &Sep10Client,
    web_auth_endpoint: &str,
    home_domain: &str,
    expected_server_signing_key: &str,
    web_auth_domain: &str,
) -> Result<PreparedEphemeralAuth, Sep10Error> {
    let key = generate_ephemeral_key();
    // SEP-10 v3.4.1: the server uses the master key path for a non-existent
    // account, so the signature must be by the G-key's own key.
    let account_id = ephemeral_account_id(&key);
    // fetch_challenge performs the 13-point SEP-10 validation and verifies
    // the server signature against expected_server_signing_key.
    let challenge = client
        .fetch_challenge(ChallengeRequest {
            web_auth_endpoint,
            account_id: &account_id,
            home_domain,
            server_signing_key: expected_server_signing_key,
            memo: None,
            client_domain: None,
            web_auth_domain: Some(web_auth_domain),
        })
        .await?;
    let content_digest =
        challenge_payload_hash(&challenge.envelope_xdr, client.network_passphrase())?;
    Ok(PreparedEphemeralAuth {
        key,
        account_id,
        challenge,
        web_auth_endpoint: web_auth_endpoint.to_owned(),
        home_domain: home_domain.to_owned(),
        content_digest,
        validated_network_id: crate::challenge::network_id(client.network_passphrase()),
    })
}

/// Signs and submits a prepared challenge on a network that needs no
/// mainnet authorization. A challenge outside its time bounds refuses before
/// the signature.
async fn complete_ephemeral_auth(
    client: &Sep10Client,
    prepared: PreparedEphemeralAuth,
) -> Result<Sep10Session, Sep10Error> {
    prepared.check_time(system_time_unix_secs()?)?;
    let signed_xdr =
        sign_challenge_with_key(&prepared.challenge.envelope_xdr, &prepared.key, client)?;
    submit_and_check_session(
        client,
        &prepared.web_auth_endpoint,
        &prepared.account_id,
        &signed_xdr,
    )
    .await
    // The prepared value drops here: ZeroizeOnDrop zeroes the key material.
}

// ─────────────────────────────────────────────────────────────────────────────
// The authorized completion
// ─────────────────────────────────────────────────────────────────────────────

/// Signs and submits a prepared challenge under a consumed Testnet or
/// Mainnet message authorization.
///
/// The caller must match the endpoint host to the web auth domain when
/// calling [`prepare_ephemeral_auth`]. The receipt binds the domain, and
/// the signed challenge goes to the endpoint sealed during preparation.
///
/// `receipt` is the proof that the authorization of
/// [`PreparedEphemeralAuth::message_facts`] was durably consumed, so the
/// signature always follows the consume. The steps run in this order:
///
/// 1. Read the authorization clock once.
/// 2. Recompute the content digest from the prepared envelope under the
///    client's passphrase.
/// 3. Assemble the message facts and the challenge facts: the sealed
///    validated network and this client's network.
/// 4. Check the challenge against the receipt with
///    [`check_challenge_against_receipt`]. Both networks must match the
///    receipt's chain. The check also covers the consumer, authorization
///    lifetime, digest, key, domains, server key and client account.
/// 5. Check the time bounds of the challenge again.
/// 6. Sign the recomputed hash once and attach the signature.
/// 7. Verify the attached signature under the ephemeral public key.
/// 8. Submit the signed challenge and require the session `sub` to be the
///    ephemeral account.
///
/// A refusal of steps 1, 4 and 7 logs its precondition under this path and
/// returns [`Sep10Error::ProtectedAuthorizationRefused`], which names none.
///
/// # Errors
///
/// - [`Sep10Error::ProtectedAuthorizationRefused`] when the clock is
///   unavailable, the challenge does not match the receipt, or the signature
///   does not verify; no signed challenge is submitted.
/// - [`Sep10Error::ChallengeExpired`] or [`Sep10Error::ChallengeNotYetValid`]
///   when the challenge is outside its time bounds; nothing is signed, and the
///   authorization of `receipt` stays consumed.
/// - [`Sep10Error::MainnetSigningForbidden`] when the authorization check
///   reports `FeatureDisabled`, which maps to the signing refusal.
/// - [`Sep10Error::XdrDecodeError`] when the envelope cannot be decoded, or
///   the signature cannot be attached.
/// - [`Sep10Error::ChallengePosted`] around the HTTP, JWT or
///   [`Sep10Error::SessionAccountMismatch`] error of the submission.
pub async fn complete_ephemeral_auth_authorized<C: CheckedChain>(
    client: &Sep10Client,
    prepared: PreparedEphemeralAuth,
    consumer: CheckedConsumer,
    receipt: &MessageUseReceipt<C>,
) -> Result<Sep10Session, Sep10Error> {
    const PATH: &str = "complete_ephemeral_auth_authorized";
    let refuse = |error: CheckedAuthorizationError| authorization_error(&error.report(PATH));

    let now_ms = stellar_agent_network::clock::now_ms().map_err(|_| {
        refuse(CheckedAuthorizationError::Refused(
            CheckedPrecondition::ClockUnavailable,
        ))
    })?;
    let hash = challenge_payload_hash(
        &prepared.challenge.envelope_xdr,
        client.network_passphrase(),
    )?;
    let message = MessageFacts {
        domain: prepared.message_domain(),
        content_digest: hash,
        ephemeral_public_key: prepared.ephemeral_public_key(),
    };
    let challenge = ChallengeFacts {
        validated_network_id: prepared.validated_network_id,
        completion_network_id: crate::challenge::network_id(client.network_passphrase()),
        message: &message,
        client_account: &prepared.challenge.client_account,
    };
    check_challenge_against_receipt(receipt, consumer, &challenge, now_ms).map_err(refuse)?;
    prepared.check_time(now_ms / 1_000)?;

    #[cfg(any(test, feature = "test-helpers"))]
    AUTHORIZED_SIGNINGS.with(|signings| signings.borrow_mut().push(receipt.id()));
    let (signed_xdr, signature) =
        attach_ephemeral_signature(&prepared.challenge.envelope_xdr, &prepared.key, &hash)?;
    #[cfg(any(test, feature = "test-helpers"))]
    let signature = corrupt_if_requested(signature);
    if !signature_verifies(&message.ephemeral_public_key, &hash, &signature) {
        return Err(refuse(CheckedAuthorizationError::Refused(
            CheckedPrecondition::SignatureInvalid,
        )));
    }

    submit_and_check_session(
        client,
        &prepared.web_auth_endpoint,
        &prepared.account_id,
        &signed_xdr,
    )
    .await
}

/// Whether `signature` is a valid ed25519 signature of `payload` under `key`.
fn signature_verifies(key: &[u8; 32], payload: &[u8; 32], signature: &[u8; 64]) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| {
        key.verify_strict(payload, &ed25519_dalek::Signature::from_bytes(signature))
            .is_ok()
    })
}

/// Submits the signed challenge and requires the session's `sub` to be exactly
/// the account that signed it.
async fn submit_and_check_session(
    client: &Sep10Client,
    web_auth_endpoint: &str,
    account_id: &str,
    signed_xdr: &str,
) -> Result<Sep10Session, Sep10Error> {
    async {
        let session = client
            .submit_signed_challenge(web_auth_endpoint, signed_xdr)
            .await?;

        // The whole sub is compared: the login requests no memo, so
        // `ACCOUNT:MEMO` is a session for another user of the server.
        if session.sub != account_id {
            // Redact: show only first-5/last-5 chars of each key to aid diagnosis
            // without echoing full key bytes in error detail.
            let redact = |s: &str| {
                let chars: Vec<char> = s.chars().collect();
                if chars.len() <= 10 {
                    s.to_owned()
                } else {
                    format!(
                        "{}...{}",
                        chars[..5].iter().collect::<String>(),
                        chars[chars.len() - 5..].iter().collect::<String>()
                    )
                }
            };
            return Err(Sep10Error::SessionAccountMismatch {
                detail: format!(
                    "JWT sub {} does not match ephemeral account {}",
                    quote_server_text(&redact(&session.sub)),
                    redact(account_id),
                ),
            });
        }
        Ok(session)
    }
    .await
    .map_err(|error| Sep10Error::ChallengePosted(Box::new(error)))
}

// ─────────────────────────────────────────────────────────────────────────────
// Signing observation hooks
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
thread_local! {
    /// The receipt ids the authorized completion signed under on this
    /// thread, each recorded immediately before its signature.
    static AUTHORIZED_SIGNINGS: std::cell::RefCell<Vec<AuthorizationId>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Set to make the next authorized signature on this thread fail its
    /// verification.
    static CORRUPT_NEXT_SIGNATURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Drains the receipt ids the authorized completion signed under on this
/// thread.
///
/// Each id is recorded immediately before the signature, after every check
/// of the challenge against its receipt passed.
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub fn take_authorized_signings_for_test() -> Vec<AuthorizationId> {
    AUTHORIZED_SIGNINGS.with(std::cell::RefCell::take)
}

/// Makes the next authorized signature on this thread fail its verification,
/// so the completion refuses after signing and before the submission.
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub fn corrupt_next_signature_for_test() {
    CORRUPT_NEXT_SIGNATURE.with(|flag| flag.set(true));
}

/// Reads and clears the corruption flag.
#[cfg(any(test, feature = "test-helpers"))]
fn take_corruption_request() -> bool {
    CORRUPT_NEXT_SIGNATURE.with(|flag| flag.replace(false))
}

/// `signature` with bit 0 of byte 0 flipped when a corruption was requested.
#[cfg(any(test, feature = "test-helpers"))]
fn corrupt_if_requested(mut signature: [u8; 64]) -> [u8; 64] {
    if take_corruption_request() {
        signature[0] ^= 1;
    }
    signature
}

// ─────────────────────────────────────────────────────────────────────────────
// Hashing and signing (crate-private workhorses)
// ─────────────────────────────────────────────────────────────────────────────

/// Decodes a challenge envelope with the bounded limits for untrusted XDR
/// and returns its V1 envelope.
fn decode_challenge_envelope(envelope_xdr: &str) -> Result<TransactionV1Envelope, Sep10Error> {
    // Even though the envelope was validated by `parse_and_validate`, it
    // originates from an untrusted anchor server; bounded limits are applied
    // consistently to every decode of externally-sourced XDR.
    decode_v1_challenge_envelope(envelope_xdr).map_err(|err| match err {
        ChallengeEnvelopeDecodeError::Xdr(e) => Sep10Error::XdrDecodeError {
            detail: format!(
                "re-decode of validated challenge envelope failed (should not happen): {e}"
            ),
        },
        ChallengeEnvelopeDecodeError::NotV1(_) => Sep10Error::XdrDecodeError {
            detail: "challenge envelope is not TransactionEnvelope::Tx (V1) after re-decode"
                .to_owned(),
        },
    })
}

/// The hash an ephemeral key signs for the challenge `envelope_xdr` under
/// `network_passphrase`: the content digest of a message authorization.
///
/// # Errors
///
/// [`Sep10Error::XdrDecodeError`] when the envelope cannot be decoded or is
/// not a V1 envelope.
fn challenge_payload_hash(
    envelope_xdr: &str,
    network_passphrase: &str,
) -> Result<[u8; 32], Sep10Error> {
    let envelope = decode_challenge_envelope(envelope_xdr)?;
    signature_payload_hash(&envelope.tx, network_passphrase).map_err(|e| {
        Sep10Error::XdrDecodeError {
            detail: format!("TransactionSignaturePayload XDR encode failed: {e}"),
        }
    })
}

/// Signs `hash` with `key`, attaches the decorated signature to the
/// challenge `envelope_xdr`, and returns the re-encoded envelope with the 64
/// signature bytes it attached.
///
/// The only signing of this crate.
fn attach_ephemeral_signature(
    envelope_xdr: &str,
    key: &SigningKey,
    hash: &[u8; 32],
) -> Result<(String, [u8; 64]), Sep10Error> {
    let mut v1_envelope = decode_challenge_envelope(envelope_xdr)?;

    // ed25519_dalek::Signer::sign(&hash) produces a 64-byte signature over
    // the raw 32-byte SHA-256 output (not double-hashed).
    #[cfg(test)]
    SIGNATURES.with(|count| count.set(count.get() + 1));
    let sig_bytes: [u8; 64] = key.sign(hash).to_bytes();

    // The signature hint: last 4 bytes of the 32-byte public key.
    let [.., h0, h1, h2, h3] = key.verifying_key().to_bytes();
    let dec_sig = DecoratedSignature {
        hint: SignatureHint([h0, h1, h2, h3]),
        // BytesM<64> exposes only a fallible TryFrom; sig_bytes is [u8; 64].
        signature: stellar_xdr::Signature::try_from(sig_bytes.to_vec()).map_err(|e| {
            Sep10Error::XdrDecodeError {
                detail: format!("signature bytes are not a valid Stellar Signature: {e}"),
            }
        })?,
    };
    // `VecM` has no push, so the list is rebuilt from a `Vec`. The validation of
    // the challenge has already refused a full list.
    let mut sigs: Vec<DecoratedSignature> = v1_envelope.signatures.to_vec();
    sigs.push(dec_sig);
    v1_envelope.signatures = sigs.try_into().map_err(|_| Sep10Error::XdrDecodeError {
        detail: format!(
            "too many signatures in challenge envelope (exceeded VecM<{MAX_TRANSACTION_SIGNATURES}> bound)"
        ),
    })?;

    let signed = TransactionEnvelope::Tx(v1_envelope)
        .to_xdr_base64(Limits::none())
        .map_err(|e| Sep10Error::XdrDecodeError {
            detail: format!("failed to re-encode signed challenge envelope: {e}"),
        })?;
    Ok((signed, sig_bytes))
}

/// Signs the challenge `TransactionEnvelope` with `signing_key` under the
/// client's passphrase and returns the re-encoded base64 XDR with the
/// signature attached.
///
/// The hash is [`challenge_payload_hash`] of the envelope, so the hash a
/// message authorization binds and the hash signed have one definition.
///
/// # Errors
///
/// - [`Sep10Error::XdrDecodeError`] if `envelope_xdr` cannot be re-decoded
///   (should not occur for a challenge that passed `parse_and_validate`).
/// - [`Sep10Error::XdrDecodeError`] if the signature cannot be attached or
///   the modified envelope cannot be re-encoded.
///
/// # Panics
///
/// Never panics.
fn sign_challenge_with_key(
    envelope_xdr: &str,
    signing_key: &SigningKey,
    client: &Sep10Client,
) -> Result<String, Sep10Error> {
    let hash = challenge_payload_hash(envelope_xdr, client.network_passphrase())?;
    attach_ephemeral_signature(envelope_xdr, signing_key, &hash).map(|(signed, _)| signed)
}

// ─────────────────────────────────────────────────────────────────────────────
// Test-helpers (public exports for integration-test binaries)
// ─────────────────────────────────────────────────────────────────────────────

/// Generates a fresh `Zeroizing<[u8; 32]>` seed via `OsRng`.
///
/// Used by adversarial tests to generate ephemeral seeds without going through
/// the full auth flow.
///
/// Only available under `--features test-helpers`.
#[cfg(feature = "test-helpers")]
pub fn generate_ephemeral_seed() -> zeroize::Zeroizing<[u8; 32]> {
    use rand_core::RngCore;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    seed
}

/// Constructs a `SigningKey` from a `Zeroizing<[u8; 32]>` seed.
///
/// Used by adversarial tests to build a deterministic or random ephemeral key.
///
/// Only available under `--features test-helpers`.
#[cfg(feature = "test-helpers")]
pub fn signing_key_from_seed(seed: &zeroize::Zeroizing<[u8; 32]>) -> SigningKey {
    SigningKey::from_bytes(seed)
}

/// Signs a challenge `envelope_xdr` with `signing_key` and returns the
/// re-encoded base64 XDR.
///
/// Calls the private `sign_challenge_with_key` helper for integration
/// tests. A client on the mainnet passphrase is refused before signing.
///
/// Only available under `--features test-helpers`.
///
/// # Errors
///
/// - [`Sep10Error::MainnetSigningForbidden`] when the client's passphrase is
///   the mainnet passphrase.
/// - Otherwise the errors of the private
///   `sign_challenge_with_key`.
///
/// # Panics
///
/// Never panics.
#[cfg(feature = "test-helpers")]
pub fn sign_challenge_for_test(
    envelope_xdr: &str,
    signing_key: &SigningKey,
    client: &crate::client::Sep10Client,
) -> Result<String, crate::error::Sep10Error> {
    if client.network_passphrase() == MAINNET_PASSPHRASE {
        return Err(mainnet_signing_forbidden());
    }
    sign_challenge_with_key(envelope_xdr, signing_key, client)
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
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::{
        CheckedConsumer, Sep10Client, complete_ephemeral_auth_authorized,
        take_authorized_signings_for_test,
    };
    use ed25519_dalek::SigningKey;
    use stellar_agent_core::protocol_consts::{
        MAX_TRANSACTION_OPERATIONS, MAX_TRANSACTION_SIGNATURES,
    };
    use stellar_agent_network::signing::test_support::{
        TESTNET_HOME_DOMAIN as PREPARE_HOME_DOMAIN, TestnetSorobanFixture, native_testnet_sac,
    };

    // ── Wiremock full-flow tests ──────────────────────────────────────────────

    /// Shared challenge XDR builder for wiremock tests.
    ///
    /// Returns a server-signed SEP-10 challenge XDR and `now` as Unix seconds.
    struct ChallengeFixture {
        challenge_xdr: String,
        now: u64,
    }

    fn build_challenge_fixture() -> ChallengeFixture {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        use ed25519_dalek::Signer as _;
        use sha2::{Digest, Sha256};
        use stellar_xdr::{
            BytesM, DataValue, DecoratedSignature, Hash, Limits, ManageDataOp, Memo, MuxedAccount,
            OperationBody, Preconditions, SequenceNumber, SignatureHint, String64, StringM,
            TimeBounds, TimePoint, Transaction, TransactionEnvelope, TransactionExt,
            TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
            TransactionV1Envelope, VecM, WriteXdr,
        };

        const HOME_DOMAIN: &str = "mock.example.com";
        const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

        let server_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let server_vk = server_sk.verifying_key();
        let fixture_client_vk = SigningKey::from_bytes(&[0x22u8; 32]).verifying_key();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let min_time: u64 = now - 900;
        let max_time: u64 = now + 900;

        let nonce_raw = [0x55u8; 48];
        let nonce_b64 = B64.encode(nonce_raw);

        let server_muxed = MuxedAccount::Ed25519(stellar_xdr::Uint256(server_vk.to_bytes()));
        let client_muxed =
            MuxedAccount::Ed25519(stellar_xdr::Uint256(fixture_client_vk.to_bytes()));

        let str64 = |s: &str| -> String64 {
            StringM::<64>::try_from(s.as_bytes().to_vec())
                .unwrap()
                .into()
        };
        let data_val =
            |b: &[u8]| -> DataValue { DataValue(BytesM::<64>::try_from(b.to_vec()).unwrap()) };

        let ops: VecM<stellar_xdr::Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            stellar_xdr::Operation {
                source_account: Some(client_muxed),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str64(&format!("{HOME_DOMAIN} auth")),
                    data_value: Some(data_val(nonce_b64.as_bytes())),
                }),
            },
            stellar_xdr::Operation {
                source_account: Some(server_muxed.clone()),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str64("web_auth_domain"),
                    data_value: Some(data_val(HOME_DOMAIN.as_bytes())),
                }),
            },
        ]
        .try_into()
        .unwrap();

        let tx = Transaction {
            source_account: server_muxed,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(min_time),
                max_time: TimePoint(max_time),
            }),
            memo: Memo::None,
            operations: ops,
            ext: TransactionExt::V0,
        };

        let network_id_hash = Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into());
        let tagged_tx = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let sig_payload = TransactionSignaturePayload {
            network_id: network_id_hash,
            tagged_transaction: tagged_tx,
        };
        let payload_bytes = sig_payload.to_xdr(Limits::none()).unwrap();
        let tx_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
        let server_sig = server_sk.sign(&tx_hash);
        let server_hint: [u8; 4] = server_vk.to_bytes()[28..32].try_into().unwrap();

        let sigs_vec: VecM<DecoratedSignature, MAX_TRANSACTION_SIGNATURES> =
            vec![DecoratedSignature {
                hint: SignatureHint(server_hint),
                signature: stellar_xdr::Signature::try_from(server_sig.to_bytes().to_vec())
                    .unwrap(),
            }]
            .try_into()
            .unwrap();

        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: sigs_vec,
        });
        ChallengeFixture {
            challenge_xdr: envelope.to_xdr_base64(Limits::none()).unwrap(),
            now,
        }
    }

    /// A JWT whose `sub` is not exactly the ephemeral account is refused after
    /// the POST: another account, or the account with a memo nobody requested.
    /// The refusal shows the server's `sub` shortened, with control characters
    /// escaped.
    #[tokio::test]
    async fn auth_with_ephemeral_key_rejects_another_session_subject() {
        use crate::error::Sep10Error;
        for (deviation, shown) in [
            (
                Deviation::SessionAccount(
                    "GCHLHDBOKG2JWMJQBTLSL5XG6NO7ESXI2TAQKZXCXWXB5WI2X6W233PR",
                ),
                Some(r#""GCHLH...233PR""#),
            ),
            (
                Deviation::SessionAccount("\u{1b}[2Jaccount accepted\u{1b}[8m"),
                Some(r#""\u{001b}[2Ja...d\u{001b}[8m""#),
            ),
            (Deviation::SessionMemo(5), None),
        ] {
            let double = Sep10Double::start(TESTNET, Some(deviation), 1, 1).await;
            let client = Sep10Client::new_for_unit_test(TESTNET);
            let err = double.authenticate(&client).await.unwrap_err();
            assert!(
                matches!(&err, Sep10Error::ChallengePosted(inner)
                    if matches!(**inner, Sep10Error::SessionAccountMismatch { .. })),
                "{deviation:?}: {err:?}"
            );
            assert_eq!(err.wire_code(), "sep10.session_account_mismatch");
            if let Some(shown) = shown {
                let text = err.to_string();
                let expected = format!("JWT sub {shown} does not match ephemeral account G");
                assert!(text.contains(&expected), "{text:?}");
            }
            double.server.verify().await;
        }
    }

    /// Exercises `sign_challenge_with_key` + `submit_signed_challenge` happy
    /// path. Uses a known deterministic signing key so the ephemeral G-key is
    /// knowable ahead of time, letting us pre-build a matching JWT `sub`.
    ///
    /// This avoids the "unknown ephemeral key" problem inherent in testing
    /// `auth_with_ephemeral_key`'s happy path end-to-end via mocks, while
    /// covering the same signing + submit + session field assertions.
    #[tokio::test]
    async fn sign_and_submit_happy_path_session_account_matches() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        use crate::client::Sep10Client;

        const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

        let fixture = build_challenge_fixture();
        let now = fixture.now;
        let jwt_exp = now + 900;

        // A deterministic signing key whose G-key strkey is known ahead of
        // time, letting us pre-build the JWT with the correct `sub`.
        let test_signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let test_signing_vk = test_signing_key.verifying_key();
        let test_g_key = format!(
            "{}",
            stellar_strkey::ed25519::PublicKey(test_signing_vk.to_bytes())
        );

        let mock_server = MockServer::start().await;

        // Build the JWT with sub = test_g_key.
        let jwt_header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
        let jwt_payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "sub": test_g_key,
                "iss": "https://mock.example.com",
                "iat": now,
                "exp": jwt_exp,
            }))
            .unwrap(),
        );
        let good_jwt = format!("{jwt_header}.{jwt_payload}.");

        Mock::given(method("POST"))
            .and(path("/auth"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "token": good_jwt })))
            .mount(&mock_server)
            .await;

        let client = Sep10Client::new_for_unit_test(TESTNET_PASSPHRASE);
        let endpoint = format!("{}/auth", mock_server.uri());

        // Sign the challenge directly (bypasses ephemeral key generation).
        let signed_xdr =
            super::sign_challenge_with_key(&fixture.challenge_xdr, &test_signing_key, &client)
                .expect("sign_challenge_with_key must succeed");

        let session = client
            .submit_signed_challenge(&endpoint, &signed_xdr)
            .await
            .expect("submit_signed_challenge must succeed");

        assert!(!session.jwt.is_empty(), "jwt must not be empty");
        assert_eq!(session.iss, "https://mock.example.com");
        assert_eq!(session.exp, jwt_exp);
        assert!(!session.is_expired(now), "session must not be expired");
        assert_eq!(
            session.account_id(),
            test_g_key,
            "session account_id must match the signing key G-key"
        );
    }

    // ── Mainnet refusals, the prepare step and the shared helpers ────────────

    const MAINNET: &str = "Public Global Stellar Network ; September 2015";
    const TESTNET: &str = "Test SDF Network ; September 2015";
    const PREPARE_WEB_AUTH_DOMAIN: &str = "auth.anchor.example.com";

    fn generated_keys() -> usize {
        super::GENERATED_KEYS.with(std::cell::Cell::get)
    }

    fn signatures() -> usize {
        super::SIGNATURES.with(std::cell::Cell::get)
    }

    fn server_key() -> SigningKey {
        SigningKey::from_bytes(&[0x11u8; 32])
    }

    fn strkey(key: [u8; 32]) -> String {
        stellar_strkey::ed25519::PublicKey(key)
            .to_string()
            .to_string()
    }

    /// The SHA-256 of the `TransactionSignaturePayload` XDR of `envelope`
    /// under `passphrase`, computed without the crate's helpers.
    fn independent_payload_hash(envelope: &str, passphrase: &str) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        use stellar_xdr::{
            Hash, Limits, ReadXdr, TransactionEnvelope, TransactionSignaturePayload,
            TransactionSignaturePayloadTaggedTransaction, WriteXdr,
        };
        let TransactionEnvelope::Tx(v1) =
            TransactionEnvelope::from_xdr_base64(envelope, Limits::none()).unwrap()
        else {
            panic!("the challenge is a V1 envelope");
        };
        let payload = TransactionSignaturePayload {
            network_id: Hash(Sha256::digest(passphrase.as_bytes()).into()),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx),
        };
        Sha256::digest(payload.to_xdr(Limits::none()).unwrap()).into()
    }

    /// A server-signed challenge for `client_key` under `passphrase`, with
    /// `memo` and `extra_signatures` further decorated signatures beside the
    /// server's.
    fn challenge_xdr(
        client_key: [u8; 32],
        passphrase: &str,
        memo: Option<u64>,
        extra_signatures: usize,
    ) -> String {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        use stellar_xdr::{
            BytesM, DataValue, DecoratedSignature, Limits, ManageDataOp, Memo, MuxedAccount,
            OperationBody, Preconditions, SequenceNumber, SignatureHint, String64, StringM,
            TimeBounds, TimePoint, Transaction, TransactionEnvelope, TransactionExt,
            TransactionV1Envelope, Uint256, VecM, WriteXdr,
        };
        let server = server_key();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let str64 = |s: &str| -> String64 {
            StringM::<64>::try_from(s.as_bytes().to_vec())
                .unwrap()
                .into()
        };
        let data = |b: &[u8]| DataValue(BytesM::<64>::try_from(b.to_vec()).unwrap());
        let server_account = MuxedAccount::Ed25519(Uint256(server.verifying_key().to_bytes()));
        let nonce = base64::engine::general_purpose::STANDARD.encode([0x55u8; 48]);
        let operations: VecM<stellar_xdr::Operation, MAX_TRANSACTION_OPERATIONS> = vec![
            stellar_xdr::Operation {
                source_account: Some(MuxedAccount::Ed25519(Uint256(client_key))),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str64(&format!("{PREPARE_HOME_DOMAIN} auth")),
                    data_value: Some(data(nonce.as_bytes())),
                }),
            },
            stellar_xdr::Operation {
                source_account: Some(server_account.clone()),
                body: OperationBody::ManageData(ManageDataOp {
                    data_name: str64("web_auth_domain"),
                    data_value: Some(data(PREPARE_WEB_AUTH_DOMAIN.as_bytes())),
                }),
            },
        ]
        .try_into()
        .unwrap();
        let tx = Transaction {
            source_account: server_account,
            fee: 100,
            seq_num: SequenceNumber(0),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(now - 60),
                max_time: TimePoint(now + 900),
            }),
            memo: memo.map_or(Memo::None, Memo::Id),
            operations,
            ext: TransactionExt::V0,
        };
        let hash = super::signature_payload_hash(&tx, passphrase).unwrap();
        let mut signatures = vec![DecoratedSignature {
            hint: SignatureHint(
                server.verifying_key().to_bytes()[28..32]
                    .try_into()
                    .unwrap(),
            ),
            signature: server.sign(&hash).to_bytes().to_vec().try_into().unwrap(),
        }];
        for index in 0..extra_signatures {
            let other = SigningKey::from_bytes(&[u8::try_from(index).unwrap() + 0x60; 32]);
            signatures.push(DecoratedSignature {
                hint: SignatureHint(other.verifying_key().to_bytes()[28..32].try_into().unwrap()),
                signature: other.sign(&hash).to_bytes().to_vec().try_into().unwrap(),
            });
        }
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: signatures.try_into().unwrap(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap()
    }

    /// What the challenge responder served: the requested account and the
    /// envelope it answered with.
    #[derive(Default)]
    struct Served {
        account: String,
        envelope: String,
    }

    /// The one answer in which the double differs from an honest server.
    #[derive(Debug, Clone, Copy)]
    enum Deviation {
        /// The challenge is for this account.
        Account([u8; 32]),
        /// The challenge carries this memo.
        Memo(Option<u64>),
        /// The challenge answer names no network.
        NoNetwork,
        /// The session is for this account.
        SessionAccount(&'static str),
        /// The session is for the account with this memo.
        SessionMemo(u64),
    }

    /// Answers a challenge GET with a challenge for the `account` and `memo`
    /// query parameters under `passphrase`, except for its `deviation`.
    struct ChallengeResponder {
        passphrase: &'static str,
        deviation: Option<Deviation>,
        served: std::sync::Arc<std::sync::Mutex<Served>>,
    }

    impl wiremock::Respond for ChallengeResponder {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let parameter = |wanted: &str| {
                request
                    .url
                    .query_pairs()
                    .find(|(name, _)| name == wanted)
                    .map(|(_, value)| value.into_owned())
            };
            let account = parameter("account").unwrap();
            let key = match self.deviation {
                Some(Deviation::Account(other)) => other,
                _ => {
                    stellar_strkey::ed25519::PublicKey::from_string(&account)
                        .unwrap()
                        .0
                }
            };
            let memo = match self.deviation {
                Some(Deviation::Memo(other)) => other,
                _ => parameter("memo").map(|memo| memo.parse().unwrap()),
            };
            let envelope = challenge_xdr(key, self.passphrase, memo, 0);
            *self.served.lock().unwrap() = Served {
                account,
                envelope: envelope.clone(),
            };
            let mut answer = serde_json::json!({ "transaction": envelope });
            if !matches!(self.deviation, Some(Deviation::NoNetwork)) {
                answer["network_passphrase"] = self.passphrase.into();
            }
            wiremock::ResponseTemplate::new(200).set_body_json(answer)
        }
    }

    /// Answers the POST of a signed challenge: verifies the client signature
    /// against the served account over the payload hash it computes itself,
    /// answers 400 when it does not verify, and otherwise a JWT whose `sub`
    /// is the served account, except for its `deviation`.
    struct JwtResponder {
        passphrase: &'static str,
        deviation: Option<Deviation>,
        served: std::sync::Arc<std::sync::Mutex<Served>>,
    }

    impl wiremock::Respond for JwtResponder {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            use base64::Engine as _;
            use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let signed = body["transaction"].as_str().unwrap();
            let served = self.served.lock().unwrap();
            let key = stellar_strkey::ed25519::PublicKey::from_string(&served.account)
                .unwrap()
                .0;
            let hash = independent_payload_hash(signed, self.passphrase);
            let TransactionEnvelope::Tx(v1) =
                TransactionEnvelope::from_xdr_base64(signed, Limits::none()).unwrap()
            else {
                return wiremock::ResponseTemplate::new(400);
            };
            let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key).unwrap();
            let verified = v1.signatures.iter().any(|signature| {
                <[u8; 64]>::try_from(signature.signature.as_slice()).is_ok_and(|bytes| {
                    verifying
                        .verify_strict(&hash, &ed25519_dalek::Signature::from_bytes(&bytes))
                        .is_ok()
                })
            });
            if !verified {
                return wiremock::ResponseTemplate::new(400);
            }
            let sub = match self.deviation {
                Some(Deviation::SessionAccount(other)) => other.to_owned(),
                Some(Deviation::SessionMemo(memo)) => format!("{}:{memo}", served.account),
                _ => served.account.clone(),
            };
            let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
                serde_json::json!({
                    "sub": sub,
                    "iss": "https://anchor.example.com",
                    "iat": 0,
                    "exp": 9_999_999_999_u64,
                })
                .to_string(),
            );
            wiremock::ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "token": format!("header.{claims}.sig") }))
        }
    }

    struct Sep10Double {
        server: wiremock::MockServer,
        served: std::sync::Arc<std::sync::Mutex<Served>>,
    }

    impl Sep10Double {
        async fn start(
            passphrase: &'static str,
            deviation: Option<Deviation>,
            expected_gets: u64,
            expected_posts: u64,
        ) -> Self {
            use wiremock::Mock;
            use wiremock::matchers::{method, path};
            let server = wiremock::MockServer::start().await;
            let served = std::sync::Arc::new(std::sync::Mutex::new(Served::default()));
            Mock::given(method("GET"))
                .and(path("/auth"))
                .respond_with(ChallengeResponder {
                    passphrase,
                    deviation,
                    served: served.clone(),
                })
                .expect(expected_gets)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/auth"))
                .respond_with(JwtResponder {
                    passphrase,
                    deviation,
                    served: served.clone(),
                })
                .expect(expected_posts)
                .mount(&server)
                .await;
            Self { server, served }
        }

        fn endpoint(&self) -> String {
            format!("{}/auth", self.server.uri())
        }

        async fn prepare(
            &self,
            client: &Sep10Client,
        ) -> Result<super::PreparedEphemeralAuth, super::Sep10Error> {
            super::prepare_ephemeral_auth(
                client,
                &self.endpoint(),
                PREPARE_HOME_DOMAIN,
                &strkey(server_key().verifying_key().to_bytes()),
                PREPARE_WEB_AUTH_DOMAIN,
            )
            .await
        }

        async fn authenticate(
            &self,
            client: &Sep10Client,
        ) -> Result<super::Sep10Session, super::Sep10Error> {
            super::auth_with_ephemeral_key(
                client,
                &self.endpoint(),
                PREPARE_HOME_DOMAIN,
                &strkey(server_key().verifying_key().to_bytes()),
                Some(PREPARE_WEB_AUTH_DOMAIN),
            )
            .await
        }

        /// The error of a fetch for the account of key `[0x22; 32]` and `memo`,
        /// or `None` when the challenge passes.
        async fn fetch_error(&self, client: &Sep10Client, memo: Option<u64>) -> Option<String> {
            client
                .fetch_challenge(super::ChallengeRequest {
                    web_auth_endpoint: &self.endpoint(),
                    account_id: &strkey([0x22; 32]),
                    home_domain: PREPARE_HOME_DOMAIN,
                    server_signing_key: &strkey(server_key().verifying_key().to_bytes()),
                    memo,
                    client_domain: None,
                    web_auth_domain: Some(PREPARE_WEB_AUTH_DOMAIN),
                })
                .await
                .err()
                .map(|error| error.to_string())
        }
    }

    async fn testnet_completion(label: &str) -> (TestnetSorobanFixture, Sep10Client) {
        let fixture = TestnetSorobanFixture::new(
            label,
            CheckedConsumer::X402Authenticated,
            false,
            native_testnet_sac(),
            -7,
        )
        .await;
        (fixture, Sep10Client::new_for_unit_test(TESTNET))
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    async fn testnet_receipt_authenticates_the_served_account() {
        let (fixture, client) = testnet_completion("sep10-session").await;
        let double = Sep10Double::start(TESTNET, None, 1, 1).await;
        let prepared = double.prepare(&client).await.unwrap();
        let receipt = fixture.produce_message_receipt(&prepared.message_facts());
        let signed = signatures();
        let session = complete_ephemeral_auth_authorized(
            &client,
            prepared,
            CheckedConsumer::X402Authenticated,
            &receipt,
        )
        .await
        .unwrap();
        assert_eq!(signatures(), signed + 1);
        assert_eq!(take_authorized_signings_for_test(), [receipt.id()]);
        assert_eq!(session.account_id(), double.served.lock().unwrap().account);
        double.server.verify().await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    async fn testnet_receipt_refuses_before_signing() {
        use Case::{
            ClockError, CompletedOnMainnet, Expired, OtherConsumer, OtherPreparation,
            PreparedOnMainnet,
        };
        use stellar_agent_network::clock::set_clock_error_for_test;

        #[derive(Debug)]
        enum Case {
            OtherPreparation,
            PreparedOnMainnet,
            CompletedOnMainnet,
            OtherConsumer,
            Expired,
            ClockError,
        }

        let (fixture, client) = testnet_completion("sep10-refusal").await;
        let mainnet = Sep10Client::new_for_unit_test(MAINNET);
        for case in [
            OtherPreparation,
            PreparedOnMainnet,
            CompletedOnMainnet,
            OtherConsumer,
            Expired,
            ClockError,
        ] {
            fixture.clock.set(fixture.now);
            let (preparing, passphrase, completing, gets) = match case {
                PreparedOnMainnet => (&mainnet, MAINNET, &client, 1),
                CompletedOnMainnet => (&client, TESTNET, &mainnet, 1),
                OtherPreparation => (&client, TESTNET, &client, 2),
                _ => (&client, TESTNET, &client, 1),
            };
            let double = Sep10Double::start(passphrase, None, gets, 0).await;
            let mut prepared = double.prepare(preparing).await.unwrap();
            // A refused receipt keeps its own code when the challenge expired too.
            prepared.challenge.max_time = 1;
            let mut facts = prepared.message_facts();
            let mut consumer = CheckedConsumer::X402Authenticated;
            match case {
                OtherPreparation => facts = double.prepare(&client).await.unwrap().message_facts(),
                PreparedOnMainnet | CompletedOnMainnet => {
                    // Match the completing client's digest to isolate the network mismatch.
                    facts.content_digest = independent_payload_hash(
                        &double.served.lock().unwrap().envelope,
                        completing.network_passphrase(),
                    );
                }
                OtherConsumer => consumer = CheckedConsumer::X402Create,
                Expired | ClockError => {}
            }
            let receipt = fixture.produce_message_receipt(&facts);
            if matches!(case, Expired) {
                fixture.clock.set(fixture.now + 600_000);
            }
            let _guard = matches!(case, ClockError).then(set_clock_error_for_test);
            let signed = signatures();
            let error =
                complete_ephemeral_auth_authorized(completing, prepared, consumer, &receipt)
                    .await
                    .unwrap_err();
            assert_eq!(
                error.wire_code(),
                "sep10.protected_authorization_refused",
                "{case:?}"
            );
            assert_eq!(signatures(), signed, "{case:?}");
            assert!(take_authorized_signings_for_test().is_empty(), "{case:?}");
            double.server.verify().await;
        }
    }

    /// A challenge that expires after its fetch is neither signed nor posted,
    /// with a receipt and without one.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    async fn both_completions_refuse_an_expired_challenge_before_signing() {
        let (fixture, client) = testnet_completion("sep10-expired").await;
        for authorized in [false, true] {
            let double = Sep10Double::start(TESTNET, None, 1, 0).await;
            let mut prepared = double.prepare(&client).await.unwrap();
            prepared.challenge.max_time = 1;
            let signed = signatures();
            let error = if authorized {
                let receipt = fixture.produce_message_receipt(&prepared.message_facts());
                complete_ephemeral_auth_authorized(
                    &client,
                    prepared,
                    CheckedConsumer::X402Authenticated,
                    &receipt,
                )
                .await
            } else {
                super::complete_ephemeral_auth(&client, prepared).await
            }
            .unwrap_err();
            let super::Sep10Error::ChallengeExpired {
                exp_unix: 1,
                now_unix,
            } = error
            else {
                panic!("{error:?}")
            };
            assert_eq!(error.wire_code(), "sep10.challenge_expired");
            assert_eq!(
                error.to_string(),
                format!("challenge expired: exp 1 <= now {now_unix}; start the login again")
            );
            assert_eq!(signatures(), signed);
            assert!(take_authorized_signings_for_test().is_empty());
            double.server.verify().await;
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    async fn testnet_receipt_refuses_a_corrupted_signature_before_submission() {
        let (fixture, client) = testnet_completion("sep10-corrupt").await;
        let double = Sep10Double::start(TESTNET, None, 1, 0).await;
        let prepared = double.prepare(&client).await.unwrap();
        let receipt = fixture.produce_message_receipt(&prepared.message_facts());
        let signed = signatures();
        super::corrupt_next_signature_for_test();
        let error = complete_ephemeral_auth_authorized(
            &client,
            prepared,
            CheckedConsumer::X402Authenticated,
            &receipt,
        )
        .await
        .unwrap_err();
        assert_eq!(error.wire_code(), "sep10.protected_authorization_refused");
        assert_eq!(signatures(), signed + 1);
        double.server.verify().await;
    }

    /// The existing entry refuses a mainnet client before it generates a key
    /// and before any request.
    #[tokio::test]
    async fn the_existing_entry_refuses_mainnet_before_generating_a_key() {
        let double = Sep10Double::start(MAINNET, None, 0, 0).await;
        let client = crate::client::Sep10Client::new_for_unit_test(MAINNET);
        let generated = generated_keys();
        let err = super::auth_with_ephemeral_key(
            &client,
            &double.endpoint(),
            PREPARE_HOME_DOMAIN,
            &strkey(server_key().verifying_key().to_bytes()),
            Some(PREPARE_WEB_AUTH_DOMAIN),
        )
        .await
        .unwrap_err();
        assert_eq!(err.wire_code(), "sep10.mainnet_signing_forbidden");
        let crate::error::Sep10Error::MainnetSigningForbidden { detail } = &err else {
            panic!("expected MainnetSigningForbidden, got {err:?}");
        };
        assert_eq!(
            detail,
            stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL
        );
        assert_eq!(generated_keys(), generated);
        double.server.verify().await;
    }

    /// The test signing wrapper refuses a mainnet client before signing.
    #[cfg(feature = "test-helpers")]
    #[test]
    fn the_test_signing_wrapper_refuses_mainnet_before_signing() {
        let client = crate::client::Sep10Client::new_for_unit_test(MAINNET);
        let envelope = challenge_xdr([0x22; 32], MAINNET, None, 0);
        let signed = signatures();
        let err = super::sign_challenge_for_test(
            &envelope,
            &SigningKey::from_bytes(&[0x22; 32]),
            &client,
        )
        .unwrap_err();
        assert_eq!(err.wire_code(), "sep10.mainnet_signing_forbidden");
        assert!(
            matches!(
                &err,
                crate::error::Sep10Error::MainnetSigningForbidden { detail }
                    if detail == stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL
            ),
            "{err:?}"
        );
        assert_eq!(signatures(), signed);
    }

    /// The prepare step seals the payload hash of the served challenge under
    /// the client's passphrase, the domains and server key, and the key of
    /// the requested account, without signing.
    #[tokio::test]
    async fn prepare_seals_the_challenge_under_the_client_network() {
        let mut digests = Vec::new();
        for passphrase in [MAINNET, TESTNET] {
            let double = Sep10Double::start(passphrase, None, 1, 0).await;
            let client = crate::client::Sep10Client::new_for_unit_test(passphrase);
            let signed = signatures();
            let generated = generated_keys();
            let prepared = double.prepare(&client).await.unwrap();
            assert_eq!(generated_keys(), generated + 1, "{passphrase}");
            assert_eq!(signatures(), signed, "{passphrase}");
            let (account, envelope) = {
                let served = double.served.lock().unwrap();
                (served.account.clone(), served.envelope.clone())
            };
            let facts = prepared.message_facts();
            assert_eq!(
                facts.content_digest,
                independent_payload_hash(&envelope, passphrase),
                "{passphrase}"
            );
            assert_eq!(
                prepared.ephemeral_public_key(),
                stellar_strkey::ed25519::PublicKey::from_string(&account)
                    .unwrap()
                    .0,
                "{passphrase}"
            );
            let domain = prepared.message_domain();
            assert_eq!(domain.home_domain, PREPARE_HOME_DOMAIN);
            assert_eq!(domain.web_auth_domain, PREPARE_WEB_AUTH_DOMAIN);
            assert_eq!(domain.server_key, server_key().verifying_key().to_bytes());
            assert_eq!(facts.domain, domain);
            assert_eq!(facts.ephemeral_public_key, prepared.ephemeral_public_key());
            digests.push(facts.content_digest);
            double.server.verify().await;
        }
        assert_ne!(digests[0], digests[1]);
    }

    /// The prepare step seals the network the challenge was validated under:
    /// the SHA-256 of the client's passphrase.
    #[tokio::test]
    async fn prepare_seals_the_validated_network() {
        use sha2::{Digest, Sha256};
        for passphrase in [MAINNET, TESTNET] {
            let double = Sep10Double::start(passphrase, None, 1, 0).await;
            let client = crate::client::Sep10Client::new_for_unit_test(passphrase);
            let prepared = double.prepare(&client).await.unwrap();
            let expected: [u8; 32] = Sha256::digest(passphrase.as_bytes()).into();
            assert_eq!(prepared.validated_network_id, expected, "{passphrase}");
            double.server.verify().await;
        }
    }

    /// `fetch_challenge` takes a challenge for exactly the requested account
    /// and memo, and an answer that names no network.
    #[tokio::test]
    async fn fetch_challenge_takes_only_the_requested_account_and_memo() {
        const OTHER_ACCOUNT: &str =
            "the challenge does not answer the request: it is for another account than requested";
        const OTHER_MEMO: &str =
            "the challenge does not answer the request: it is for another memo than requested";
        let client = Sep10Client::new_for_unit_test(TESTNET);
        for (deviation, memo, refusal) in [
            (None, None, None),
            (None, Some(7), None),
            (Some(Deviation::NoNetwork), None, None),
            (
                Some(Deviation::Account([0x44; 32])),
                None,
                Some(OTHER_ACCOUNT),
            ),
            (Some(Deviation::Memo(Some(7))), None, Some(OTHER_MEMO)),
            (Some(Deviation::Memo(Some(8))), Some(7), Some(OTHER_MEMO)),
            (Some(Deviation::Memo(None)), Some(7), Some(OTHER_MEMO)),
        ] {
            let double = Sep10Double::start(TESTNET, deviation, 1, 0).await;
            assert_eq!(
                double.fetch_error(&client, memo).await.as_deref(),
                refusal,
                "{deviation:?} for memo {memo:?}"
            );
        }
    }

    /// Both logins refuse a challenge for another account or with a memo nobody
    /// requested, before any signature and without a POST.
    #[tokio::test]
    async fn both_logins_refuse_a_challenge_for_another_identity() {
        for deviation in [Deviation::Account([0x44; 32]), Deviation::Memo(Some(7))] {
            let double = Sep10Double::start(TESTNET, Some(deviation), 2, 0).await;
            let client = Sep10Client::new_for_unit_test(TESTNET);
            let signed = signatures();
            for err in [
                double.prepare(&client).await.unwrap_err(),
                double.authenticate(&client).await.unwrap_err(),
            ] {
                assert_eq!(
                    err.wire_code(),
                    "sep10.challenge_request_mismatch",
                    "{deviation:?}: {err:?}"
                );
            }
            assert_eq!(signatures(), signed);
            double.server.verify().await;
        }
    }

    /// The existing entry completes a testnet authentication through the
    /// prepare body: the double verifies the signature and the session names
    /// the ephemeral account.
    #[tokio::test]
    async fn the_existing_entry_authenticates_on_testnet() {
        let double = Sep10Double::start(TESTNET, None, 1, 1).await;
        let client = crate::client::Sep10Client::new_for_unit_test(TESTNET);
        let session = super::auth_with_ephemeral_key(
            &client,
            &double.endpoint(),
            PREPARE_HOME_DOMAIN,
            &strkey(server_key().verifying_key().to_bytes()),
            Some(PREPARE_WEB_AUTH_DOMAIN),
        )
        .await
        .unwrap();
        assert_eq!(session.account_id(), double.served.lock().unwrap().account);
        double.server.verify().await;
    }

    /// Without a web auth domain the existing entry expects the endpoint's
    /// host, so a challenge naming another domain refuses before the POST.
    #[tokio::test]
    async fn the_existing_entry_derives_the_web_auth_domain_from_the_endpoint() {
        let double = Sep10Double::start(TESTNET, None, 1, 0).await;
        let client = crate::client::Sep10Client::new_for_unit_test(TESTNET);
        let err = super::auth_with_ephemeral_key(
            &client,
            &double.endpoint(),
            PREPARE_HOME_DOMAIN,
            &strkey(server_key().verifying_key().to_bytes()),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.wire_code(), "sep10.web_auth_domain_mismatch", "{err:?}");
        let err = super::auth_with_ephemeral_key(
            &client,
            "not-a-url",
            PREPARE_HOME_DOMAIN,
            &strkey(server_key().verifying_key().to_bytes()),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.wire_code(),
            "sep10.invalid_web_auth_endpoint",
            "{err:?}"
        );
        double.server.verify().await;
    }

    /// The prepared value prints its account and home domain only.
    #[tokio::test]
    async fn the_prepared_value_prints_no_key_and_no_envelope() {
        let double = Sep10Double::start(TESTNET, None, 1, 0).await;
        let client = crate::client::Sep10Client::new_for_unit_test(TESTNET);
        let prepared = double.prepare(&client).await.unwrap();
        let debug = format!("{prepared:?}");
        let served = double.served.lock().unwrap();
        assert!(debug.contains(&served.account), "{debug}");
        assert!(debug.contains(PREPARE_HOME_DOMAIN), "{debug}");
        let key = prepared.ephemeral_public_key();
        let seed = prepared.key.to_bytes();
        for secret in [
            stellar_agent_core::hex::encode(&seed),
            format!("{seed:?}"),
            format!("{key:?}"),
            stellar_agent_core::hex::encode(&key),
            stellar_agent_core::hex::encode(&prepared.message_facts().content_digest),
            served.envelope.clone(),
        ] {
            assert!(!debug.contains(&secret), "{debug}");
        }
        assert!(!debug.contains("envelope"), "{debug}");
        assert!(!debug.contains("key"), "{debug}");
    }

    /// The verification helper accepts the signature of the payload under
    /// the key and refuses one flipped bit.
    #[test]
    fn the_signature_verification_refuses_a_flipped_bit() {
        use ed25519_dalek::Signer as _;
        let key = SigningKey::from_bytes(&[0x33; 32]);
        let payload = [0x5a; 32];
        let mut signature = key.sign(&payload).to_bytes();
        let public = key.verifying_key().to_bytes();
        assert!(super::signature_verifies(&public, &payload, &signature));
        signature[0] ^= 1;
        assert!(!super::signature_verifies(&public, &payload, &signature));
    }

    /// The corruption flag is consumed by the first read, and the signing
    /// observation starts empty.
    #[test]
    fn the_test_hooks_hold_one_request_and_start_empty() {
        assert!(super::take_authorized_signings_for_test().is_empty());
        assert!(!super::take_corruption_request());
        super::corrupt_next_signature_for_test();
        assert!(super::take_corruption_request());
        assert!(!super::take_corruption_request());
        let signature = [0x80; 64];
        super::corrupt_next_signature_for_test();
        let corrupted = super::corrupt_if_requested(signature);
        assert_eq!(corrupted[0], 0x81);
        assert_eq!(corrupted[1..], signature[1..]);
        assert_eq!(super::corrupt_if_requested(signature), signature);
    }

    /// A reported forbidden write stays the signing refusal; every other
    /// reported error is the generic authorization refusal.
    #[test]
    fn reported_authorization_errors_map_to_the_two_mainnet_errors() {
        use stellar_agent_core::error::{NetworkError, WalletError};
        let forbidden =
            super::authorization_error(&WalletError::Network(NetworkError::MainnetWriteForbidden));
        assert!(
            matches!(
                &forbidden,
                crate::error::Sep10Error::MainnetSigningForbidden { detail }
                    if detail == stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL
            ),
            "{forbidden:?}"
        );
        for error in [
            WalletError::Network(NetworkError::ProtectedAuthorizationRefused),
            WalletError::PolicyDenied {
                reason: Box::new(stellar_agent_core::policy::DenyReason::AssetNotAllowlisted),
            },
        ] {
            let mapped = super::authorization_error(&error);
            assert!(
                matches!(
                    mapped,
                    crate::error::Sep10Error::ProtectedAuthorizationRefused
                ),
                "{mapped:?}"
            );
        }
    }

    /// The content digest is the payload hash under the given passphrase,
    /// and the attached signature is a signature of it by the key.
    #[test]
    fn the_signed_hash_is_the_content_digest() {
        use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};
        let key = SigningKey::from_bytes(&[0x22; 32]);
        let envelope = challenge_xdr(key.verifying_key().to_bytes(), TESTNET, None, 0);
        let hash = super::challenge_payload_hash(&envelope, TESTNET).unwrap();
        assert_eq!(hash, independent_payload_hash(&envelope, TESTNET));
        assert_ne!(
            hash,
            super::challenge_payload_hash(&envelope, MAINNET).unwrap()
        );
        let (signed, signature) =
            super::attach_ephemeral_signature(&envelope, &key, &hash).unwrap();
        assert!(super::signature_verifies(
            &key.verifying_key().to_bytes(),
            &hash,
            &signature
        ));
        let TransactionEnvelope::Tx(v1) =
            TransactionEnvelope::from_xdr_base64(&signed, Limits::none()).unwrap()
        else {
            panic!("the signed challenge is a V1 envelope");
        };
        assert_eq!(v1.signatures.len(), 2);
        assert_eq!(v1.signatures[1].signature.as_slice(), signature.as_slice());
        assert_eq!(
            v1.signatures[1].hint.0,
            key.verifying_key().to_bytes()[28..32]
        );
    }

    /// An envelope that already holds twenty signatures fails after the
    /// signature, at the attachment.
    #[test]
    fn a_full_envelope_refuses_the_attachment_after_signing() {
        let key = SigningKey::from_bytes(&[0x22; 32]);
        let envelope = challenge_xdr(
            key.verifying_key().to_bytes(),
            TESTNET,
            None,
            super::MAX_TRANSACTION_SIGNATURES as usize - 1,
        );
        let hash = super::challenge_payload_hash(&envelope, TESTNET).unwrap();
        let signed = signatures();
        let err = super::attach_ephemeral_signature(&envelope, &key, &hash).unwrap_err();
        assert_eq!(signatures(), signed + 1);
        assert!(
            matches!(
                &err,
                crate::error::Sep10Error::XdrDecodeError { detail }
                    if detail.contains("VecM<20>")
            ),
            "{err:?}"
        );
    }

    /// An envelope that is not base64 XDR, or not a V1 envelope, refuses the
    /// hash.
    #[test]
    fn the_payload_hash_refuses_an_undecodable_or_legacy_envelope() {
        use stellar_xdr::{
            Limits, TransactionEnvelope, TransactionV0, TransactionV0Envelope, TransactionV0Ext,
            WriteXdr,
        };
        let err = super::challenge_payload_hash("not xdr", TESTNET).unwrap_err();
        assert!(
            matches!(err, crate::error::Sep10Error::XdrDecodeError { .. }),
            "{err:?}"
        );
        let legacy = TransactionEnvelope::TxV0(TransactionV0Envelope {
            tx: TransactionV0 {
                source_account_ed25519: stellar_xdr::Uint256([0x11; 32]),
                fee: 100,
                seq_num: stellar_xdr::SequenceNumber(0),
                time_bounds: None,
                memo: stellar_xdr::Memo::None,
                operations: Vec::new().try_into().unwrap(),
                ext: TransactionV0Ext::V0,
            },
            signatures: Vec::new().try_into().unwrap(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let err = super::challenge_payload_hash(&legacy, TESTNET).unwrap_err();
        assert!(
            matches!(
                &err,
                crate::error::Sep10Error::XdrDecodeError { detail } if detail.contains("V1")
            ),
            "{err:?}"
        );
    }

    // ── Ephemeral key generation ─────────────────────────────────────────────

    /// Two generated keys differ, and neither is the key of the all-zero seed.
    /// This detects an omitted RNG fill.
    #[test]
    fn generate_ephemeral_key_draws_a_fresh_random_seed() {
        let zero_seed_key = SigningKey::from_bytes(&[0u8; 32]).verifying_key();
        let first = super::generate_ephemeral_key().verifying_key();
        let second = super::generate_ephemeral_key().verifying_key();
        assert_ne!(first, second, "two generated keys must differ");
        assert_ne!(first, zero_seed_key, "first key must not use the zero seed");
        assert_ne!(
            second, zero_seed_key,
            "second key must not use the zero seed"
        );
    }
}
