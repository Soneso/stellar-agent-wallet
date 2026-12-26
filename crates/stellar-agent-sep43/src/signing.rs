//! Low-level signing dispatch for SEP-43 methods.
//!
//! Provides the three signing primitives consumed by the method modules:
//!
//! - [`sign_classic_transaction`]: SEP-23 envelope signing for
//!   `signTransaction` over classic `TransactionEnvelope::Tx` entries.
//! - [`sign_soroban_auth_entry`]: SEP-43 `signAuthEntry` signing over the
//!   `HashIdPreimage` of an authorization entry (envelope type 9
//!   `SorobanAuthorization` or type 10 `SorobanAuthorizationWithAddress`),
//!   returning a base64 raw signature.
//! - `sign_message_bytes`: SEP-53 message signing for `signMessage`, an
//!   ed25519 signature via `sign_message` over
//!   `SHA256("Stellar Signed Message:\n" ‖ message)`.
//!
//! [`validate_soroban_auth_entry`] runs the `signAuthEntry` input checks
//! without a signer, so a caller can decide the authorized invocation before
//! it loads a key.
//!
//! # Canonical byte-layout references
//!
//! - stellar-xdr `TransactionEnvelope`: `Tx` variant carries
//!   `VecM<DecoratedSignature, 20>` for the signatures list.
//!
//! - stellar-xdr `HashIdPreimageSorobanAuthorization` (envelope type 9):
//!   preimage layout `{ network_id, nonce, signature_expiration_ledger,
//!   invocation }`; `HashIdPreimageSorobanAuthorizationWithAddress` (envelope
//!   type 10, CAP-71): `{ network_id, nonce, signature_expiration_ledger,
//!   address, invocation }`. The SHA-256 of the preimage's XDR is the
//!   auth-entry signing payload; XDR decoding accepts only the canonical
//!   encoding, so it is the hash of the received bytes.
//!
//! # Call-site discipline
//!
//! - [`sign_classic_transaction`] delegates to
//!   `stellar_agent_network::signing::envelope_signing::attach_signature`:
//!   the single SEP-23 signing call site.
//! - [`sign_soroban_auth_entry`] invokes
//!   `Signer::sign_soroban_address_auth_payload` over the
//!   `SorobanAuthPayload` of the supplied preimage: the auth-entry signing
//!   primitive. It refuses a mainnet preimage;
//!   [`sign_soroban_auth_entry_authorized`] signs a checked Testnet preimage
//!   in both builds, or a Mainnet one with `mainnet-write`, under a Soroban
//!   intent authorization through `SorobanAuthPayload::authorized`.
//! - `sign_message_bytes` invokes `Signer::sign_message` over the SEP-53
//!   `MessagePayload` of the message.
//!
//! # No HTTP/HTTPS client surface
//!
//! This module MUST NOT introduce any `reqwest`, `ureq`, or similar HTTP
//! client dependency. Interop is stdio-based via MCP tools.

use base64::Engine as _;
use sha2::{Digest, Sha256};
use stellar_agent_core::error::{MAINNET_SIGNING_REFUSAL_DETAIL, WalletError};
use stellar_agent_core::observability::redact::redact_strkey_first5_last5;
use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
use stellar_agent_network::checked::authorization::{
    Authorization, SignedSorobanIntent, SorobanIntent,
};
use stellar_agent_network::checked::{
    CheckedAuthorizationError, CheckedConsumer, CheckedPrecondition,
};
use stellar_agent_network::signing::AuthorizedPayloadError;
use stellar_agent_network::signing::{MessagePayload, Signer, SorobanAuthPayload};
use stellar_agent_network::{CheckedChain, MuxedContractAdmission};
use stellar_agent_soroban_auth::{preimage_invocation, preimage_parts};
use stellar_xdr::{
    AccountId, HashIdPreimage, Limits, PublicKey, ReadXdr, ScAddress, SorobanAuthorizedInvocation,
    Uint256, WriteXdr,
};

use crate::error::Sep43Error;

/// Signs a classic `TransactionEnvelope` XDR string.
///
/// Decodes the base64 `TransactionEnvelope`, computes the SEP-23
/// `TransactionSignaturePayload` hash, calls `Signer::sign_tx_payload` exactly
/// once, attaches the resulting `DecoratedSignature`, and re-encodes as base64.
///
/// Delegates to
/// `stellar_agent_network::signing::envelope_signing::attach_signature`
/// (the single SEP-23 signing call site).
///
/// # Network passphrase validation
///
/// If `network_passphrase_override` is `Some`, it must equal the
/// `expected_network_passphrase` exactly. Mismatch returns
/// [`Sep43Error::InvalidNetworkPassphrase`] before any signing attempt.
///
/// # Errors
///
/// - [`Sep43Error::InvalidNetworkPassphrase`]: provided passphrase does not
///   match the profile's.
/// - [`Sep43Error::MainnetSigningForbidden`]: the profile's network is
///   mainnet; `attach_signature` refuses it before any key access.
/// - [`Sep43Error::InvalidXdr`]: `transaction_xdr` is not a valid
///   base64-encoded `TransactionEnvelope`, is a legacy `TxV0` envelope, or has
///   no free place for a signature.
/// - [`Sep43Error::UserRejected`]: the user declined on the hardware device.
/// - [`Sep43Error::SignerUnavailable`]: the signer cannot use its key.
///
/// # Panics
///
/// Never panics.
pub async fn sign_classic_transaction(
    transaction_xdr: &str,
    signer: &(dyn Signer + Send + Sync),
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
) -> Result<String, Sep43Error> {
    check_network_passphrase(network_passphrase_override, expected_network_passphrase)?;

    stellar_agent_network::signing::envelope_signing::attach_signature(
        transaction_xdr,
        signer,
        expected_network_passphrase,
    )
    .await
    .map_err(wallet_error_to_sep43)
}

/// Refuses a caller-supplied network passphrase that differs from
/// `expected`, the active profile's passphrase; `None` passes.
///
/// # Errors
///
/// [`Sep43Error::InvalidNetworkPassphrase`] naming `expected` on a mismatch.
pub fn check_network_passphrase(provided: Option<&str>, expected: &str) -> Result<(), Sep43Error> {
    match provided {
        Some(provided) if provided != expected => {
            Err(Sep43Error::network_passphrase_mismatch(expected))
        }
        _ => Ok(()),
    }
}

/// Signs a SEP-43 `signAuthEntry` request over an authorization-entry preimage.
///
/// Per the SEP-43 / Stellar-Wallets-Kit `signAuthEntry` contract, the input is
/// the base64 XDR `HashIdPreimage` of the authorization entry and the output is
/// the base64-encoded raw 64-byte ed25519 signature over `SHA256(preimage_bytes)`
/// of the received bytes. The requester assembles the signature into the final
/// `SorobanAuthorizationEntry`.
///
/// Two preimage cases are signed:
///
/// - envelope type 9, `HashIdPreimage::SorobanAuthorization`, the preimage of
///   `SorobanCredentials::Address` entries;
/// - envelope type 10, `HashIdPreimage::SorobanAuthorizationWithAddress`, the
///   CAP-71 preimage of `SorobanCredentials::AddressV2` entries. It carries the
///   credential's address, and the signature is bound to that address.
///
/// Every other `HashIdPreimage` case is refused. The preimage does not carry
/// the credential arm: a type 10 preimage is signed only when it is bound to
/// `ScAddress::Account(expected_signer)`, whichever credential type the entry
/// uses, and a preimage bound to any other address, including another
/// account, a contract or a muxed account, is refused with `InvalidAddress`
/// before any signing attempt.
///
/// # Validation order
///
/// 1. If `network_passphrase_override` is `Some`, it must equal
///    `expected_network_passphrase`.
/// 2. The input must be base64 and decode, under untrusted-input limits, as a
///    `HashIdPreimage`, and the bytes must be the canonical encoding of the
///    decoded value: they are what the signature covers and what the checks
///    below read.
/// 3. The preimage must be envelope type 9 or 10.
/// 4. Its `network_id` must equal `SHA256(expected_network_passphrase)`.
/// 5. The network must not be mainnet: a mainnet preimage is signed only by
///    `sign_soroban_auth_entry_authorized`.
/// 6. A type 10 preimage must be bound to `expected_signer`.
///
/// `expected_signer` must be the public key of `signer`. Callers already hold
/// it, so the address check needs no second signer round-trip.
///
/// # Errors
///
/// - [`Sep43Error::InvalidNetworkPassphrase`]: passphrase override mismatch, or
///   the preimage's `network_id` does not match the active network.
/// - [`Sep43Error::InvalidXdr`]: the input is not valid base64, not a
///   well-formed `HashIdPreimage`, or not its canonical encoding.
/// - [`Sep43Error::MalformedAuthEntry`]: the preimage is neither envelope
///   type 9 nor envelope type 10.
/// - [`Sep43Error::MainnetSigningForbidden`]: the preimage is for mainnet; the
///   signer is never called.
/// - [`Sep43Error::InvalidAddress`]: a type 10 preimage is bound to an address
///   other than `ScAddress::Account(expected_signer)`.
/// - [`Sep43Error::UserRejected`]: the user declined on the hardware device.
/// - [`Sep43Error::SignerUnavailable`]: the signer cannot use its key.
///
/// # Panics
///
/// Never panics.
pub async fn sign_soroban_auth_entry(
    preimage_xdr: &str,
    signer: &(dyn Signer + Send + Sync),
    expected_signer: &stellar_strkey::ed25519::PublicKey,
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
) -> Result<String, Sep43Error> {
    sign_soroban_auth_entry_inner(
        preimage_xdr,
        signer,
        expected_signer,
        expected_network_passphrase,
        network_passphrase_override,
        None,
    )
    .await
}

/// Signs an auth entry with muxed contract admission from a checked endpoint.
///
/// # Errors
/// Returns the errors of [`sign_soroban_auth_entry`]. Muxed contract addresses
/// are accepted under `admission`; all other preimage checks apply.
pub async fn sign_soroban_auth_entry_admitted(
    preimage_xdr: &str,
    signer: &(dyn Signer + Send + Sync),
    expected_signer: &stellar_strkey::ed25519::PublicKey,
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
    admission: &MuxedContractAdmission,
) -> Result<String, Sep43Error> {
    sign_soroban_auth_entry_inner(
        preimage_xdr,
        signer,
        expected_signer,
        expected_network_passphrase,
        network_passphrase_override,
        Some(admission),
    )
    .await
}

async fn sign_soroban_auth_entry_inner(
    preimage_xdr: &str,
    signer: &(dyn Signer + Send + Sync),
    expected_signer: &stellar_strkey::ed25519::PublicKey,
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
    admission: Option<&MuxedContractAdmission>,
) -> Result<String, Sep43Error> {
    let preimage = checked_preimage(
        preimage_xdr,
        expected_signer,
        expected_network_passphrase,
        network_passphrase_override,
        admission,
    )?;
    let payload = SorobanAuthPayload::from_preimage(&preimage).map_err(wallet_error_to_sep43)?;

    // Sign the preimage's payload with the auth-entry signing primitive.
    let sig_bytes = signer
        .sign_soroban_address_auth_payload(&payload)
        .await
        .map_err(wallet_error_to_sep43)?;

    // Return the base64-encoded raw 64-byte signature.
    Ok(base64::engine::general_purpose::STANDARD.encode(sig_bytes))
}

/// Signs a checked-chain SEP-43 `signAuthEntry` request under a Soroban intent
/// authorization.
///
/// One authorization signs one preimage, for `Testnet` in both builds and for
/// `Mainnet` with `mainnet-write`. The call takes `authorization` by value; it
/// returns the signature with the
/// [`Authorization<C, SignedSorobanIntent>`](Authorization) that takes the
/// authorization's place, and on a refusal the authorization is dropped. The
/// preimage must carry the bound invocation, nonce, and signature expiration
/// ledger, so the one signature covers exactly the approved entry.
///
/// The authorized counterpart of [`sign_soroban_auth_entry`], with the same
/// input and preimage checks, in this order:
///
/// 1. The checks 1 to 4 of [`sign_soroban_auth_entry`].
/// 2. `SorobanAuthPayload::authorized`, which takes the authorization by
///    value. It checks envelope type 9 or 10, the checked chain's network id,
///    and the authorization's stored chain first. It then checks the type 10
///    address against the authorization's signer, `expected_signer` against
///    that signer, and the trusted clock. Finally it delegates to
///    `check_preimage_against_authorization` for type, network, chain,
///    address, consumer, expiry, invocation digest, nonce, and signature
///    expiration ledger.
/// 3. `AuthorizedSorobanAuthPayload::sign`: the authorization is claimed
///    before any key access, the signer's reported public key must be the
///    authorization's agent signer, and the signature must verify under that
///    key over the payload before it is returned.
///
/// # Errors
///
/// - [`Sep43Error::ProtectedAuthorizationRefused`]: a check of the
///   authorization other than the type 10 address check fails, the preimage is
///   not for the authorization's checked chain, or the signature does not
///   verify. The broken precondition is logged.
/// - [`Sep43Error::MainnetSigningForbidden`]: a check reports
///   `network.mainnet_write_forbidden`.
/// - [`Sep43Error::InvalidAddress`]: a type 10 preimage is bound to another
///   address than the authorization's signer.
/// - The other errors of [`sign_soroban_auth_entry`] for the input and the
///   signer.
///
/// # Panics
///
/// Never panics.
pub async fn sign_soroban_auth_entry_authorized<C: CheckedChain>(
    preimage_xdr: &str,
    signer: &(dyn Signer + Send + Sync),
    expected_signer: &stellar_strkey::ed25519::PublicKey,
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
    consumer: CheckedConsumer,
    authorization: Authorization<C, SorobanIntent>,
) -> Result<(String, Authorization<C, SignedSorobanIntent>), Sep43Error> {
    sign_soroban_auth_entry_authorized_inner(
        preimage_xdr,
        signer,
        expected_signer,
        expected_network_passphrase,
        network_passphrase_override,
        consumer,
        authorization,
        None,
    )
    .await
}

/// Signs a checked-chain auth entry under intent authority and muxed contract admission.
///
/// # Errors
/// Returns the errors of [`sign_soroban_auth_entry_authorized`]. Muxed contract
/// addresses are accepted under `admission`; all authorization checks apply.
#[expect(
    clippy::too_many_arguments,
    reason = "the signing parameters carry intent authority and endpoint admission"
)]
pub async fn sign_soroban_auth_entry_authorized_admitted<C: CheckedChain>(
    preimage_xdr: &str,
    signer: &(dyn Signer + Send + Sync),
    expected_signer: &stellar_strkey::ed25519::PublicKey,
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
    consumer: CheckedConsumer,
    authorization: Authorization<C, SorobanIntent>,
    admission: &MuxedContractAdmission,
) -> Result<(String, Authorization<C, SignedSorobanIntent>), Sep43Error> {
    sign_soroban_auth_entry_authorized_inner(
        preimage_xdr,
        signer,
        expected_signer,
        expected_network_passphrase,
        network_passphrase_override,
        consumer,
        authorization,
        Some(admission),
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "the shared signing boundary carries the same authority and admission"
)]
async fn sign_soroban_auth_entry_authorized_inner<C: CheckedChain>(
    preimage_xdr: &str,
    signer: &(dyn Signer + Send + Sync),
    expected_signer: &stellar_strkey::ed25519::PublicKey,
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
    consumer: CheckedConsumer,
    authorization: Authorization<C, SorobanIntent>,
    admission: Option<&MuxedContractAdmission>,
) -> Result<(String, Authorization<C, SignedSorobanIntent>), Sep43Error> {
    const PATH: &str = "sign_soroban_auth_entry_authorized";

    let received = decode_preimage(
        preimage_xdr,
        expected_network_passphrase,
        network_passphrase_override,
        admission,
    )?;
    let bound_key = authorization.signer_public_key();
    let payload = SorobanAuthPayload::authorized(
        &received.preimage,
        consumer,
        &expected_signer.0,
        authorization,
    )
    .map_err(|error| match error {
        AuthorizedPayloadError::Refused(CheckedAuthorizationError::Refused(
            CheckedPrecondition::PreimageAddress,
        )) => invalid_address(&bound_key),
        other => wallet_error_to_sep43(other.report(PATH)),
    })?;
    let (sig_bytes, signed) = payload
        .sign(signer)
        .await
        .map_err(|error| wallet_error_to_sep43(error.report(PATH)))?;

    Ok((
        base64::engine::general_purpose::STANDARD.encode(sig_bytes),
        signed,
    ))
}

/// Validates a `signAuthEntry` request for `expected_signer` and returns the
/// invocation its preimage authorizes.
///
/// Runs the checks 1 to 6 of [`sign_soroban_auth_entry`] without a signer.
/// Validation grants no signing authority: the signing functions repeat
/// every check, and the signer's actual key must still be `expected_signer`.
///
/// # Errors
///
/// The input errors of [`sign_soroban_auth_entry`]:
/// [`Sep43Error::InvalidNetworkPassphrase`], [`Sep43Error::InvalidXdr`],
/// [`Sep43Error::MalformedAuthEntry`], [`Sep43Error::MainnetSigningForbidden`]
/// and [`Sep43Error::InvalidAddress`].
///
/// # Panics
///
/// Never panics.
pub fn validate_soroban_auth_entry(
    preimage_xdr: &str,
    expected_signer: &stellar_strkey::ed25519::PublicKey,
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
) -> Result<SorobanAuthorizedInvocation, Sep43Error> {
    let preimage = checked_preimage(
        preimage_xdr,
        expected_signer,
        expected_network_passphrase,
        network_passphrase_override,
        None,
    )?;
    preimage_invocation(&preimage)
        .cloned()
        .ok_or_else(not_an_auth_preimage)
}

/// Runs the checks 1 to 6 of [`sign_soroban_auth_entry`] and returns the
/// decoded preimage.
fn checked_preimage(
    preimage_xdr: &str,
    expected_signer: &stellar_strkey::ed25519::PublicKey,
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
    admission: Option<&MuxedContractAdmission>,
) -> Result<HashIdPreimage, Sep43Error> {
    let received = decode_preimage(
        preimage_xdr,
        expected_network_passphrase,
        network_passphrase_override,
        admission,
    )?;
    if received.network_id == mainnet_network_id() {
        return Err(mainnet_signing_forbidden());
    }
    check_bound_address(&received.preimage, &expected_signer.0)?;
    Ok(received.preimage)
}

/// The refusal of a `HashIdPreimage` that is neither envelope type 9 nor 10.
fn not_an_auth_preimage() -> Sep43Error {
    Sep43Error::MalformedAuthEntry {
        detail: "preimage is not a Soroban authorization HashIdPreimage \
                 (envelope type 9 or 10)"
            .to_owned(),
    }
}

/// A received authorization-entry preimage that passed the input checks.
struct ReceivedPreimage {
    /// The decoded preimage.
    preimage: HashIdPreimage,
    /// Its `network_id`, equal to the expected network's.
    network_id: [u8; 32],
}

/// Runs the passphrase-override, decode, preimage-type, and network-id
/// checks of a `signAuthEntry` request.
fn decode_preimage(
    preimage_xdr: &str,
    expected_network_passphrase: &str,
    network_passphrase_override: Option<&str>,
    admission: Option<&MuxedContractAdmission>,
) -> Result<ReceivedPreimage, Sep43Error> {
    check_network_passphrase(network_passphrase_override, expected_network_passphrase)?;

    // Decode the base64 preimage XDR.
    let preimage_bytes = base64::engine::general_purpose::STANDARD
        .decode(preimage_xdr)
        .map_err(|_| Sep43Error::InvalidXdr {
            detail: "authorization entry preimage must be base64-encoded XDR".to_owned(),
        })?;

    // The preimage is caller-supplied and untrusted; bounded limits prevent a
    // deeply nested SorobanAuthorizedInvocation chain from exhausting the stack.
    let preimage = HashIdPreimage::from_xdr(
        &preimage_bytes,
        stellar_agent_xdr_limits::untrusted_decode_limits(preimage_bytes.len()),
    )
    .map_err(|e| Sep43Error::InvalidXdr {
        detail: format!("failed to decode HashIdPreimage: {e}"),
    })?;
    // The decoder reads some non-canonical bytes, such as a boolean of 2, as a
    // value whose encoding differs. The requester hashes the received bytes, so
    // a signature over the decoded value would not cover its request.
    if !preimage
        .to_xdr(Limits::none())
        .is_ok_and(|canonical| canonical == preimage_bytes)
    {
        return Err(Sep43Error::InvalidXdr {
            detail: "the HashIdPreimage encoding is not canonical".to_owned(),
        });
    }
    if admission.is_none() && stellar_agent_core::sc_address::preimage_has_muxed_contract(&preimage)
    {
        return Err(Sep43Error::InvalidXdr {
            detail: stellar_agent_core::sc_address::MUXED_CONTRACT_REFUSAL.to_owned(),
        });
    }
    let Some((_, network_id, _)) = preimage_parts(&preimage) else {
        return Err(not_an_auth_preimage());
    };
    let expected_network_id: [u8; 32] =
        Sha256::digest(expected_network_passphrase.as_bytes()).into();
    if network_id != expected_network_id {
        return Err(Sep43Error::InvalidNetworkPassphrase {
            detail: "authorization entry preimage network_id does not match the active network"
                .to_owned(),
        });
    }

    Ok(ReceivedPreimage {
        preimage,
        network_id,
    })
}

/// Refuses a W address at intake before an authorization request persists.
/// Malformed XDR remains subject to the caller's existing validation order.
///
/// # Errors
/// Returns `sep43.invalid_xdr` for a CAP-84 muxed contract address.
pub fn check_preimage_address_forms(encoded: &str) -> Result<(), Sep43Error> {
    if let Ok(preimage) = HashIdPreimage::from_xdr_base64(
        encoded,
        stellar_agent_xdr_limits::untrusted_decode_limits(encoded.len()),
    ) && stellar_agent_core::sc_address::preimage_has_muxed_contract(&preimage)
    {
        return Err(Sep43Error::InvalidXdr {
            detail: stellar_agent_core::sc_address::MUXED_CONTRACT_REFUSAL.to_owned(),
        });
    }
    Ok(())
}

/// Requires a type 10 preimage to be bound to the account of `key`; a type 9
/// preimage carries no address.
fn check_bound_address(preimage: &HashIdPreimage, key: &[u8; 32]) -> Result<(), Sep43Error> {
    let Some((_, _, Some(bound_address))) = preimage_parts(preimage) else {
        return Ok(());
    };
    let signer_address =
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(*key))));
    if *bound_address == signer_address {
        return Ok(());
    }
    Err(invalid_address(key))
}

/// The refusal of a type 10 preimage bound to another address than the
/// account of `key`.
fn invalid_address(key: &[u8; 32]) -> Sep43Error {
    let expected = stellar_strkey::ed25519::PublicKey(*key).to_string();
    Sep43Error::InvalidAddress {
        detail: format!(
            "authorization preimage is bound to another address (expected the signing \
             key {})",
            redact_strkey_first5_last5(expected.as_str())
        ),
        expected_type: "G-strkey matching the signing key",
    }
}

/// `SHA-256` of the mainnet passphrase: the mainnet network id.
fn mainnet_network_id() -> [u8; 32] {
    Sha256::digest(MAINNET_PASSPHRASE.as_bytes()).into()
}

/// Refuses `network_passphrase` when it is the mainnet passphrase, with the
/// structural mainnet refusal.
///
/// The SEP-43 method entries call it with the module's configured network
/// before they ask the signer for anything.
///
/// # Errors
///
/// [`Sep43Error::MainnetSigningForbidden`] for the mainnet passphrase.
pub(crate) fn refuse_mainnet(network_passphrase: &str) -> Result<(), Sep43Error> {
    if network_passphrase == MAINNET_PASSPHRASE {
        return Err(mainnet_signing_forbidden());
    }
    Ok(())
}

/// The structural mainnet refusal of a signing primitive.
fn mainnet_signing_forbidden() -> Sep43Error {
    Sep43Error::MainnetSigningForbidden {
        detail: MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
    }
}

/// Refuses a `signMessage` message that is empty or longer than
/// [`stellar_agent_sep53::MAX_MESSAGE_BYTES`].
///
/// The `signMessage` method runs this check before it signs. A caller that
/// loads a key or counts the call runs it earlier, so a refused message costs
/// neither.
///
/// # Errors
///
/// [`Sep43Error::InvalidMessage`] naming the fault.
pub fn check_message(message_bytes: &[u8]) -> Result<(), Sep43Error> {
    if message_bytes.is_empty() {
        return Err(Sep43Error::InvalidMessage {
            detail: "message must not be empty".to_owned(),
        });
    }
    if message_bytes.len() > stellar_agent_sep53::MAX_MESSAGE_BYTES {
        return Err(Sep43Error::InvalidMessage {
            detail: format!(
                "message exceeds the maximum of {} bytes",
                stellar_agent_sep53::MAX_MESSAGE_BYTES
            ),
        });
    }
    Ok(())
}

/// Signs an arbitrary message byte slice for SEP-43 `signMessage`.
///
/// Builds the SEP-53 message payload `SHA256("Stellar Signed Message:\n" ‖
/// message_bytes)` and calls `Signer::sign_message` on it. The prefix is the
/// domain separator that makes the signature
/// verifiable by any SEP-53 verifier (including
/// [`stellar_agent_sep53::verify_message`]) and matches the message-signing
/// scheme used by reference SEP-43 wallets.
///
/// The returned tuple is `(base64_signature, signer_address_g_strkey)`, where
/// the signature is the base64-encoded raw 64-byte ed25519 signature. The
/// SEP-43 spec text says "HEX-encoded", but the reference wallets
/// (Freighter / Stellar-Wallets-Kit) base64-encode the signature; this crate
/// matches the reference behaviour for interoperability.
///
/// # Message validation
///
/// - Returns [`Sep43Error::MainnetSigningForbidden`] if `network_passphrase`
///   is the mainnet passphrase, before any other check and before the signer
///   is called. The SEP-53 digest carries no network, so the refusal rests on
///   the network the caller declares; callers pass their profile's
///   passphrase. The `signMessage` entry already refuses a mainnet profile
///   before it calls this function; this check is defense in depth, so the
///   primitive refuses mainnet on its own.
/// - Returns the refusal of [`check_message`] for an empty or oversized
///   message.
///
/// # Errors
///
/// - [`Sep43Error::MainnetSigningForbidden`]: `network_passphrase` is the
///   mainnet passphrase.
/// - [`Sep43Error::InvalidMessage`]: `message_bytes` is empty or too large.
/// - [`Sep43Error::UserRejected`]: the user declined on the hardware device.
/// - [`Sep43Error::SignerUnavailable`]: the signer cannot use its key.
///
/// # Panics
///
/// Never panics.
pub(super) async fn sign_message_bytes(
    message_bytes: &[u8],
    signer: &(dyn Signer + Send + Sync),
    network_passphrase: &str,
) -> Result<(String, String), Sep43Error> {
    refuse_mainnet(network_passphrase)?;
    check_message(message_bytes)?;

    // The one SEP-53 digest implementation, SHA-256("Stellar Signed
    // Message:\n" ‖ message), signed in the message domain; any SEP-53
    // verifier accepts the signature.
    let sig_bytes = signer
        .sign_message(&MessagePayload::sep53(message_bytes))
        .await
        .map_err(wallet_error_to_sep43)?;

    let public_key = signer.public_key().await.map_err(wallet_error_to_sep43)?;

    // Encode the signer's public key as a G-strkey.
    let signer_address = stellar_strkey::ed25519::PublicKey(public_key.0)
        .to_string()
        .to_string();

    // Return the base64-encoded raw 64-byte signature.
    let signed_message = base64::engine::general_purpose::STANDARD.encode(sig_bytes);
    Ok((signed_message, signer_address))
}

/// Maps a signer's [`WalletError`] to a [`Sep43Error`].
///
/// Only a refusal on the hardware device is [`Sep43Error::UserRejected`]. Every
/// other keyring or authentication failure is [`Sep43Error::SignerUnavailable`]
/// with its cause.
pub fn wallet_error_to_sep43(e: WalletError) -> Sep43Error {
    use stellar_agent_core::error::{AuthError, NetworkError, WalletError as WE};
    match e {
        WE::Auth(AuthError::HardwareUserRefused) => Sep43Error::UserRejected {
            reason: "user declined on hardware device".to_owned(),
        },
        WE::WalletState(ws) => Sep43Error::SignerUnavailable {
            detail: format!("wallet state error: {ws}"),
        },
        WE::Protocol(p) => Sep43Error::InvalidXdr {
            detail: format!("XDR codec operation failed: {p}"),
        },
        WE::Network(NetworkError::MainnetWriteForbidden) => mainnet_signing_forbidden(),
        WE::Network(NetworkError::ProtectedAuthorizationRefused) => {
            Sep43Error::ProtectedAuthorizationRefused
        }
        other => Sep43Error::SignerUnavailable {
            detail: format!("signer error: {other}"),
        },
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use stellar_agent_network::signing::test_doubles::CountingSigner;

    // ── Fixture helpers ───────────────────────────────────────────────────────

    const TESTNET: &str = "Test SDF Network ; September 2015";

    async fn muxed_contract_admission_at_30() -> MuxedContractAdmission {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let responder = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let body = loop {
                let mut bytes = [0; 4096];
                let count = stream.read(&mut bytes).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&bytes[..count]);
                if let Some(start) = request.windows(4).position(|b| b == b"\r\n\r\n")
                    && let Ok(body) =
                        serde_json::from_slice::<serde_json::Value>(&request[start + 4..])
                {
                    break body;
                }
            };
            let response = serde_json::json!({"jsonrpc": "2.0", "id": body["id"], "result": {"passphrase": TESTNET, "protocolVersion": 30}}).to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
        });
        let client = stellar_agent_network::StellarRpcClient::new(&uri).unwrap();
        let identity = client
            .endpoint_identity(
                TESTNET,
                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
            )
            .await
            .unwrap();
        let admission = identity.muxed_contract_admission().unwrap();
        responder.join().unwrap();
        admission
    }

    fn with_muxed_contract_arg(mut preimage: HashIdPreimage) -> String {
        use stellar_agent_test_support::xdr_fixtures::muxed_contract_address;
        use stellar_xdr::{Limits, ScVal, WriteXdr};
        let HashIdPreimage::SorobanAuthorization(auth) = &mut preimage else {
            panic!("authorization");
        };
        let stellar_xdr::SorobanAuthorizedFunction::ContractFn(call) =
            &mut auth.invocation.function
        else {
            panic!("call");
        };
        call.args = vec![ScVal::Address(muxed_contract_address())]
            .try_into()
            .unwrap();
        preimage.to_xdr_base64(Limits::none()).unwrap()
    }

    #[tokio::test]
    async fn muxed_contract_preimage_refuses_before_signature() {
        use stellar_xdr::Limits;
        let signer = CountingSigner::new([5; 32]);
        let preimage = HashIdPreimage::from_xdr_base64(
            minimal_soroban_auth_preimage_xdr(TESTNET),
            Limits::none(),
        )
        .unwrap();
        let encoded = with_muxed_contract_arg(preimage);
        let result = sign_soroban_auth_entry(
            &encoded,
            &signer,
            &stellar_strkey::ed25519::PublicKey([1; 32]),
            TESTNET,
            None,
        )
        .await;
        assert_eq!(signer.sign_calls(), 0);
        let error = result.unwrap_err();
        assert_eq!(error.wire_code(), "sep43.invalid_xdr");
        assert!(
            error
                .to_string()
                .ends_with("a muxed contract address (W) is not accepted on this path")
        );
    }

    #[tokio::test]
    async fn muxed_contract_admission_signs_at_30() {
        use stellar_xdr::Limits;
        let admission = muxed_contract_admission_at_30().await;
        let preimage = HashIdPreimage::from_xdr_base64(
            minimal_soroban_auth_preimage_xdr(TESTNET),
            Limits::none(),
        )
        .unwrap();
        let signer = CountingSigner::new([5; 32]);
        let encoded = with_muxed_contract_arg(preimage);
        let key = signer.public_key().await.unwrap();
        let refused = sign_soroban_auth_entry(&encoded, &signer, &key, TESTNET, None)
            .await
            .unwrap_err();
        assert_eq!(refused.wire_code(), "sep43.invalid_xdr");
        assert_eq!(signer.sign_calls(), 0);
        sign_soroban_auth_entry_admitted(&encoded, &signer, &key, TESTNET, None, &admission)
            .await
            .unwrap();
        assert_eq!(signer.sign_calls(), 1);
    }

    /// Builds a minimal valid `TransactionEnvelope::Tx` (V1) XDR for signing
    /// tests.  The envelope carries a single `BUMP_SEQUENCE` operation sourced
    /// from the provided public key bytes.
    fn minimal_tx_v1_xdr(source_pk: &[u8; 32]) -> String {
        use stellar_xdr::{
            BumpSequenceOp, Limits, Memo, MuxedAccount, Operation, OperationBody, Preconditions,
            SequenceNumber, TimeBounds, TimePoint, Transaction, TransactionEnvelope,
            TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
        };

        let source = MuxedAccount::Ed25519(Uint256(*source_pk));
        let op = Operation {
            source_account: None,
            body: OperationBody::BumpSequence(BumpSequenceOp {
                bump_to: SequenceNumber(42),
            }),
        };
        let tx = Transaction {
            source_account: source,
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(0),
                max_time: TimePoint(0),
            }),
            memo: Memo::None,
            operations: vec![op]
                .try_into()
                .expect("one operation must fit VecM<Operation,100>"),
            ext: TransactionExt::V0,
        };
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![]
                .try_into()
                .expect("empty sigs must fit VecM<DecoratedSignature,20>"),
        })
        .to_xdr_base64(Limits::none())
        .expect("minimal V1 envelope must encode")
    }

    /// The minimal `ContractFn` invocation (no arguments, no sub-invocations)
    /// both preimage fixtures carry.
    fn minimal_invocation() -> stellar_xdr::SorobanAuthorizedInvocation {
        use stellar_xdr::{
            ContractId, Hash, ScAddress, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        };

        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(stellar_xdr::InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0xA0u8; 32]))),
                function_name: "test_invoke".try_into().expect("short fn name"),
                args: vec![].try_into().expect("empty args"),
            }),
            sub_invocations: vec![].try_into().expect("empty sub-invocations"),
        }
    }

    /// Builds a `HashIdPreimage::SorobanAuthorization` (envelope type 9)
    /// preimage for `passphrase` and returns its base64 XDR.
    fn minimal_soroban_auth_preimage_xdr(passphrase: &str) -> String {
        use stellar_xdr::{
            Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, Limits, WriteXdr,
        };

        HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: Hash(Sha256::digest(passphrase.as_bytes()).into()),
            nonce: 0x1234_5678,
            signature_expiration_ledger: 9999,
            invocation: minimal_invocation(),
        })
        .to_xdr_base64(Limits::none())
        .expect("soroban auth preimage must encode")
    }

    /// Builds a `HashIdPreimage::SorobanAuthorizationWithAddress` (envelope
    /// type 10) preimage for `passphrase` bound to `address`, with the same
    /// nonce, expiration and invocation as
    /// [`minimal_soroban_auth_preimage_xdr`], and returns its base64 XDR.
    fn minimal_soroban_auth_v2_preimage_xdr(passphrase: &str, address: ScAddress) -> String {
        use stellar_xdr::{
            Hash, HashIdPreimage, HashIdPreimageSorobanAuthorizationWithAddress, Limits, WriteXdr,
        };

        HashIdPreimage::SorobanAuthorizationWithAddress(
            HashIdPreimageSorobanAuthorizationWithAddress {
                network_id: Hash(Sha256::digest(passphrase.as_bytes()).into()),
                nonce: 0x1234_5678,
                signature_expiration_ledger: 9999,
                address,
                invocation: minimal_invocation(),
            },
        )
        .to_xdr_base64(Limits::none())
        .expect("soroban auth v2 preimage must encode")
    }

    /// `ScAddress::Account` of an ed25519 public key.
    fn account_address(key: &stellar_strkey::ed25519::PublicKey) -> ScAddress {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key.0))))
    }

    /// Returns `SHA256(base64-decoded preimage)`, computed independently of the
    /// production path.
    fn preimage_hash(preimage_b64: &str) -> [u8; 32] {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(preimage_b64)
            .expect("preimage must be valid base64");
        Sha256::digest(&bytes).into()
    }

    /// Decodes a base64 signature returned by `sign_soroban_auth_entry`.
    fn decode_signature(signature_b64: &str) -> ed25519_dalek::Signature {
        let bytes: [u8; 64] = base64::engine::general_purpose::STANDARD
            .decode(signature_b64)
            .expect("returned signature must be valid base64")
            .try_into()
            .expect("signature must be 64 bytes");
        ed25519_dalek::Signature::from_bytes(&bytes)
    }

    // ── sign_classic_transaction ──────────────────────────────────────────────

    #[test]
    fn sign_classic_transaction_passphrase_mismatch_returns_error() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            use stellar_agent_network::signing::SoftwareSigningKey;
            let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
            let err = sign_classic_transaction(
                "AAAA",
                &key,
                TESTNET,
                Some("Public Global Stellar Network ; September 2015"),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, Sep43Error::InvalidNetworkPassphrase { .. }),
                "got: {err:?}"
            );
        });
    }

    #[test]
    fn sign_classic_transaction_invalid_xdr_returns_error() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            use stellar_agent_network::signing::SoftwareSigningKey;
            let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
            let err = sign_classic_transaction("not-valid-xdr!!!", &key, TESTNET, None)
                .await
                .unwrap_err();
            assert!(matches!(err, Sep43Error::InvalidXdr { .. }), "got: {err:?}");
        });
    }

    #[tokio::test]
    async fn sign_classic_transaction_success_attaches_one_decorated_signature() {
        use ed25519_dalek::{Signature, VerifyingKey};
        use stellar_agent_network::signing::SoftwareSigningKey;
        use stellar_xdr::{
            Hash, Limits, ReadXdr, TransactionEnvelope, TransactionSignaturePayload,
            TransactionSignaturePayloadTaggedTransaction, WriteXdr,
        };

        let seed = [0x55u8; 32];
        let key = SoftwareSigningKey::new_from_bytes(seed);
        let pk = key.public_key().await.unwrap();
        let unsigned_xdr = minimal_tx_v1_xdr(&pk.0);

        let signed_xdr = sign_classic_transaction(&unsigned_xdr, &key, TESTNET, None)
            .await
            .expect("sign_classic_transaction must succeed with valid inputs");

        let signed_env = TransactionEnvelope::from_xdr_base64(&signed_xdr, Limits::none())
            .expect("signed envelope must decode");
        let TransactionEnvelope::Tx(ref v1) = signed_env else {
            panic!("expected TransactionEnvelope::Tx");
        };
        assert_eq!(
            v1.signatures.len(),
            1,
            "exactly one DecoratedSignature must be attached"
        );

        // Cryptographic verification: reconstruct the SEP-23 payload independently
        // and verify the attached signature against it.
        let network_id = Hash(Sha256::digest(TESTNET.as_bytes()).into());
        let tagged = TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone());
        let payload_xdr = TransactionSignaturePayload {
            network_id,
            tagged_transaction: tagged,
        }
        .to_xdr(Limits::none())
        .expect("TransactionSignaturePayload must encode");
        let signing_hash: [u8; 32] = Sha256::digest(&payload_xdr).into();

        let raw_sig: [u8; 64] = v1.signatures[0]
            .signature
            .as_slice()
            .try_into()
            .expect("DecoratedSignature.signature must be 64 bytes");

        let vk = VerifyingKey::from_bytes(&pk.0).expect("signer pubkey must be valid ed25519");
        let sig = Signature::from_bytes(&raw_sig);
        vk.verify_strict(&signing_hash, &sig)
            .expect("attached DecoratedSignature must verify against the SEP-23 payload hash");
    }

    #[tokio::test]
    async fn sign_classic_transaction_passphrase_override_matches_ok() {
        use stellar_agent_network::signing::SoftwareSigningKey;
        use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};

        let seed = [0x56u8; 32];
        let key = SoftwareSigningKey::new_from_bytes(seed);
        let pk = key.public_key().await.unwrap();
        let unsigned_xdr = minimal_tx_v1_xdr(&pk.0);

        let result = sign_classic_transaction(&unsigned_xdr, &key, TESTNET, Some(TESTNET))
            .await
            .expect("matching passphrase override must succeed");

        let env = TransactionEnvelope::from_xdr_base64(&result, Limits::none()).unwrap();
        let TransactionEnvelope::Tx(v1) = env else {
            panic!("expected Tx envelope");
        };
        assert_eq!(v1.signatures.len(), 1);
    }

    // ── sign_soroban_auth_entry: invalid/not-base64 ───────────────────────────

    #[test]
    fn sign_soroban_auth_entry_invalid_xdr_returns_error() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            use stellar_agent_network::signing::SoftwareSigningKey;
            let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
            let pk = key.public_key().await.unwrap();
            let err = sign_soroban_auth_entry("not-valid-xdr!!!", &key, &pk, TESTNET, None)
                .await
                .unwrap_err();
            assert!(matches!(err, Sep43Error::InvalidXdr { .. }), "got: {err:?}");
            assert_eq!(err.sep43_code(), -3);
        });
    }

    /// A boolean of 2 decodes, but the decoded value encodes to other bytes. The
    /// refusal comes before any key access and repeats no received byte.
    #[tokio::test]
    async fn a_non_canonical_preimage_is_refused_before_the_signer() {
        use stellar_xdr::{ScVal, SorobanAuthorizedFunction};

        let mut preimage = HashIdPreimage::from_xdr_base64(
            minimal_soroban_auth_preimage_xdr(TESTNET),
            Limits::none(),
        )
        .unwrap();
        let HashIdPreimage::SorobanAuthorization(auth) = &mut preimage else {
            panic!("a type 9 preimage");
        };
        let SorobanAuthorizedFunction::ContractFn(call) = &mut auth.invocation.function else {
            panic!("a contract call");
        };
        call.args = vec![ScVal::Bool(true)].try_into().unwrap();
        let mut bytes = preimage.to_xdr(Limits::none()).unwrap();
        // The four-byte count of sub-invocations follows the boolean.
        let boolean_low_byte = bytes.len() - 5;
        let engine = base64::engine::general_purpose::STANDARD;
        let signer = CountingSigner::new([2u8; 32]);
        let pk = stellar_strkey::ed25519::PublicKey(signer.key_bytes());
        sign_soroban_auth_entry(&engine.encode(&bytes), &signer, &pk, TESTNET, None)
            .await
            .expect("the canonical encoding signs");
        let accesses = signer.key_accesses();

        assert_eq!(bytes[boolean_low_byte], 1);
        bytes[boolean_low_byte] = 2;
        let err = sign_soroban_auth_entry(&engine.encode(&bytes), &signer, &pk, TESTNET, None)
            .await
            .unwrap_err();

        assert!(
            matches!(
                &err,
                Sep43Error::InvalidXdr { detail }
                    if detail == "the HashIdPreimage encoding is not canonical"
            ),
            "got: {err:?}"
        );
        assert_eq!(signer.key_accesses(), accesses);
    }

    /// Valid base64 that is not a well-formed `HashIdPreimage` → `InvalidXdr`.
    #[tokio::test]
    async fn sign_soroban_auth_entry_valid_base64_random_bytes_returns_invalid_xdr() {
        use stellar_agent_network::signing::SoftwareSigningKey;

        let key = SoftwareSigningKey::new_from_bytes([2u8; 32]);
        let pk = key.public_key().await.unwrap();
        // 32 random bytes that encode as valid base64 but not valid XDR.
        let garbage_b64 = base64::engine::general_purpose::STANDARD.encode([0xDE_u8; 32]);
        let err = sign_soroban_auth_entry(&garbage_b64, &key, &pk, TESTNET, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Sep43Error::InvalidXdr { .. }),
            "random non-XDR bytes must return InvalidXdr, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -3);
    }

    /// A valid `HashIdPreimage` that is neither Soroban authorization case
    /// (envelope type 9 or 10) returns `MalformedAuthEntry`.
    #[tokio::test]
    async fn sign_soroban_auth_entry_wrong_variant_returns_malformed_auth_entry() {
        use stellar_agent_network::signing::SoftwareSigningKey;
        use stellar_xdr::{
            AccountId, Hash, HashIdPreimage, HashIdPreimageContractId, HashIdPreimageOperationId,
            Limits, PublicKey, SequenceNumber, Uint256, WriteXdr,
        };

        let key = SoftwareSigningKey::new_from_bytes([3u8; 32]);
        let pk = key.public_key().await.unwrap();

        // Build a HashIdPreimage::OpId: a valid case that is not a Soroban
        // authorization preimage.
        let op_id_preimage = HashIdPreimage::OpId(HashIdPreimageOperationId {
            source_account: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([0u8; 32]))),
            seq_num: SequenceNumber(1),
            op_num: 0,
        });
        let wrong_variant_b64 = op_id_preimage
            .to_xdr_base64(Limits::none())
            .expect("OpId preimage must encode");

        let err = sign_soroban_auth_entry(&wrong_variant_b64, &key, &pk, TESTNET, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Sep43Error::MalformedAuthEntry { .. }),
            "an OpId HashIdPreimage must return MalformedAuthEntry, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -3);

        // Also verify with ContractId variant for breadth.
        let contract_id_preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
            network_id: Hash([0u8; 32]),
            contract_id_preimage: stellar_xdr::ContractIdPreimage::Address(
                stellar_xdr::ContractIdPreimageFromAddress {
                    address: stellar_xdr::ScAddress::Contract(stellar_xdr::ContractId(Hash(
                        [0u8; 32],
                    ))),
                    salt: Uint256([0u8; 32]),
                },
            ),
        });
        let contract_id_b64 = contract_id_preimage
            .to_xdr_base64(Limits::none())
            .expect("ContractId preimage must encode");
        let err2 = sign_soroban_auth_entry(&contract_id_b64, &key, &pk, TESTNET, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err2, Sep43Error::MalformedAuthEntry { .. }),
            "ContractId HashIdPreimage must return MalformedAuthEntry, got: {err2:?}"
        );
        assert_eq!(err2.sep43_code(), -3);
    }

    /// A `SorobanAuthorization` preimage whose `network_id` does not match the
    /// active passphrase → `InvalidNetworkPassphrase`.
    #[tokio::test]
    async fn sign_soroban_auth_entry_wrong_network_id_returns_invalid_network_passphrase() {
        use stellar_agent_network::signing::SoftwareSigningKey;
        use stellar_xdr::{
            ContractId, Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, Limits,
            ScAddress, SorobanAuthorizedFunction, SorobanAuthorizedInvocation, WriteXdr,
        };

        let key = SoftwareSigningKey::new_from_bytes([4u8; 32]);
        let pk = key.public_key().await.unwrap();
        let wrong_passphrase = "wrong passphrase";
        let active_passphrase = TESTNET;

        // Build a SorobanAuthorization preimage with network_id = SHA256("wrong passphrase").
        let wrong_network_id = Hash(Sha256::digest(wrong_passphrase.as_bytes()).into());
        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: wrong_network_id,
            nonce: 1,
            signature_expiration_ledger: 100,
            invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(stellar_xdr::InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([0xBBu8; 32]))),
                    function_name: "fn".try_into().expect("short fn name"),
                    args: vec![].try_into().expect("empty args"),
                }),
                sub_invocations: vec![].try_into().expect("empty sub-invocations"),
            },
        });
        let preimage_b64 = preimage
            .to_xdr_base64(Limits::none())
            .expect("preimage must encode");

        let err = sign_soroban_auth_entry(&preimage_b64, &key, &pk, active_passphrase, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Sep43Error::InvalidNetworkPassphrase { .. }),
            "wrong network_id must return InvalidNetworkPassphrase, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -3);
    }

    #[tokio::test]
    async fn sign_soroban_auth_entry_passphrase_mismatch_returns_error() {
        use stellar_agent_network::signing::SoftwareSigningKey;

        let key = SoftwareSigningKey::new_from_bytes([0x40u8; 32]);
        let pk = key.public_key().await.unwrap();
        let err = sign_soroban_auth_entry(
            "AAAA",
            &key,
            &pk,
            TESTNET,
            Some("Public Global Stellar Network ; September 2015"),
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, Sep43Error::InvalidNetworkPassphrase { .. }),
            "got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -3);
    }

    /// SUCCESS: build a valid preimage, sign it, base64-decode the returned
    /// signature to `[u8; 64]`, and independently verify it with ed25519-dalek
    /// over `SHA256(preimage_bytes)`.  The oracle does NOT call the production
    /// function to compute the expected digest.
    #[tokio::test]
    async fn sign_soroban_auth_entry_success_signature_verifies() {
        use ed25519_dalek::{Signature, VerifyingKey};
        use stellar_agent_network::signing::SoftwareSigningKey;

        let seed = [0x50u8; 32];
        let key = SoftwareSigningKey::new_from_bytes(seed);
        let pk = key.public_key().await.unwrap();

        let preimage_b64 = minimal_soroban_auth_preimage_xdr(TESTNET);

        let sig_b64 = sign_soroban_auth_entry(&preimage_b64, &key, &pk, TESTNET, None)
            .await
            .expect("sign_soroban_auth_entry must succeed with a valid preimage");

        // Decode the returned base64 signature → exactly 64 bytes.
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&sig_b64)
            .expect("returned signature must be valid base64");
        assert_eq!(
            sig_bytes.len(),
            64,
            "signature must be 64 bytes, got {}",
            sig_bytes.len()
        );
        let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();

        // Independent oracle: decode the preimage bytes and compute SHA256(preimage_bytes).
        // This does NOT reuse the production function's internal computation.
        let preimage_bytes = base64::engine::general_purpose::STANDARD
            .decode(&preimage_b64)
            .expect("preimage must be valid base64");
        let digest: [u8; 32] = Sha256::digest(&preimage_bytes).into();

        let vk = VerifyingKey::from_bytes(&pk.0).expect("signer pubkey must be valid ed25519");
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&digest, &sig)
            .expect("signature must verify against SHA256(preimage_bytes)");
    }

    // ── sign_soroban_auth_entry: envelope type 10 (CAP-71) ────────────────────

    /// A type 10 preimage bound to the signing key's account signs, and the
    /// signature verifies over `SHA256(preimage_bytes)`.
    #[tokio::test]
    async fn sign_soroban_auth_entry_case_10_bound_to_signer_signs() {
        use ed25519_dalek::VerifyingKey;

        let signer = CountingSigner::new([0x70u8; 32]);
        let pk = signer.public_key().await.unwrap();
        let preimage_b64 = minimal_soroban_auth_v2_preimage_xdr(TESTNET, account_address(&pk));

        let sig_b64 = sign_soroban_auth_entry(&preimage_b64, &signer, &pk, TESTNET, None)
            .await
            .expect("a type 10 preimage bound to the signing key must sign");

        let vk = VerifyingKey::from_bytes(&pk.0).expect("signer pubkey must be valid ed25519");
        vk.verify_strict(&preimage_hash(&preimage_b64), &decode_signature(&sig_b64))
            .expect("signature must verify against SHA256(preimage_bytes)");
        assert_eq!(
            signer.sign_calls(),
            1,
            "exactly one signature must be requested"
        );
    }

    /// The type 9 and type 10 preimages of the same entry fields hash to
    /// different payloads, and a signature over one does not verify against the
    /// other. This demonstrates the domain separation between the two
    /// credential versions.
    #[tokio::test]
    async fn sign_soroban_auth_entry_case_9_and_case_10_signatures_do_not_cross_verify() {
        use ed25519_dalek::VerifyingKey;
        use stellar_agent_network::signing::SoftwareSigningKey;

        let key = SoftwareSigningKey::new_from_bytes([0x71u8; 32]);
        let pk = key.public_key().await.unwrap();
        let v1_b64 = minimal_soroban_auth_preimage_xdr(TESTNET);
        let v2_b64 = minimal_soroban_auth_v2_preimage_xdr(TESTNET, account_address(&pk));
        let (v1_hash, v2_hash) = (preimage_hash(&v1_b64), preimage_hash(&v2_b64));
        assert_ne!(v1_hash, v2_hash, "the two preimage hashes must differ");

        let v1_sig = decode_signature(
            &sign_soroban_auth_entry(&v1_b64, &key, &pk, TESTNET, None)
                .await
                .expect("type 9 preimage must sign"),
        );
        let v2_sig = decode_signature(
            &sign_soroban_auth_entry(&v2_b64, &key, &pk, TESTNET, None)
                .await
                .expect("type 10 preimage must sign"),
        );

        let vk = VerifyingKey::from_bytes(&pk.0).expect("signer pubkey must be valid ed25519");
        vk.verify_strict(&v1_hash, &v1_sig)
            .expect("type 9 signature must verify against the type 9 hash");
        vk.verify_strict(&v2_hash, &v2_sig)
            .expect("type 10 signature must verify against the type 10 hash");
        assert!(
            vk.verify_strict(&v1_hash, &v2_sig).is_err(),
            "a type 10 signature must not verify against the type 9 hash"
        );
        assert!(
            vk.verify_strict(&v2_hash, &v1_sig).is_err(),
            "a type 9 signature must not verify against the type 10 hash"
        );
    }

    /// Asserts a type 10 preimage bound to `address` is refused with
    /// `InvalidAddress` before any signature is requested, and that the detail
    /// names the signing key in redacted form only.
    async fn assert_case_10_address_refused(address: ScAddress, seed: [u8; 32]) {
        let signer = CountingSigner::new(seed);
        let pk = signer.public_key().await.unwrap();
        let preimage_b64 = minimal_soroban_auth_v2_preimage_xdr(TESTNET, address);

        let err = sign_soroban_auth_entry(&preimage_b64, &signer, &pk, TESTNET, None)
            .await
            .unwrap_err();

        let Sep43Error::InvalidAddress {
            ref detail,
            expected_type,
        } = err
        else {
            panic!("a type 10 preimage bound to another address must refuse, got: {err:?}");
        };
        let signer_g = pk.to_string();
        let signer_g = signer_g.as_str();
        assert!(
            detail.contains(&format!("{}...{}", &signer_g[..5], &signer_g[51..])),
            "detail must name the redacted signing key: {detail}"
        );
        assert!(
            !detail.contains(signer_g),
            "detail must not print the full address: {detail}"
        );
        assert_eq!(expected_type, "G-strkey matching the signing key");
        assert_eq!(err.sep43_code(), -3);
        assert_eq!(err.wire_code(), "sep43.invalid_address");
        assert_eq!(
            signer.sign_calls(),
            0,
            "a refused preimage must not be signed"
        );
    }

    #[tokio::test]
    async fn sign_soroban_auth_entry_case_10_bound_to_another_account_refuses() {
        let other = stellar_strkey::ed25519::PublicKey([0x99u8; 32]);
        assert_case_10_address_refused(account_address(&other), [0x72u8; 32]).await;
    }

    #[tokio::test]
    async fn sign_soroban_auth_entry_case_10_bound_to_a_contract_refuses() {
        let contract =
            ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash([0x73u8; 32])));
        assert_case_10_address_refused(contract, [0x73u8; 32]).await;
    }

    /// A muxed account wrapping the signing key's own ed25519 key is a
    /// different `ScAddress`; the signature would be bound to the muxed
    /// address, so it is refused.
    #[tokio::test]
    async fn sign_soroban_auth_entry_case_10_bound_to_muxed_own_key_refuses() {
        use stellar_agent_network::signing::SoftwareSigningKey;

        let seed = [0x74u8; 32];
        let pk = SoftwareSigningKey::new_from_bytes(seed)
            .public_key()
            .await
            .unwrap();
        let muxed = ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
            id: 7,
            ed25519: Uint256(pk.0),
        });
        assert_case_10_address_refused(muxed, seed).await;
    }

    /// A type 10 preimage with a foreign `network_id` refuses with
    /// `InvalidNetworkPassphrase`, whether it is bound to the signing key or to
    /// another account: the network check runs before the address check.
    #[tokio::test]
    async fn sign_soroban_auth_entry_case_10_wrong_network_id_refuses() {
        let signer = CountingSigner::new([0x75u8; 32]);
        let pk = signer.public_key().await.unwrap();
        let other = stellar_strkey::ed25519::PublicKey([0x99u8; 32]);

        for address in [account_address(&pk), account_address(&other)] {
            let preimage_b64 = minimal_soroban_auth_v2_preimage_xdr("wrong passphrase", address);
            let err = sign_soroban_auth_entry(&preimage_b64, &signer, &pk, TESTNET, None)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Sep43Error::InvalidNetworkPassphrase { .. }),
                "wrong network_id must return InvalidNetworkPassphrase, got: {err:?}"
            );
            assert_eq!(err.sep43_code(), -3);
        }
        assert_eq!(
            signer.sign_calls(),
            0,
            "a refused preimage must not be signed"
        );
    }

    /// The validator returns the invocation of a type 9 preimage and of a
    /// type 10 preimage bound to the key, and refuses every other input with
    /// the code signing gives it.
    #[test]
    fn validate_soroban_auth_entry_runs_the_signing_checks() {
        use stellar_xdr::{
            Hash, HashIdPreimageOperationId, Limits, SequenceNumber, SorobanAuthorizedInvocation,
            WriteXdr,
        };
        const MAINNET: &str = "Public Global Stellar Network ; September 2015";
        let key = stellar_strkey::ed25519::PublicKey([0x76u8; 32]);
        let validate = |xdr: &str, network: &str, passphrase: Option<&str>| {
            validate_soroban_auth_entry(xdr, &key, network, passphrase)
        };
        let code = |xdr: &str| validate(xdr, TESTNET, None).unwrap_err().wire_code();
        assert_eq!(
            validate(&minimal_soroban_auth_preimage_xdr(TESTNET), TESTNET, None).unwrap(),
            minimal_invocation()
        );
        let bound = minimal_soroban_auth_v2_preimage_xdr(TESTNET, account_address(&key));
        assert_eq!(
            validate(&bound, TESTNET, None).unwrap(),
            minimal_invocation()
        );
        let other = stellar_strkey::ed25519::PublicKey([0x99u8; 32]);
        for address in [
            account_address(&other),
            ScAddress::Contract(stellar_xdr::ContractId(Hash(key.0))),
            ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                id: 7,
                ed25519: Uint256(key.0),
            }),
        ] {
            let xdr = minimal_soroban_auth_v2_preimage_xdr(TESTNET, address);
            assert_eq!(code(&xdr), "sep43.invalid_address");
        }
        assert_eq!(code("not base64!"), "sep43.invalid_xdr");
        assert_eq!(code("AAAAAQAA"), "sep43.invalid_xdr");
        let operation_id = HashIdPreimage::OpId(HashIdPreimageOperationId {
            source_account: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key.0))),
            seq_num: SequenceNumber(1),
            op_num: 0,
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        assert_eq!(code(&operation_id), "sep43.malformed_auth_entry");
        let foreign = minimal_soroban_auth_preimage_xdr("wrong passphrase");
        assert_eq!(code(&foreign), "sep43.invalid_network_passphrase");
        let testnet = minimal_soroban_auth_preimage_xdr(TESTNET);
        let mismatch = validate(&testnet, TESTNET, Some(MAINNET)).unwrap_err();
        assert_eq!(mismatch.wire_code(), "sep43.invalid_network_passphrase");
        let mainnet = minimal_soroban_auth_preimage_xdr(MAINNET);
        let refused = validate(&mainnet, MAINNET, None).unwrap_err();
        assert_eq!(refused.wire_code(), "sep43.mainnet_signing_forbidden");
        let mut deep = minimal_invocation();
        for _ in 0..600 {
            deep = SorobanAuthorizedInvocation {
                function: minimal_invocation().function,
                sub_invocations: vec![deep].try_into().unwrap(),
            };
        }
        let deep =
            HashIdPreimage::SorobanAuthorization(stellar_xdr::HashIdPreimageSorobanAuthorization {
                network_id: Hash(Sha256::digest(TESTNET.as_bytes()).into()),
                nonce: 1,
                signature_expiration_ledger: 1,
                invocation: deep,
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
        assert_eq!(code(&deep), "sep43.invalid_xdr");
    }

    // ── sign_message_bytes ────────────────────────────────────────────────────

    #[test]
    fn sign_message_bytes_empty_returns_invalid_message() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            use stellar_agent_network::signing::SoftwareSigningKey;
            let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
            let err = sign_message_bytes(&[], &key, TESTNET).await.unwrap_err();
            assert!(matches!(err, Sep43Error::InvalidMessage { .. }));
            assert_eq!(err.sep43_code(), -3);
        });
    }

    /// SUCCESS: base64-decode the returned signature to `[u8; 64]`, then
    /// independently verify it (hardcoded prefix literal as oracle) and via
    /// the sep53 interop oracle.
    #[tokio::test]
    async fn sign_message_bytes_signature_verifies_with_dalek() {
        use ed25519_dalek::{Signature, VerifyingKey};
        use stellar_agent_network::signing::SoftwareSigningKey;

        let key = SoftwareSigningKey::new_from_bytes([0x53u8; 32]);
        let pk = key.public_key().await.unwrap();
        let message = b"Hello, World!";

        let (b64_sig, addr) = sign_message_bytes(message, &key, TESTNET)
            .await
            .expect("sign_message_bytes must succeed with non-empty message");

        // The returned signer address must match the signer's public key.
        let expected_addr = stellar_strkey::ed25519::PublicKey(pk.0)
            .to_string()
            .to_string();
        assert_eq!(addr, expected_addr, "addr must match signer public key");

        // Base64-decode the signature; it must be exactly 64 bytes.
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&b64_sig)
            .expect("returned signature must be valid base64");
        assert_eq!(sig_bytes.len(), 64, "signature must be 64 bytes");
        let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();

        // Independent oracle: hardcoded prefix literal (NOT sep53::PREFIX constant)
        // so this test does not tautologically pass if the constant were wrong.
        let mut h = Sha256::new();
        h.update(b"Stellar Signed Message:\n");
        h.update(message);
        let digest: [u8; 32] = h.finalize().into();

        let vk = VerifyingKey::from_bytes(&pk.0).expect("signer pubkey must be valid ed25519");
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&digest, &sig)
            .expect("signature must verify against the SEP-53 prefixed digest");

        // Interop oracle: the signature must also verify via the independent sep53 verifier.
        stellar_agent_sep53::verify_message(
            message,
            &sig_arr,
            &stellar_strkey::ed25519::PublicKey(pk.0),
        )
        .expect("signature must pass the sep53 independent verifier");
    }

    #[tokio::test]
    async fn sign_message_bytes_oversized_returns_invalid_message() {
        use stellar_agent_network::signing::SoftwareSigningKey;

        let key = SoftwareSigningKey::new_from_bytes([0x61u8; 32]);
        let oversized = vec![0u8; stellar_agent_sep53::MAX_MESSAGE_BYTES + 1];
        let err = sign_message_bytes(&oversized, &key, TESTNET)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Sep43Error::InvalidMessage { .. }),
            "oversized message must return InvalidMessage, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -3);
    }

    // ── wallet_error_to_sep43 arm coverage ───────────────────────────────────

    #[test]
    fn wallet_error_to_sep43_hardware_refused_maps_to_user_rejected() {
        use stellar_agent_core::error::{AuthError, WalletError};

        let err = wallet_error_to_sep43(WalletError::Auth(AuthError::HardwareUserRefused));
        assert!(
            matches!(err, Sep43Error::UserRejected { .. }),
            "HardwareUserRefused must map to UserRejected, got: {err:?}"
        );
        let Sep43Error::UserRejected { ref reason } = err else {
            panic!("expected UserRejected");
        };
        assert!(
            reason.contains("hardware") || reason.contains("declined"),
            "reason must mention hardware or declined: {reason}"
        );
        assert_eq!(err.sep43_code(), -4);
    }

    #[test]
    fn wallet_error_to_sep43_other_auth_maps_to_signer_unavailable() {
        use stellar_agent_core::error::{AuthError, WalletError};

        let err = wallet_error_to_sep43(WalletError::Auth(AuthError::KeyringLocked));
        assert!(
            matches!(
                &err,
                Sep43Error::SignerUnavailable { detail }
                    if detail.contains(&AuthError::KeyringLocked.to_string())
            ),
            "got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -1);
    }

    #[test]
    fn wallet_error_to_sep43_wallet_state_maps_to_signer_unavailable() {
        use stellar_agent_core::error::{WalletError, WalletStateError};

        let err =
            wallet_error_to_sep43(WalletError::WalletState(WalletStateError::HardwareNotFound));
        assert!(
            matches!(err, Sep43Error::SignerUnavailable { .. }),
            "WalletState error must map to SignerUnavailable, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -1);
    }

    #[test]
    fn wallet_error_to_sep43_protocol_maps_to_invalid_xdr() {
        use stellar_agent_core::error::{ProtocolError, WalletError};

        let err = wallet_error_to_sep43(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: "xdr decode failed".to_owned(),
        }));
        assert!(
            matches!(err, Sep43Error::InvalidXdr { .. }),
            "Protocol error must map to InvalidXdr, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -3);
    }

    #[test]
    fn wallet_error_to_sep43_other_maps_to_signer_unavailable() {
        use stellar_agent_core::error::{NetworkError, WalletError};

        let err = wallet_error_to_sep43(WalletError::Network(
            NetworkError::FriendbotMainnetForbidden,
        ));
        assert!(
            matches!(err, Sep43Error::SignerUnavailable { .. }),
            "catch-all WalletError must map to SignerUnavailable, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -1);
    }

    // ── Depth-bomb regression ─────────────────────────────────────────────────

    /// A `HashIdPreimage::SorobanAuthorization` with a 600-deep
    /// `sub_invocations` chain is rejected by `sign_soroban_auth_entry` with
    /// `InvalidXdr` and does NOT exhaust the stack.
    ///
    /// The depth (600) exceeds `XDR_DECODE_MAX_DEPTH` (500). The bounded
    /// decoder in `sign_soroban_auth_entry` returns an error before the signer
    /// is reached.
    ///
    /// The fixture is encoded with `Limits::none()` (write-side; writing 600
    /// levels fits the test stack). Only the bounded production path decodes it.
    #[tokio::test]
    async fn sign_soroban_auth_entry_deep_sub_invocations_rejected() {
        use stellar_agent_network::signing::SoftwareSigningKey;
        use stellar_xdr::{
            ContractId, Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, Limits,
            ScAddress, SorobanAuthorizedFunction, SorobanAuthorizedInvocation, VecM, WriteXdr,
        };

        let leaf_fn = SorobanAuthorizedFunction::ContractFn(stellar_xdr::InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0xABu8; 32]))),
            function_name: "h".try_into().expect("short name"),
            args: VecM::default(),
        });

        // Build a 600-deep chain iteratively (innermost first, wrap outward).
        let mut inner = SorobanAuthorizedInvocation {
            function: leaf_fn.clone(),
            sub_invocations: VecM::default(),
        };
        for _ in 0..599 {
            inner = SorobanAuthorizedInvocation {
                function: leaf_fn.clone(),
                sub_invocations: vec![inner].try_into().expect("single-element VecM"),
            };
        }

        // Build a SorobanAuthorization preimage using the deep invocation.
        let network_id = Hash(Sha256::digest(TESTNET.as_bytes()).into());
        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id,
            nonce: 0x9999_8888,
            signature_expiration_ledger: 5000,
            invocation: inner,
        });

        // ENCODE with Limits::none() (write side); does not invoke the bounded
        // read path. Writing 600 levels of nesting fits the test stack.
        let deep_b64 = preimage
            .to_xdr_base64(Limits::none())
            .expect("encoding a deep structure must succeed");

        let key = SoftwareSigningKey::new_from_bytes([0xBBu8; 32]);
        let pk = key.public_key().await.unwrap();
        let result = sign_soroban_auth_entry(&deep_b64, &key, &pk, TESTNET, None).await;

        assert!(
            result.is_err(),
            "a 600-deep SorobanAuthorizedInvocation chain must be rejected"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(err, Sep43Error::InvalidXdr { .. }),
            "expected InvalidXdr from depth-exceeded decode, got: {err:?}"
        );
        assert_eq!(
            err.sep43_code(),
            -3,
            "depth-exceeded decode must map to SEP-43 error code -3 (client-invalid)"
        );
    }

    // ── Mainnet refusals ──────────────────────────────────────────────────────

    const MAINNET: &str = "Public Global Stellar Network ; September 2015";

    /// The classic primitive reports the SEP-43 mainnet refusal, before any
    /// key access.
    #[tokio::test]
    async fn sign_classic_transaction_refuses_mainnet_before_any_key_access() {
        let signer = CountingSigner::new([0x41u8; 32]);
        let source =
            stellar_agent_network::signing::SoftwareSigningKey::new_from_bytes([0x41u8; 32])
                .public_key()
                .await
                .unwrap();
        let err = sign_classic_transaction(&minimal_tx_v1_xdr(&source.0), &signer, MAINNET, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Sep43Error::MainnetSigningForbidden { .. }),
            "got: {err:?}"
        );
        assert_eq!(err.wire_code(), "sep43.mainnet_signing_forbidden");
        assert_eq!(signer.key_accesses(), 0);
    }

    /// A mainnet preimage whose every other check passes is refused with
    /// no signature.
    #[tokio::test]
    async fn sign_soroban_auth_entry_refuses_a_mainnet_preimage() {
        let signer = CountingSigner::new([0x42u8; 32]);
        let pk = stellar_agent_network::signing::SoftwareSigningKey::new_from_bytes([0x42u8; 32])
            .public_key()
            .await
            .unwrap();
        let preimage = minimal_soroban_auth_v2_preimage_xdr(MAINNET, account_address(&pk));

        let err = sign_soroban_auth_entry(&preimage, &signer, &pk, MAINNET, None)
            .await
            .unwrap_err();

        assert!(
            matches!(err, Sep43Error::MainnetSigningForbidden { .. }),
            "got: {err:?}"
        );
        assert_eq!(signer.sign_calls(), 0, "no signature on mainnet");
        assert_eq!(signer.key_accesses(), 0, "no key access on mainnet");
    }

    /// The same preimage on testnet signs once, so the refusal above is the
    /// network's.
    #[tokio::test]
    async fn sign_soroban_auth_entry_signs_the_same_preimage_on_testnet() {
        let signer = CountingSigner::new([0x42u8; 32]);
        let pk = stellar_agent_network::signing::SoftwareSigningKey::new_from_bytes([0x42u8; 32])
            .public_key()
            .await
            .unwrap();
        let preimage = minimal_soroban_auth_v2_preimage_xdr(TESTNET, account_address(&pk));

        sign_soroban_auth_entry(&preimage, &signer, &pk, TESTNET, None)
            .await
            .expect("testnet signs");

        assert_eq!(signer.sign_calls(), 1);
    }

    /// Message signing refuses mainnet before the signer is asked for its key
    /// or a signature.
    #[tokio::test]
    async fn sign_message_bytes_refuses_mainnet_before_any_key_access() {
        let signer = CountingSigner::new([0x43u8; 32]);
        let err = sign_message_bytes(b"hello", &signer, MAINNET)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Sep43Error::MainnetSigningForbidden { .. }),
            "got: {err:?}"
        );
        assert_eq!(signer.key_accesses(), 0);
    }

    /// The same message on testnet signs, so the refusal above is the
    /// network's.
    #[tokio::test]
    async fn sign_message_bytes_signs_on_testnet() {
        let signer = CountingSigner::new([0x43u8; 32]);
        sign_message_bytes(b"hello", &signer, TESTNET)
            .await
            .expect("testnet signs");
        assert_eq!(signer.sign_calls(), 1);
    }

    /// The two network mainnet refusals map to their SEP-43 counterparts.
    #[test]
    fn the_network_mainnet_refusals_map_to_their_sep43_variants() {
        use stellar_agent_core::error::NetworkError;

        let forbidden =
            wallet_error_to_sep43(WalletError::Network(NetworkError::MainnetWriteForbidden));
        assert!(
            matches!(&forbidden, Sep43Error::MainnetSigningForbidden { detail }
                if detail == MAINNET_SIGNING_REFUSAL_DETAIL),
            "got: {forbidden:?}"
        );
        let refused = wallet_error_to_sep43(WalletError::Network(
            NetworkError::ProtectedAuthorizationRefused,
        ));
        assert!(
            matches!(refused, Sep43Error::ProtectedAuthorizationRefused),
            "got: {refused:?}"
        );
    }

    async fn testnet_soroban_fixture(
        name: &str,
    ) -> stellar_agent_network::signing::test_support::TestnetSorobanFixture {
        use stellar_agent_network::signing::test_support::{
            TestnetSorobanFixture, native_testnet_sac,
        };
        TestnetSorobanFixture::new(
            name,
            CheckedConsumer::X402Create,
            false,
            native_testnet_sac(),
            -7,
        )
        .await
    }

    /// Checked Testnet type 9 and type 10 preimages sign, verify, and keep the
    /// authorization id in both builds.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn sign_soroban_auth_entry_authorized_signs_checked_testnet_v1_and_v2() {
        use ed25519_dalek::VerifyingKey;
        use stellar_agent_network::signing::test_support::TESTNET_SIGNER_SEED;
        use stellar_agent_soroban_auth::AuthCredentialsVersion;
        use stellar_xdr::{Limits, WriteXdr};

        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            let fixture = testnet_soroban_fixture(&format!("sep43-checked-sign-{version:?}")).await;
            let auth = fixture.resolve_intent().await;
            let expected_id = auth.id();
            let encoded = fixture
                .preimage(version)
                .to_xdr_base64(Limits::none())
                .unwrap();
            let signer = CountingSigner::new(TESTNET_SIGNER_SEED);
            let expected_signer = stellar_strkey::ed25519::PublicKey(signer.key_bytes());
            let (sig_b64, signed) = sign_soroban_auth_entry_authorized(
                &encoded,
                &signer,
                &expected_signer,
                TESTNET,
                None,
                CheckedConsumer::X402Create,
                auth,
            )
            .await
            .unwrap();
            let vk = VerifyingKey::from_bytes(&expected_signer.0).unwrap();
            vk.verify_strict(&preimage_hash(&encoded), &decode_signature(&sig_b64))
                .unwrap();
            assert_eq!(signed.id(), expected_id);
            assert_eq!(signer.public_key_calls(), 1);
            assert_eq!(signer.sign_calls(), 1);
        }
    }

    /// Binding mismatches on checked Testnet refuse with zero key accesses and
    /// their exact wire code.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn sign_soroban_auth_entry_authorized_refuses_mismatched_bindings_before_key_access() {
        use stellar_agent_network::signing::test_support::TESTNET_SIGNER_SEED;
        use stellar_agent_soroban_auth::AuthCredentialsVersion;
        use stellar_xdr::{Hash, Limits, WriteXdr};

        let bound_key = CountingSigner::new(TESTNET_SIGNER_SEED).key_bytes();
        let expected_signer = stellar_strkey::ed25519::PublicKey(bound_key);
        let other_signer = stellar_strkey::ed25519::PublicKey([0x77; 32]);

        let cases: [(&str, &str); 6] = [
            ("type10-address", "sep43.invalid_address"),
            ("nonce", "sep43.protected_authorization_refused"),
            ("expiration", "sep43.protected_authorization_refused"),
            ("expected-signer", "sep43.protected_authorization_refused"),
            ("foreign-network", "sep43.protected_authorization_refused"),
            ("passphrase-override", "sep43.invalid_network_passphrase"),
        ];

        for (case, expected_code) in cases {
            let fixture = testnet_soroban_fixture(&format!("sep43-checked-refuse-{case}")).await;
            let auth = fixture.resolve_intent().await;
            let (encoded, signer_key, passphrase) = match case {
                "type10-address" => {
                    let mut pre = fixture.preimage(AuthCredentialsVersion::V2);
                    let HashIdPreimage::SorobanAuthorizationWithAddress(ref mut v2) = pre else {
                        panic!("type 10 preimage");
                    };
                    v2.address = account_address(&other_signer);
                    (
                        pre.to_xdr_base64(Limits::none()).unwrap(),
                        &expected_signer,
                        TESTNET,
                    )
                }
                "nonce" => {
                    let mut pre = fixture.preimage(AuthCredentialsVersion::V1);
                    let HashIdPreimage::SorobanAuthorization(ref mut v1) = pre else {
                        panic!("type 9 preimage");
                    };
                    v1.nonce += 1;
                    (
                        pre.to_xdr_base64(Limits::none()).unwrap(),
                        &expected_signer,
                        TESTNET,
                    )
                }
                "expiration" => {
                    let mut pre = fixture.preimage(AuthCredentialsVersion::V1);
                    let HashIdPreimage::SorobanAuthorization(ref mut v1) = pre else {
                        panic!("type 9 preimage");
                    };
                    v1.signature_expiration_ledger += 1;
                    (
                        pre.to_xdr_base64(Limits::none()).unwrap(),
                        &expected_signer,
                        TESTNET,
                    )
                }
                "expected-signer" => (
                    fixture
                        .preimage(AuthCredentialsVersion::V1)
                        .to_xdr_base64(Limits::none())
                        .unwrap(),
                    &other_signer,
                    TESTNET,
                ),
                "foreign-network" => {
                    let mut pre = fixture.preimage(AuthCredentialsVersion::V1);
                    let HashIdPreimage::SorobanAuthorization(ref mut v1) = pre else {
                        panic!("type 9 preimage");
                    };
                    v1.network_id = Hash(mainnet_network_id());
                    (
                        pre.to_xdr_base64(Limits::none()).unwrap(),
                        &expected_signer,
                        MAINNET,
                    )
                }
                "passphrase-override" => (
                    fixture
                        .preimage(AuthCredentialsVersion::V1)
                        .to_xdr_base64(Limits::none())
                        .unwrap(),
                    &expected_signer,
                    TESTNET,
                ),
                _ => unreachable!(),
            };
            let passphrase_override = (case == "passphrase-override").then_some(MAINNET);
            let signer = CountingSigner::new(TESTNET_SIGNER_SEED);
            let err = sign_soroban_auth_entry_authorized(
                &encoded,
                &signer,
                signer_key,
                passphrase,
                passphrase_override,
                CheckedConsumer::X402Create,
                auth,
            )
            .await
            .unwrap_err();
            assert_eq!(signer.key_accesses(), 0, "{case}: zero key accesses");
            assert_eq!(err.wire_code(), expected_code, "{case}: wire code");
        }
    }

    /// `_admitted` accepts a muxed contract through decoding so the authorization
    /// check refuses it rather than `sep43.invalid_xdr`.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn sign_soroban_auth_entry_authorized_admitted_passes_muxed_to_authorization() {
        use stellar_agent_network::signing::test_support::TESTNET_SIGNER_SEED;
        use stellar_agent_soroban_auth::AuthCredentialsVersion;

        let admission = muxed_contract_admission_at_30().await;
        let fixture = testnet_soroban_fixture("sep43-checked-admitted").await;
        let auth = fixture.resolve_intent().await;
        let encoded = with_muxed_contract_arg(fixture.preimage(AuthCredentialsVersion::V1));
        let signer = CountingSigner::new(TESTNET_SIGNER_SEED);
        let expected_signer = stellar_strkey::ed25519::PublicKey(signer.key_bytes());
        let err = sign_soroban_auth_entry_authorized_admitted(
            &encoded,
            &signer,
            &expected_signer,
            TESTNET,
            None,
            CheckedConsumer::X402Create,
            auth,
            &admission,
        )
        .await
        .unwrap_err();
        assert_eq!(signer.key_accesses(), 0);
        assert_eq!(err.wire_code(), "sep43.protected_authorization_refused");
    }
}
