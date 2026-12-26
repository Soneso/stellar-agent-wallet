//! Nonce minting and verification.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use keyring_core::Entry as KeyringEntry;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use stellar_agent_core::error::{AuthError, KeyringMissingCause, ValidationError, WalletError};
use stellar_agent_core::profile::owner_key::{self, OwnerKeyContext};
use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile};
use stellar_agent_network::keyring::{KeyringOperation, classify_keyring_operation_error};

use crate::{ReplayWindow, error::NonceError};

/// The profile field named by the nonce loader's coordinate and owner-key checks.
pub const NONCE_KEY_FIELD: &str = "mcp_nonce_key_alias";

/// Salt length in bytes.
const SALT_LEN: usize = 16;

/// Boot-nonce length in bytes.
const BOOT_NONCE_LEN: usize = 16;

/// Nonce key length in bytes, the output length of SHA-256. RFC 2104
/// discourages a shorter HMAC key.
const HMAC_KEY_LEN: usize = 32;

const TAG_LEN: usize = 32;

type HmacSha256 = Hmac<Sha256>;

/// The set of tools a nonce can be minted for.
///
/// The MCP server implements it over its tool registry, so this crate does not
/// depend on the MCP framework.
pub trait ToolCatalogue {
    /// Returns `true` when `tool_name` is a registered tool.
    ///
    /// An implementation must not panic, because [`NonceMint::mint`] calls it
    /// directly.
    fn is_registered(&self, tool_name: &str) -> bool;
}

/// The arguments of [`NonceMint::verify`].
pub struct NonceVerifyRequest<'a> {
    /// The window that is checked and then records the nonce.
    pub replay_window: &'a mut ReplayWindow,
    /// The nonce the client presents.
    pub nonce: &'a Nonce,
    /// The bytes the nonce was minted for.
    pub envelope_xdr: &'a [u8],
    /// The expiry the nonce was minted with, in Unix milliseconds.
    pub expiry_unix_ms: u64,
    /// The tool that commits, not a name the client supplies.
    pub tool_name: &'a str,
    /// The CAIP-2 chain of the request.
    pub chain_id: &'a str,
    /// The current time in Unix milliseconds.
    pub now_unix_ms: u64,
}

/// The arguments of [`NonceMint::verify_hmac_only`]: those of
/// [`NonceVerifyRequest`] without the replay window.
#[derive(Clone, Copy)]
pub struct NonceVerifyHmacOnlyRequest<'a> {
    /// The nonce the client presents.
    pub nonce: &'a Nonce,
    /// The bytes the nonce was minted for.
    pub envelope_xdr: &'a [u8],
    /// The expiry the nonce was minted with, in Unix milliseconds.
    pub expiry_unix_ms: u64,
    /// The tool that commits, not a name the client supplies.
    pub tool_name: &'a str,
    /// The CAIP-2 chain of the request.
    pub chain_id: &'a str,
    /// The current time in Unix milliseconds.
    pub now_unix_ms: u64,
}

/// Length of a [`Nonce`] in bytes.
pub const NONCE_LEN: usize = 48;

/// A single-use nonce: a 16-byte random salt, then a 32-byte HMAC-SHA256 tag.
///
/// The salt makes two nonces for the same request differ. The tag covers it,
/// so a change to any of the 48 bytes fails verification.
///
/// Clients receive URL-safe base64 without padding, 64 characters.
///
/// The type has no `PartialEq` or `Hash`: comparing tags with `==` would leak
/// through timing how many bytes match.
#[derive(Clone)]
pub struct Nonce {
    inner: [u8; NONCE_LEN],
}

impl Nonce {
    /// Returns the 16-byte random salt portion of this nonce.
    ///
    /// The salt is an input of the HMAC tag and, together with the tag, forms
    /// the 48-byte key of the [`ReplayWindow`].
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// **Test-helpers gate:** only available when the `test-helpers` Cargo
    /// feature is enabled (or in `#[cfg(test)]` contexts).  Do not use in
    /// production code.
    #[cfg(any(test, feature = "test-helpers"))]
    #[doc(hidden)]
    #[must_use]
    pub fn salt(&self) -> [u8; SALT_LEN] {
        let mut s = [0u8; SALT_LEN];
        s.copy_from_slice(&self.inner[..SALT_LEN]);
        s
    }

    /// Returns the 32-byte HMAC-SHA256 tag portion of this nonce.
    ///
    /// **Do not log this value.** The HMAC tag is derived from the nonce key;
    /// while it does not directly reveal the key, logging it creates an oracle
    /// for offline pre-image attacks.
    ///
    /// **Test-helpers gate:** only available when the `test-helpers` Cargo
    /// feature is enabled (or in `#[cfg(test)]` contexts).
    ///
    /// # Panics
    ///
    /// Never panics.
    #[cfg(any(test, feature = "test-helpers"))]
    #[doc(hidden)]
    #[must_use]
    pub fn tag(&self) -> [u8; TAG_LEN] {
        let mut t = [0u8; TAG_LEN];
        t.copy_from_slice(&self.inner[SALT_LEN..]);
        t
    }

    /// Returns the 48 bytes, `salt || tag`.
    #[must_use]
    pub fn inner_bytes(&self) -> [u8; NONCE_LEN] {
        self.inner
    }

    /// Encodes the nonce as URL-safe base64 without padding.
    #[must_use]
    pub fn to_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.inner)
    }

    /// Decodes a nonce from URL-safe base64 without padding.
    ///
    /// Decoding checks the form only; [`NonceMint`] checks the tag.
    ///
    /// # Errors
    ///
    /// [`NonceError::SerialiseFailed`] when `s` is not such base64 or does not
    /// decode to 48 bytes.
    pub fn from_base64(s: &str) -> Result<Self, NonceError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| NonceError::SerialiseFailed {
                detail: "base64 decode error".to_owned(),
            })?;
        if bytes.len() != NONCE_LEN {
            return Err(NonceError::SerialiseFailed {
                detail: format!("expected {NONCE_LEN} bytes, got {}", bytes.len()),
            });
        }
        let mut inner = [0u8; NONCE_LEN];
        inner.copy_from_slice(&bytes);
        Ok(Self { inner })
    }

    /// Constructs a `Nonce` directly from a 48-byte array.
    ///
    /// **Test-helpers gate:** only available when the `test-helpers` Cargo
    /// feature is enabled (or in `#[cfg(test)]` contexts).  The production
    /// path is [`NonceMint::mint`].
    ///
    /// # Panics
    ///
    /// Never panics.
    #[cfg(any(test, feature = "test-helpers"))]
    #[doc(hidden)]
    #[must_use]
    pub fn from_raw(bytes: [u8; NONCE_LEN]) -> Self {
        Self { inner: bytes }
    }
}

impl std::fmt::Debug for Nonce {
    /// Renders a fixed text: a refused nonce is client input, and a valid one
    /// still authorizes a commit.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Nonce([REDACTED])")
    }
}

/// The random value that binds every nonce to the process that minted it.
///
/// It is never stored, so nonces from before a restart fail their tag check.
/// Without it, the empty replay window of a new process would accept a nonce
/// the old process already consumed. A stored counter would let whoever
/// restores the store undo that.
static PROCESS_BOOT_NONCE: std::sync::OnceLock<[u8; BOOT_NONCE_LEN]> = std::sync::OnceLock::new();

fn process_boot_nonce() -> &'static [u8; BOOT_NONCE_LEN] {
    PROCESS_BOOT_NONCE.get_or_init(|| {
        let mut boot_nonce = [0u8; BOOT_NONCE_LEN];
        OsRng.fill_bytes(&mut boot_nonce);
        boot_nonce
    })
}

/// Mints and verifies the nonces of one profile.
///
/// It holds the keyring coordinate, never the key. The key is loaded for each
/// operation, so a rotation takes effect at the next load.
pub struct NonceMint {
    entry_ref: KeyringEntryRef,
    /// Where the profile's owner public key is stored. A nonce key equal to it is
    /// refused.
    owner: OwnerKeyContext,
    /// The CAIP-2 chain of the profile, the only one accepted.
    chain_id: String,
}

impl NonceMint {
    /// Longest accepted time from mint to expiry, in milliseconds.
    pub const MAX_TTL_MS: u64 = 300_000;
    /// Shortest accepted time from mint to expiry, in milliseconds.
    pub const MIN_TTL_MS: u64 = 30_000;

    /// Creates the minter of `profile`, stored under `profile_name`.
    ///
    /// It reads no keyring entry. A missing key shows when a mint or a verification
    /// first loads it.
    ///
    /// # Errors
    ///
    /// Never returns `Err`.
    ///
    /// # Panics
    ///
    /// Panics when the operating system's random source fails.
    pub fn from_profile(profile: &Profile, profile_name: &str) -> Result<Self, NonceError> {
        // Draws the boot nonce now, so `verify` never draws it.
        let _ = process_boot_nonce();
        Ok(Self {
            entry_ref: profile.mcp_nonce_key_alias.clone(),
            owner: OwnerKeyContext::for_profile(profile_name, profile),
            chain_id: profile.chain_id.to_string(),
        })
    }

    /// Returns the process-scoped `boot_nonce`.
    ///
    /// All `NonceMint` instances in this process return the same value.
    /// Non-secret in isolation (random bytes without the HMAC key); exposed for
    /// testing only.
    ///
    /// **Test-helpers gate:** only available when the `test-helpers` Cargo
    /// feature is enabled (or in `#[cfg(test)]` contexts).
    ///
    /// # Panics
    ///
    /// Never panics.
    #[cfg(any(test, feature = "test-helpers"))]
    #[doc(hidden)]
    #[must_use]
    pub fn boot_nonce(&self) -> &'static [u8; BOOT_NONCE_LEN] {
        process_boot_nonce()
    }

    /// Mints a nonce for `tool_name` to commit `envelope_xdr` on `chain_id` before
    /// `expiry_unix_ms`.
    ///
    /// `envelope_xdr` can be any nonempty bytes that identify the prepared request,
    /// such as an authorization ID. The commit tool must rebuild exactly these
    /// bytes, or the nonce does not verify.
    ///
    /// Before the keyring is read, it checks that the tool is registered, the bytes
    /// are not empty, the chain is the profile's and the time to expiry is in range.
    ///
    /// It reads the keyring, which can block for hundreds of milliseconds over
    /// D-Bus. An async caller must run it on a blocking thread.
    ///
    /// # Errors
    ///
    /// - [`NonceError::InvalidTool`]: `registered_tools` does not hold `tool_name`.
    /// - [`NonceError::InvalidEnvelope`]: `envelope_xdr` is empty.
    /// - [`NonceError::ChainMismatch`]: `chain_id` is not the profile's chain.
    /// - [`NonceError::Expired`]: the expiry lies before `now_unix_ms`.
    /// - [`NonceError::TtlExceeded`] or [`NonceError::TtlTooShort`]: the time to
    ///   expiry is above [`Self::MAX_TTL_MS`] or below [`Self::MIN_TTL_MS`].
    /// - [`NonceError::ReservedKeyCoordinate`], [`NonceError::KeyringError`],
    ///   [`NonceError::SerialiseFailed`], [`NonceError::KeyTooShort`],
    ///   [`NonceError::KeyTooLong`] or [`NonceError::KeyMatchesOwnerPublicKey`]:
    ///   the key cannot be loaded or is not a nonce key.
    /// - [`NonceError::InputTooLong`]: `tool_name` or `chain_id` is longer than
    ///   `u32::MAX` bytes.
    ///
    /// # Panics
    ///
    /// Panics when the operating system's random source fails.
    pub fn mint(
        &self,
        registered_tools: &dyn ToolCatalogue,
        envelope_xdr: &[u8],
        now_unix_ms: u64,
        expiry_unix_ms: u64,
        tool_name: &str,
        chain_id: &str,
    ) -> Result<Nonce, NonceError> {
        if !registered_tools.is_registered(tool_name) {
            return Err(NonceError::InvalidTool);
        }

        if envelope_xdr.is_empty() {
            return Err(NonceError::InvalidEnvelope);
        }

        if chain_id != self.chain_id {
            return Err(NonceError::ChainMismatch {
                expected: self.chain_id.clone(),
            });
        }

        let ttl = expiry_unix_ms
            .checked_sub(now_unix_ms)
            .ok_or(NonceError::Expired)?;
        if ttl > Self::MAX_TTL_MS {
            return Err(NonceError::TtlExceeded {
                max_ms: Self::MAX_TTL_MS,
                requested_ms: ttl,
            });
        }
        if ttl < Self::MIN_TTL_MS {
            return Err(NonceError::TtlTooShort {
                min_ms: Self::MIN_TTL_MS,
                requested_ms: ttl,
            });
        }

        let key = self.load_key()?;

        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        let tag = compute_tag(
            &key,
            process_boot_nonce(),
            &salt,
            envelope_xdr,
            expiry_unix_ms,
            tool_name,
            chain_id,
        )?;

        let mut inner = [0u8; NONCE_LEN];
        inner[..SALT_LEN].copy_from_slice(&salt);
        inner[SALT_LEN..].copy_from_slice(tag.as_ref());

        tracing::debug!(
            tool = tool_name,
            chain = chain_id,
            expiry_ms = expiry_unix_ms,
            "nonce minted"
        );

        Ok(Nonce { inner })
    }

    /// Verifies a nonce and records it as consumed.
    ///
    /// The nonce enters the window only when every check passes; a refusal leaves
    /// the window unchanged.
    ///
    /// It reads the keyring, so an async caller must run it on a blocking thread. A
    /// caller that shares the window behind a lock uses
    /// [`verify_hmac_only`](Self::verify_hmac_only) instead, so that the lock is not
    /// held during the read.
    ///
    /// # Errors
    ///
    /// - [`NonceError::Expired`]: `now_unix_ms` has reached the expiry.
    /// - [`NonceError::ChainMismatch`]: `chain_id` is not the profile's chain.
    /// - [`NonceError::Replayed`]: the window already holds the nonce.
    /// - [`NonceError::HmacMismatch`]: the tag does not match.
    /// - The key-load errors and [`NonceError::InputTooLong`], as for
    ///   [`mint`](Self::mint).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use stellar_agent_nonce::{NonceMint, NonceVerifyRequest, ToolCatalogue, ReplayWindow};
    /// # struct AllTools;
    /// # impl ToolCatalogue for AllTools { fn is_registered(&self, _: &str) -> bool { true } }
    /// # fn example() -> Result<(), stellar_agent_nonce::NonceError> {
    /// # use stellar_agent_core::profile::schema::Profile;
    /// # let p = Profile::builder_testnet(
    /// #     "stellar-agent-signer",
    /// #     "alice-testnet",
    /// #     "stellar-agent-nonce",
    /// #     "alice-nonce",
    /// # ).build();
    /// # fn now_ms() -> u64 { 0 }
    /// let mint = NonceMint::from_profile(&p, "alice")?;
    /// let now = now_ms();
    /// let expiry = now + NonceMint::MAX_TTL_MS;
    /// let nonce = mint.mint(&AllTools, b"xdr", now, expiry, "stellar_pay_commit", "stellar:testnet")?;
    /// let mut window = ReplayWindow::new();
    /// mint.verify(NonceVerifyRequest {
    ///     replay_window: &mut window,
    ///     nonce: &nonce,
    ///     envelope_xdr: b"xdr",
    ///     expiry_unix_ms: expiry,
    ///     tool_name: "stellar_pay_commit",
    ///     chain_id: "stellar:testnet",
    ///     now_unix_ms: now,
    /// })?;
    /// # Ok(()) }
    /// ```
    pub fn verify(&self, req: NonceVerifyRequest<'_>) -> Result<(), NonceError> {
        let NonceVerifyRequest {
            replay_window,
            nonce,
            envelope_xdr,
            expiry_unix_ms,
            tool_name,
            chain_id,
            now_unix_ms,
        } = req;

        self.check_expiry_and_chain(expiry_unix_ms, now_unix_ms, chain_id)?;

        // Before the key load, so a replay costs no keyring read.
        let full_nonce: [u8; NONCE_LEN] = nonce.inner;
        replay_window.check_not_replayed(&full_nonce)?;

        self.verify_hmac_tag(nonce, envelope_xdr, expiry_unix_ms, tool_name, chain_id)?;

        replay_window.record(full_nonce, expiry_unix_ms)?;

        tracing::debug!(
            tool = tool_name,
            chain = chain_id,
            "nonce verified and consumed"
        );

        Ok(())
    }

    /// Verifies everything about a nonce except that it is unused.
    ///
    /// `Ok` does not consume the nonce. Before it acts on the nonce, the caller must
    /// lock the window, read the clock, and with that reading call in this order:
    ///
    /// 1. [`check_not_expired`](Self::check_not_expired)
    /// 2. [`ReplayWindow::evict_expired`]
    /// 3. [`record_verified_nonce`](Self::record_verified_nonce)
    ///
    /// Two requests with one nonce can both pass this method. The steps refuse the
    /// second: step 1 refuses a nonce whose record step 2 may have dropped. For a
    /// clock that steps back, see
    /// [`CONSUMED_NONCE_RETENTION_MS`](crate::CONSUMED_NONCE_RETENTION_MS).
    ///
    /// It reads the keyring, which can block for hundreds of milliseconds over
    /// D-Bus. An async caller must run it on a blocking thread, and must not hold
    /// the window's lock meanwhile.
    ///
    /// An expired nonce returns before the keyring read, so response time can tell
    /// `Expired` from `HmacMismatch`, although both share one wire code. It does
    /// not show how many tag bytes match, because that comparison is
    /// constant-time.
    ///
    /// # Errors
    ///
    /// Those of [`verify`](Self::verify), except [`NonceError::Replayed`].
    pub fn verify_hmac_only(&self, req: NonceVerifyHmacOnlyRequest<'_>) -> Result<(), NonceError> {
        let NonceVerifyHmacOnlyRequest {
            nonce,
            envelope_xdr,
            expiry_unix_ms,
            tool_name,
            chain_id,
            now_unix_ms,
        } = req;

        self.check_expiry_and_chain(expiry_unix_ms, now_unix_ms, chain_id)?;

        self.verify_hmac_tag(nonce, envelope_xdr, expiry_unix_ms, tool_name, chain_id)?;

        tracing::debug!(
            tool = tool_name,
            chain = chain_id,
            "nonce HMAC verified (replay check deferred to caller)"
        );

        Ok(())
    }

    /// Refuses a nonce whose expiry `now_unix_ms` has reached.
    ///
    /// It guards the time between verification and the record.
    /// [`verify_hmac_only`](Self::verify_hmac_only) states the order of the steps.
    ///
    /// # Errors
    ///
    /// [`NonceError::Expired`] at the expiry and after it.
    pub fn check_not_expired(expiry_unix_ms: u64, now_unix_ms: u64) -> Result<(), NonceError> {
        if now_unix_ms >= expiry_unix_ms {
            return Err(NonceError::Expired);
        }
        Ok(())
    }

    fn check_expiry_and_chain(
        &self,
        expiry_unix_ms: u64,
        now_unix_ms: u64,
        chain_id: &str,
    ) -> Result<(), NonceError> {
        Self::check_not_expired(expiry_unix_ms, now_unix_ms)?;

        if chain_id != self.chain_id {
            return Err(NonceError::ChainMismatch {
                expected: self.chain_id.clone(),
            });
        }
        Ok(())
    }

    fn verify_hmac_tag(
        &self,
        nonce: &Nonce,
        envelope_xdr: &[u8],
        expiry_unix_ms: u64,
        tool_name: &str,
        chain_id: &str,
    ) -> Result<(), NonceError> {
        let key = self.load_key()?;

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&nonce.inner[..SALT_LEN]);
        let recomputed = compute_tag(
            &key,
            process_boot_nonce(),
            &salt,
            envelope_xdr,
            expiry_unix_ms,
            tool_name,
            chain_id,
        )?;

        let mut stored = [0u8; TAG_LEN];
        stored.copy_from_slice(&nonce.inner[SALT_LEN..]);
        let tags_match: bool = recomputed.ct_eq(&stored).into();
        if !tags_match {
            return Err(NonceError::HmacMismatch);
        }
        Ok(())
    }

    /// Consumes a nonce that [`verify_hmac_only`](Self::verify_hmac_only) accepted.
    ///
    /// It checks neither the tag nor the expiry. Call it only after `Ok` of
    /// `verify_hmac_only` for the same nonce, bytes, expiry, tool and chain, and
    /// after [`check_not_expired`](Self::check_not_expired) under the window's
    /// lock. Act on the nonce only when this returns `Ok`.
    ///
    /// # Errors
    ///
    /// [`NonceError::Replayed`] when the window already holds the nonce.
    pub fn record_verified_nonce(
        &self,
        replay_window: &mut ReplayWindow,
        nonce: &Nonce,
        expiry_unix_ms: u64,
    ) -> Result<(), NonceError> {
        replay_window.record(nonce.inner, expiry_unix_ms)
    }

    /// Returns whether the keyring holds a usable nonce key for the profile.
    ///
    /// `false` means that there is no entry. Any other failure is an error, so that a
    /// caller does not replace a damaged key or one that is only out of reach.
    ///
    /// It reads the keyring, so an async caller must run it on a blocking thread.
    ///
    /// # Errors
    ///
    /// The key-load errors of [`mint`](Self::mint).
    pub fn has_usable_key(&self) -> Result<bool, NonceError> {
        match self.load_key() {
            Ok(_) => Ok(true),
            Err(NonceError::KeyringError(AuthError::KeyringNotFound {
                cause: KeyringMissingCause::MissingEntry,
            })) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Loads the nonce key. The caller keeps it for one operation only, so that it
    /// does not stay in memory and a rotation takes effect.
    ///
    /// It is stored as URL-safe base64 without padding, because keyrings store
    /// passwords as UTF-8 text.
    fn load_key(&self) -> Result<Zeroizing<[u8; HMAC_KEY_LEN]>, NonceError> {
        // Before any keyring read, so no reserved entry is opened as a nonce key.
        owner_key::refuse_reserved_key_coordinate(&self.entry_ref, NONCE_KEY_FIELD)
            .map_err(NonceError::ReservedKeyCoordinate)?;

        let entry =
            KeyringEntry::new(&self.entry_ref.service, &self.entry_ref.account).map_err(|e| {
                tracing::debug!("nonce keyring entry construction failed");
                NonceError::KeyringError(classify_keyring_operation_error(
                    &e,
                    KeyringOperation::Construct,
                    &self.entry_ref.service,
                ))
            })?;

        let raw: Zeroizing<String> = Zeroizing::new(entry.get_password().map_err(|e| {
            tracing::debug!("nonce keyring get_password failed");
            NonceError::KeyringError(classify_keyring_operation_error(
                &e,
                KeyringOperation::Read,
                &self.entry_ref.service,
            ))
        })?);

        let decoded: Zeroizing<Vec<u8>> =
            Zeroizing::new(URL_SAFE_NO_PAD.decode(raw.as_bytes()).map_err(|_| {
                NonceError::SerialiseFailed {
                    detail: "nonce key base64 decode error".to_owned(),
                }
            })?);

        if decoded.len() < HMAC_KEY_LEN {
            return Err(NonceError::KeyTooShort {
                actual: decoded.len(),
            });
        }
        if decoded.len() > HMAC_KEY_LEN {
            return Err(NonceError::KeyTooLong {
                actual: decoded.len(),
            });
        }

        owner_key::refuse_owner_public_key(&decoded, &self.owner, NONCE_KEY_FIELD).map_err(
            |e| match e {
                WalletError::Validation(ValidationError::KeyMatchesOwnerPublicKey { .. }) => {
                    NonceError::KeyMatchesOwnerPublicKey
                }
                WalletError::Auth(auth) => NonceError::KeyringError(auth),
                _ => NonceError::KeyringError(AuthError::KeyringPlatformError {
                    detail: "owner public-key validation failed".to_owned(),
                }),
            },
        )?;

        let mut key_z = Zeroizing::new([0u8; HMAC_KEY_LEN]);
        key_z.copy_from_slice(&decoded);

        Ok(key_z)
    }
}

/// Domain and version of the tag preimage. A change to the preimage changes
/// the version, so a tag over another layout never verifies.
const NONCE_TAG_DOMAIN: &[u8] = b"stellar-agent-nonce-tag:v2\0";

/// Computes the tag of a nonce, HMAC-SHA256 over these fields in order:
///
/// ```text
/// NONCE_TAG_DOMAIN    27 bytes
/// salt                16 bytes
/// boot_nonce          16 bytes
/// SHA-256(envelope)   32 bytes
/// expiry_unix_ms       8 bytes, big-endian
/// len(tool_name)       4 bytes, big-endian
/// tool_name            UTF-8
/// len(chain_id)        4 bytes, big-endian
/// chain_id             UTF-8
/// ```
///
/// Without the length prefixes, the tool `ab` on chain `cd` and the tool `abc`
/// on chain `d` would share a tag.
fn compute_tag(
    key: &[u8; HMAC_KEY_LEN],
    boot_nonce: &[u8; BOOT_NONCE_LEN],
    salt: &[u8; SALT_LEN],
    envelope_xdr: &[u8],
    expiry_unix_ms: u64,
    tool_name: &str,
    chain_id: &str,
) -> Result<Zeroizing<[u8; TAG_LEN]>, NonceError> {
    let envelope_hash = Sha256::digest(envelope_xdr);

    // HMAC accepts a key of any length, so this error cannot occur.
    let mut mac = HmacSha256::new_from_slice(key.as_ref())
        .map_err(|_| NonceError::KeyTooShort { actual: key.len() })?;

    mac.update(NONCE_TAG_DOMAIN);
    mac.update(salt);
    mac.update(boot_nonce);
    mac.update(&envelope_hash);
    mac.update(&expiry_unix_ms.to_be_bytes());
    mac.update(&length_prefix_u32("tool_name", tool_name.len())?.to_be_bytes());
    mac.update(tool_name.as_bytes());
    mac.update(&length_prefix_u32("chain_id", chain_id.len())?.to_be_bytes());
    mac.update(chain_id.as_bytes());

    let mut tag = Zeroizing::new([0u8; TAG_LEN]);
    tag.copy_from_slice(mac.finalize().into_bytes().as_slice());
    Ok(tag)
}

fn length_prefix_u32(field: &'static str, len: usize) -> Result<u32, NonceError> {
    u32::try_from(len).map_err(|_| NonceError::InputTooLong { field, len })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    /// A simple test catalogue that accepts any tool.
    struct AnyTool;
    impl ToolCatalogue for AnyTool {
        fn is_registered(&self, _: &str) -> bool {
            true
        }
    }

    /// A catalogue that rejects all tools.
    struct NoTool;
    impl ToolCatalogue for NoTool {
        fn is_registered(&self, _: &str) -> bool {
            false
        }
    }

    #[test]
    fn nonce_base64_round_trip() {
        let n = Nonce::from_raw([42u8; 48]);
        let b64 = n.to_base64();
        assert_eq!(b64.len(), 64);
        let decoded = Nonce::from_base64(&b64).unwrap();
        assert_eq!(n.to_base64(), decoded.to_base64());
    }

    #[test]
    fn nonce_from_base64_wrong_length() {
        let short = URL_SAFE_NO_PAD.encode([0u8; 20]);
        let err = Nonce::from_base64(&short).unwrap_err();
        assert!(
            matches!(&err, NonceError::SerialiseFailed { detail } if detail == "expected 48 bytes, got 20")
        );
    }

    #[test]
    fn nonce_from_base64_invalid_chars() {
        let err = Nonce::from_base64("not-valid-base64-!!").unwrap_err();
        assert!(matches!(err, NonceError::SerialiseFailed { .. }));
    }

    #[test]
    fn nonce_salt_and_tag_lengths() {
        assert_eq!(NONCE_LEN, 48);
        let mut inner = [0u8; NONCE_LEN];
        for i in 0..16u8 {
            inner[i as usize] = i;
        }
        for i in 0..32u8 {
            inner[16 + i as usize] = i + 100;
        }
        let n = Nonce::from_raw(inner);
        assert_eq!(n.salt().len(), 16);
        assert_eq!(n.tag().len(), 32);
        assert_eq!(n.salt()[0], 0);
        assert_eq!(n.tag()[0], 100);
    }

    #[test]
    fn compute_tag_is_deterministic() {
        let key = [1u8; 32];
        let boot = [2u8; 16];
        let salt = [3u8; 16];
        let tag1 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr",
            99_000,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        let tag2 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr",
            99_000,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        assert_eq!(*tag1, *tag2);
    }

    #[test]
    fn compute_tag_differs_on_envelope() {
        let key = [1u8; 32];
        let boot = [2u8; 16];
        let salt = [3u8; 16];
        let tag1 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr1",
            99_000,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        let tag2 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr2",
            99_000,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        assert_ne!(*tag1, *tag2);
    }

    #[test]
    fn compute_tag_differs_on_tool() {
        let key = [1u8; 32];
        let boot = [2u8; 16];
        let salt = [3u8; 16];
        let tag1 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr",
            99_000,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        let tag2 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr",
            99_000,
            "stellar_balances",
            "stellar:testnet",
        )
        .unwrap();
        assert_ne!(*tag1, *tag2);
    }

    #[test]
    fn compute_tag_differs_on_chain() {
        let key = [1u8; 32];
        let boot = [2u8; 16];
        let salt = [3u8; 16];
        let tag1 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr",
            99_000,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        let tag2 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr",
            99_000,
            "stellar_pay",
            "stellar:mainnet",
        )
        .unwrap();
        assert_ne!(*tag1, *tag2);
    }

    #[test]
    fn compute_tag_differs_on_boot_nonce() {
        let key = [1u8; 32];
        let salt = [3u8; 16];
        let tag1 = compute_tag(&key, &[0u8; 16], &salt, b"xdr", 99_000, "t", "c").unwrap();
        let tag2 = compute_tag(&key, &[1u8; 16], &salt, b"xdr", 99_000, "t", "c").unwrap();
        assert_ne!(*tag1, *tag2);
    }

    // Boundary-collision guard: ("ab", "cd") vs ("abc", "d") must differ.
    #[test]
    fn compute_tag_no_boundary_collision() {
        let key = [1u8; 32];
        let boot = [2u8; 16];
        let salt = [3u8; 16];
        // Without length prefixes, both produce the concatenation "abcd" and
        // would yield the same HMAC.  With length prefixes they are distinct.
        let tag_ab_cd = compute_tag(&key, &boot, &salt, b"xdr", 99_000, "ab", "cd").unwrap();
        let tag_abc_d = compute_tag(&key, &boot, &salt, b"xdr", 99_000, "abc", "d").unwrap();
        assert_ne!(
            *tag_ab_cd, *tag_abc_d,
            "length-prefix separators must prevent boundary collision \
             between (tool='ab', chain='cd') and (tool='abc', chain='d')"
        );
    }

    // Tag must differ when only the salt changes: the salt is an HMAC input.
    #[test]
    fn compute_tag_differs_on_salt() {
        let key = [1u8; 32];
        let boot = [2u8; 16];
        let tag1 = compute_tag(
            &key,
            &boot,
            &[3u8; 16],
            b"xdr",
            99_000,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        let tag2 = compute_tag(
            &key,
            &boot,
            &[4u8; 16],
            b"xdr",
            99_000,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        assert_ne!(*tag1, *tag2, "different salt must produce different tag");
    }

    /// The tag is HMAC-SHA256 over the documented preimage: the domain
    /// constant, the salt, the boot nonce, SHA-256 of the envelope, the expiry
    /// as big-endian u64, then the length-prefixed tool name and chain id.
    #[test]
    fn compute_tag_matches_the_documented_preimage() {
        let key = [0x11u8; 32];
        let boot = [0x22u8; 16];
        let salt = [0x33u8; 16];
        let envelope: &[u8] = b"envelope-xdr";
        let expiry: u64 = 1_893_456_300_000;
        let tool = "stellar_pay";
        let chain = "stellar:testnet";

        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"stellar-agent-nonce-tag:v2\0");
        preimage.extend_from_slice(&salt);
        preimage.extend_from_slice(&boot);
        preimage.extend_from_slice(&Sha256::digest(envelope));
        preimage.extend_from_slice(&expiry.to_be_bytes());
        preimage.extend_from_slice(&11u32.to_be_bytes());
        preimage.extend_from_slice(b"stellar_pay");
        preimage.extend_from_slice(&15u32.to_be_bytes());
        preimage.extend_from_slice(b"stellar:testnet");

        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(&preimage);
        let expected: [u8; 32] = mac.finalize().into_bytes().into();

        let tag = compute_tag(&key, &boot, &salt, envelope, expiry, tool, chain).unwrap();
        assert_eq!(
            *tag, expected,
            "tag must be the HMAC of the documented preimage"
        );

        let hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex, "6e49674e24ae9920376676f6cfd49d887a17edb6ffa5b8ae634008cffcd243f9",
            "tag of the fixed inputs, computed independently of this crate"
        );
    }

    #[test]
    fn length_prefix_u32_rejects_oversized_inputs() {
        let err = length_prefix_u32("tool_name", usize::MAX).unwrap_err();

        assert!(matches!(
            err,
            NonceError::InputTooLong {
                field: "tool_name",
                len: usize::MAX,
            }
        ));
    }

    // Tag must differ when only expiry changes.
    #[test]
    fn compute_tag_differs_on_expiry() {
        let key = [1u8; 32];
        let boot = [2u8; 16];
        let salt = [3u8; 16];
        let tag1 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr",
            99_000,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        let tag2 = compute_tag(
            &key,
            &boot,
            &salt,
            b"xdr",
            99_001,
            "stellar_pay",
            "stellar:testnet",
        )
        .unwrap();
        assert_ne!(*tag1, *tag2, "different expiry must produce different tag");
    }

    #[test]
    fn tool_catalogue_trait_object() {
        let cat: &dyn ToolCatalogue = &AnyTool;
        assert!(cat.is_registered("anything"));
        let cat2: &dyn ToolCatalogue = &NoTool;
        assert!(!cat2.is_registered("anything"));
    }

    #[test]
    fn nonce_debug_redacts_tag_on_all_platforms() {
        let mut raw = [0u8; 48];
        raw[..16].copy_from_slice(&[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ]);
        raw[16..].fill(0xab);

        let n = Nonce::from_raw(raw);
        let debug = format!("{n:?}");
        assert_eq!(debug, "Nonce([REDACTED])");
    }

    /// `inner_bytes` returns the full 48-byte `[salt || tag]` array, preserving
    /// every byte exactly as constructed via `from_raw`.
    #[test]
    fn inner_bytes_returns_full_48_byte_array() {
        let mut raw = [0u8; 48];
        // Salt (bytes 0..16): sequential values 0x00–0x0F.
        for i in 0u8..16 {
            raw[i as usize] = i;
        }
        // Tag (bytes 16..48): sequential values 0x10–0x2F.
        for i in 0u8..32 {
            raw[16 + i as usize] = i + 0x10;
        }

        let n = Nonce::from_raw(raw);
        let bytes = n.inner_bytes();

        assert_eq!(bytes.len(), 48, "inner_bytes must return exactly 48 bytes");
        assert_eq!(
            bytes, raw,
            "inner_bytes must match the constructed raw array"
        );
        // Spot-check salt and tag boundaries.
        assert_eq!(bytes[0], 0x00, "salt byte 0 must be 0x00");
        assert_eq!(bytes[15], 0x0F, "salt byte 15 must be 0x0F");
        assert_eq!(bytes[16], 0x10, "tag byte 0 must be 0x10");
        assert_eq!(bytes[47], 0x2F, "tag byte 31 must be 0x2F");
    }

    /// `inner_bytes` returns a copy, not a reference.  Mutating the returned
    /// array does not affect the original `Nonce`.
    #[test]
    fn inner_bytes_is_a_copy_not_a_reference() {
        let raw = [0xFFu8; 48];
        let n = Nonce::from_raw(raw);
        let mut copy = n.inner_bytes();
        copy[0] = 0x00;
        assert_eq!(copy[0], 0x00, "the local copy must reflect the mutation");
        // The original nonce must not be affected.
        assert_eq!(
            n.inner_bytes()[0],
            0xFF,
            "mutating the returned copy must not modify the Nonce"
        );
    }

    /// `mint` returns `InvalidEnvelope` when `envelope_xdr` is empty.
    ///
    /// Validation order in `mint`:
    /// 1. Tool check: passes (`AnyTool` accepts everything).
    /// 2. Envelope non-empty check: fires here, returns `InvalidEnvelope`.
    ///
    /// Key state is never engaged, so no keyring setup is required.
    #[test]
    #[serial_test::serial]
    fn mint_rejects_empty_envelope_xdr() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "stellar-agent-signer",
            "empty-env-inline",
            "stellar-agent-nonce-empty-env-inline",
            "empty-env-inline",
        )
        .build();

        let mint = NonceMint::from_profile(&profile, "nonce-test").expect("from_profile");

        // now and expiry produce a valid TTL so the failure is definitely from
        // the envelope guard, not from a TTL guard.
        let now: u64 = 1_893_456_000_000;
        let expiry: u64 = 1_893_456_300_000; // TTL = 300_000 ms == MAX_TTL_MS

        let err = mint
            .mint(
                &AnyTool,
                &[], // empty envelope — must be rejected
                now,
                expiry,
                "any_tool",
                "stellar:testnet",
            )
            .expect_err("empty envelope must return InvalidEnvelope");

        assert!(
            matches!(err, NonceError::InvalidEnvelope),
            "expected InvalidEnvelope, got: {err:?}"
        );
    }
}
