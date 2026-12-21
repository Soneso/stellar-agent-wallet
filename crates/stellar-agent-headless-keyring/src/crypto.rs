//! Protection-mode seal/open primitives.
//!
//! Two independent protection modes, selected once at store construction and
//! held for the store's lifetime, never mixed within one file:
//!
//! - [`ProtectionMode::EnvKey`]: XChaCha20-Poly1305 AEAD with a 32-byte key
//!   supplied by the operator via environment variable. The env var is the
//!   root of trust: anyone who can read it can decrypt every entry. Works on
//!   every platform; the intended target is Linux services and CI.
//! - [`ProtectionMode::Dpapi`] (Windows only): `CryptProtectData` /
//!   `CryptUnprotectData`, CurrentUser scope, via
//!   `stellar_agent_windows_identity::dpapi_protect_with_entropy` /
//!   `dpapi_unprotect_with_entropy`. Processes running as the same Windows user
//!   can decrypt when the session can access that user's DPAPI master key.
//!   Key-authenticated SSH sessions can lack access; an interactive desktop
//!   logon may help. `headless-env` has no DPAPI dependency and needs its
//!   configured key.
//!
//! Both modes bind each value to its `service`/`account` coordinate: the
//! XChaCha20-Poly1305 tag covers it as associated data, and DPAPI takes it as
//! optional entropy. A value moved to another coordinate fails to open. A
//! DPAPI value sealed with no entropy opens through the call without entropy
//! and is reported unbound, so the store rewrites it bound.
//!
//! DPAPI protect failures carry only a typed numeric Windows code when
//! available. The store maps seal errors to `PlatformFailure`, and the wallet
//! reports `auth.keyring_platform_error` naming `CryptProtectData`. Unprotect
//! failures remain [`CryptoError::SealFailed`] and map to `BadDataFormat`,
//! without a decryption reason or code.
//!
//! Both modes are tamper-evident: `open` returns [`CryptoError::SealFailed`]
//! for a corrupted or tampered ciphertext rather than silently returning
//! altered plaintext. XChaCha20-Poly1305 carries its own Poly1305 tag; DPAPI
//! blobs are self-authenticating (`CryptUnprotectData` fails on a modified
//! blob).

use std::sync::Arc;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// XChaCha20-Poly1305 nonce length in bytes.
pub(crate) const NONCE_LEN: usize = 24;

/// XChaCha20-Poly1305 key length in bytes (RFC 8439 §2.3, a 256-bit key).
pub(crate) const KEY_LEN: usize = 32;

/// Errors from the seal/open primitives.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// AEAD encryption or decryption failed, or DPAPI unprotect failed.
    /// Every DPAPI unprotect failure uses this variant, without a reason or
    /// code, since those details must not describe rejected data.
    #[error("seal/open operation failed (corrupt or tampered data, or a key mismatch)")]
    SealFailed,
    /// DPAPI protect failed with a Windows code from `CryptProtectData`.
    /// Display suggests remedies for sessions that cannot access the master key.
    #[error(
        "DPAPI CryptProtectData failed (error {code}) while writing headless-dpapi; if this session cannot access the user's DPAPI master key, try an interactive desktop logon, or configure STELLAR_AGENT_KEYRING_BACKEND=headless-env and STELLAR_AGENT_HEADLESS_KEYRING_KEY"
    )]
    DpapiProtectFailed {
        /// Numeric Windows error returned by CryptProtectData.
        code: u32,
    },
    /// DPAPI protect failed without a Windows error code.
    #[error("headless-dpapi could not protect the value")]
    DpapiProtectInternalFailure,
    /// [`ProtectionMode::Dpapi`] was selected on a non-Windows target.
    #[error("DPAPI protection mode is only available on Windows")]
    DpapiUnsupportedPlatform,
    /// The `env-key` protection mode's environment variable was missing,
    /// not valid base64, or did not decode to exactly 32 bytes.
    #[error("headless keyring env-key: {0}")]
    InvalidEnvKey(&'static str),
}

/// Selected protection mode, held for a [`crate::store::HeadlessStore`]'s
/// lifetime.
#[derive(Clone)]
pub enum ProtectionMode {
    /// XChaCha20-Poly1305 with a 32-byte key from an operator-supplied
    /// environment variable. Shared (`Arc`) rather than duplicated per
    /// credential instance; still `Zeroizing` so the key is wiped when the
    /// last reference drops.
    EnvKey(Arc<Zeroizing<[u8; KEY_LEN]>>),
    /// DPAPI CurrentUser scope. Windows-only; selecting this on any other
    /// target fails every seal/open call with
    /// [`CryptoError::DpapiUnsupportedPlatform`].
    Dpapi,
}

impl std::fmt::Debug for ProtectionMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EnvKey(_) => write!(f, "ProtectionMode::EnvKey(<redacted>)"),
            Self::Dpapi => write!(f, "ProtectionMode::Dpapi"),
        }
    }
}

impl ProtectionMode {
    /// The backend-kind label recorded in the wire file and emitted on the
    /// tracing log line, never the key material.
    #[must_use]
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::EnvKey(_) => "headless-env",
            Self::Dpapi => "headless-dpapi",
        }
    }
}

/// A sealed (encrypted + authenticated) entry value.
pub(crate) struct Sealed {
    /// Present for [`ProtectionMode::EnvKey`] (the AEAD nonce); `None` for
    /// [`ProtectionMode::Dpapi`] (DPAPI manages its own IV internally).
    pub(super) nonce: Option<[u8; NONCE_LEN]>,
    pub(super) ciphertext: Vec<u8>,
}

/// Whether an opened value is bound to the coordinate it was opened under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryBinding {
    /// The value opened only under its own coordinate.
    Bound,
    /// A DPAPI value sealed with no entropy: it opens under any coordinate.
    Unbound,
}

/// A value [`open`] recovered, and whether it is bound to its coordinate.
pub(crate) struct Opened {
    pub(super) plaintext: Zeroizing<Vec<u8>>,
    pub(super) binding: EntryBinding,
}

/// Seals `plaintext` under `mode`, bound to `aad`, the `service`/`account`
/// coordinate. [`ProtectionMode::EnvKey`] binds it into the
/// XChaCha20-Poly1305 tag as associated data, and [`ProtectionMode::Dpapi`]
/// passes it as DPAPI's optional entropy, so a ciphertext relocated to a
/// different entry fails to open.
pub(crate) fn seal(
    mode: &ProtectionMode,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Sealed, CryptoError> {
    match mode {
        ProtectionMode::EnvKey(key) => {
            // Borrow the key straight from its zeroizing buffer: an owned
            // [u8; 32] copy would be dropped un-wiped on every call.
            let cipher = XChaCha20Poly1305::new((&***key).into());
            let mut nonce_bytes = [0u8; NONCE_LEN];
            OsRng.fill_bytes(&mut nonce_bytes);
            let nonce = XNonce::from(nonce_bytes);
            let ciphertext = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::SealFailed)?;
            Ok(Sealed {
                nonce: Some(nonce_bytes),
                ciphertext,
            })
        }
        ProtectionMode::Dpapi => dpapi_seal(aad, plaintext),
    }
}

/// Opens a value sealed by [`seal`]. See [`seal`]'s docs for the `aad`
/// binding.
///
/// A DPAPI value that does not open under `aad` is tried once with no
/// entropy, the form a value sealed with no coordinate binding has; one that
/// opens that way is returned as [`EntryBinding::Unbound`].
///
/// # Errors
///
/// Returns [`CryptoError::SealFailed`] for a corrupted/tampered ciphertext, a
/// key mismatch, a value bound to another coordinate, or a missing nonce on
/// the `env-key` path.
pub(crate) fn open(
    mode: &ProtectionMode,
    aad: &[u8],
    sealed: &Sealed,
) -> Result<Opened, CryptoError> {
    match mode {
        ProtectionMode::EnvKey(key) => {
            let nonce_bytes = sealed.nonce.ok_or(CryptoError::SealFailed)?;
            // Borrow the key straight from its zeroizing buffer: an owned
            // [u8; 32] copy would be dropped un-wiped on every call.
            let cipher = XChaCha20Poly1305::new((&***key).into());
            let nonce = XNonce::from(nonce_bytes);
            let plaintext = cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &sealed.ciphertext,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::SealFailed)?;
            Ok(Opened {
                plaintext: Zeroizing::new(plaintext),
                binding: EntryBinding::Bound,
            })
        }
        ProtectionMode::Dpapi => dpapi_open(aad, &sealed.ciphertext),
    }
}

/// Typed Windows error used by scoped protect fixtures.
#[cfg(all(target_os = "windows", any(test, feature = "test-helpers")))]
pub use stellar_agent_windows_identity::DpapiError;

#[cfg(all(target_os = "windows", any(test, feature = "test-helpers")))]
thread_local! {
    static PROTECT_RESULT: std::cell::RefCell<Option<Result<Vec<u8>, stellar_agent_windows_identity::DpapiError>>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` with a one-shot protect result on this thread.
///
/// The production DPAPI sealing path consumes the result. The previous
/// injection is restored when the scope ends, including during unwinding.
#[cfg(all(target_os = "windows", any(test, feature = "test-helpers")))]
pub fn with_dpapi_protect_result<T>(
    result: Result<Vec<u8>, stellar_agent_windows_identity::DpapiError>,
    f: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<Result<Vec<u8>, stellar_agent_windows_identity::DpapiError>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PROTECT_RESULT.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(PROTECT_RESULT.with(|slot| slot.replace(Some(result))));
    f()
}

#[cfg(target_os = "windows")]
fn dpapi_seal(aad: &[u8], plaintext: &[u8]) -> Result<Sealed, CryptoError> {
    #[cfg(any(test, feature = "test-helpers"))]
    let result = PROTECT_RESULT
        .with(|slot| slot.borrow_mut().take())
        .unwrap_or_else(|| {
            stellar_agent_windows_identity::dpapi_protect_with_entropy(plaintext, aad)
        });
    #[cfg(not(any(test, feature = "test-helpers")))]
    let result = stellar_agent_windows_identity::dpapi_protect_with_entropy(plaintext, aad);
    let ciphertext = result.map_err(|error| match error {
        stellar_agent_windows_identity::DpapiError::Win32 { code, .. } => {
            CryptoError::DpapiProtectFailed { code }
        }
        _ => CryptoError::DpapiProtectInternalFailure,
    })?;
    Ok(Sealed {
        nonce: None,
        ciphertext,
    })
}

#[cfg(not(target_os = "windows"))]
fn dpapi_seal(_aad: &[u8], _plaintext: &[u8]) -> Result<Sealed, CryptoError> {
    Err(CryptoError::DpapiUnsupportedPlatform)
}

#[cfg(any(test, feature = "test-helpers"))]
thread_local! {
    static LEGACY_OPEN: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// Runs a store read with a one-shot legacy DPAPI open result on this thread.
/// The result is restored on unwind; sealing and rebinding retain their real behavior.
#[cfg(any(test, feature = "test-helpers"))]
pub fn with_legacy_dpapi_open<T>(plaintext: Vec<u8>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Vec<u8>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            LEGACY_OPEN.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(LEGACY_OPEN.with(|slot| slot.replace(Some(plaintext))));
    f()
}

fn dpapi_open(aad: &[u8], ciphertext: &[u8]) -> Result<Opened, CryptoError> {
    #[cfg(any(test, feature = "test-helpers"))]
    if let Some(plaintext) = LEGACY_OPEN.with(|slot| slot.borrow_mut().take()) {
        return Ok(Opened {
            plaintext: Zeroizing::new(plaintext),
            binding: EntryBinding::Unbound,
        });
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(plaintext) =
            stellar_agent_windows_identity::dpapi_unprotect_with_entropy(ciphertext, aad)
        {
            return Ok(Opened {
                plaintext: Zeroizing::new(plaintext),
                binding: EntryBinding::Bound,
            });
        }
        stellar_agent_windows_identity::dpapi_unprotect(ciphertext)
            .map(|plaintext| Opened {
                plaintext: Zeroizing::new(plaintext),
                binding: EntryBinding::Unbound,
            })
            .map_err(|_| CryptoError::SealFailed)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (aad, ciphertext);
        Err(CryptoError::DpapiUnsupportedPlatform)
    }
}

/// Parses the `env-key` protection mode's 32-byte key from `raw` (expected:
/// URL-safe base64, no padding, the same encoding convention every other
/// 32-byte secret in this codebase uses, e.g.
/// `stellar_agent_network::keyring::rotate_keyring_secret_32`).
///
/// # Errors
///
/// Returns the refusal detail if `raw` is not valid URL-safe base64 without
/// padding, naming the cause (see [`undecodable_key_detail`]), or does not
/// decode to exactly 32 bytes.
pub(crate) fn parse_env_key(raw: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, &'static str> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let value = raw.trim();
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| undecodable_key_detail(value))?,
    );
    if decoded.len() != KEY_LEN {
        return Err("decoded value must be exactly 32 bytes");
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// Names why `value` is not URL-safe base64 without padding.
///
/// Two encodings a key generator often produces instead are named with their
/// fix, padding first. A padded value is refused with the unpadded length: the
/// 32-byte key is 43 characters. A standard-alphabet value is refused for its
/// `+` or `/`, which URL-safe base64 writes as `-` and `_`. The detail never
/// repeats the value.
fn undecodable_key_detail(value: &str) -> &'static str {
    if value.ends_with('=') {
        "value has base64 padding; use URL-safe base64 without padding, 43 characters"
    } else if value.contains(['+', '/']) {
        "value uses the standard base64 alphabet; use URL-safe base64 without padding"
    } else {
        "value is not valid URL-safe base64"
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;

    #[test]
    fn dpapi_protect_failed_display_names_code_and_remedies() {
        assert_eq!(
            CryptoError::DpapiProtectFailed { code: 2148073483 }.to_string(),
            "DPAPI CryptProtectData failed (error 2148073483) while writing headless-dpapi; if this session cannot access the user's DPAPI master key, try an interactive desktop logon, or configure STELLAR_AGENT_KEYRING_BACKEND=headless-env and STELLAR_AGENT_HEADLESS_KEYRING_KEY"
        );
        assert_eq!(
            CryptoError::DpapiProtectInternalFailure.to_string(),
            "headless-dpapi could not protect the value"
        );
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn dpapi_seal_preserves_only_win32_protect_code() {
        with_dpapi_protect_result(
            Err(DpapiError::Win32 {
                api: "hostile-api-label",
                code: 2148073483,
            }),
            || {
                assert!(matches!(
                    dpapi_seal(b"aad", b"secret"),
                    Err(CryptoError::DpapiProtectFailed { code: 2148073483 })
                ));
            },
        );
        for error in [
            DpapiError::NullBuffer {
                api: "hostile-api-label",
            },
            DpapiError::InputTooLarge,
        ] {
            with_dpapi_protect_result(Err(error), || {
                assert!(matches!(
                    dpapi_seal(b"aad", b"secret"),
                    Err(CryptoError::DpapiProtectInternalFailure)
                ));
            });
        }
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn dpapi_unprotect_failure_exposes_no_reason_or_code() {
        let error = dpapi_open(b"aad", b"invalid-dpapi-blob")
            .err()
            .expect("an invalid blob must not open");
        assert!(matches!(error, CryptoError::SealFailed));
        assert_eq!(
            error.to_string(),
            "seal/open operation failed (corrupt or tampered data, or a key mismatch)"
        );
        assert_eq!(format!("{error:?}"), "SealFailed");
    }

    fn env_key_mode() -> ProtectionMode {
        ProtectionMode::EnvKey(Arc::new(Zeroizing::new([0x42u8; 32])))
    }

    #[test]
    fn env_key_seal_open_round_trips() {
        let mode = env_key_mode();
        let aad = b"svc\x00acct";
        let plaintext = b"top secret owner seed material";
        let sealed = seal(&mode, aad, plaintext).expect("seal");
        assert_ne!(
            sealed.ciphertext, plaintext,
            "ciphertext must not equal plaintext"
        );
        let opened = open(&mode, aad, &sealed).expect("open");
        assert_eq!(opened.plaintext.as_slice(), plaintext);
        assert_eq!(opened.binding, EntryBinding::Bound);
    }

    #[test]
    fn env_key_open_rejects_tampered_ciphertext() {
        let mode = env_key_mode();
        let aad = b"svc\x00acct";
        let mut sealed = seal(&mode, aad, b"payload").expect("seal");
        let last = sealed.ciphertext.len() - 1;
        sealed.ciphertext[last] ^= 0xFF;
        assert!(matches!(
            open(&mode, aad, &sealed).err(),
            Some(CryptoError::SealFailed)
        ));
    }

    #[test]
    fn env_key_open_rejects_mismatched_aad() {
        let mode = env_key_mode();
        let sealed = seal(&mode, b"svc\x00acct-a", b"payload").expect("seal");
        assert!(
            matches!(
                open(&mode, b"svc\x00acct-b", &sealed).err(),
                Some(CryptoError::SealFailed)
            ),
            "a ciphertext relocated to a different entry coordinate must fail to open"
        );
    }

    #[test]
    fn env_key_open_rejects_wrong_key() {
        let sealed = seal(&env_key_mode(), b"aad", b"payload").expect("seal");
        let other_mode = ProtectionMode::EnvKey(Arc::new(Zeroizing::new([0x99u8; 32])));
        assert!(matches!(
            open(&other_mode, b"aad", &sealed).err(),
            Some(CryptoError::SealFailed)
        ));
    }

    #[test]
    fn env_key_open_rejects_missing_nonce() {
        let mode = env_key_mode();
        let sealed = Sealed {
            nonce: None,
            ciphertext: vec![1, 2, 3],
        };
        assert!(matches!(
            open(&mode, b"aad", &sealed).err(),
            Some(CryptoError::SealFailed)
        ));
    }

    #[test]
    #[cfg(not(target_os = "windows"))]
    fn dpapi_mode_fails_closed_on_non_windows() {
        assert!(matches!(
            seal(&ProtectionMode::Dpapi, b"aad", b"x"),
            Err(CryptoError::DpapiUnsupportedPlatform)
        ));
        let sealed = Sealed {
            nonce: None,
            ciphertext: vec![1, 2, 3],
        };
        assert!(matches!(
            open(&ProtectionMode::Dpapi, b"aad", &sealed).err(),
            Some(CryptoError::DpapiUnsupportedPlatform)
        ));
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn dpapi_mode_round_trips() {
        let mode = ProtectionMode::Dpapi;
        let plaintext = b"headless keyring DPAPI mode round-trip";
        let sealed = seal(&mode, b"svc\x00acct", plaintext).expect("seal");
        assert!(sealed.nonce.is_none());
        let opened = open(&mode, b"svc\x00acct", &sealed).expect("open");
        assert_eq!(opened.plaintext.as_slice(), plaintext);
        assert_eq!(opened.binding, EntryBinding::Bound);
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn dpapi_open_rejects_a_value_relocated_to_another_coordinate() {
        let mode = ProtectionMode::Dpapi;
        let sealed = seal(&mode, b"svc\x00acct-a", b"payload").expect("seal");
        assert!(
            matches!(
                open(&mode, b"svc\x00acct-b", &sealed).err(),
                Some(CryptoError::SealFailed)
            ),
            "a DPAPI value relocated to a different coordinate must fail to open"
        );
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn dpapi_open_reports_a_value_sealed_without_entropy_as_unbound() {
        let ciphertext =
            stellar_agent_windows_identity::dpapi_protect(b"payload").expect("CryptProtectData");
        let sealed = Sealed {
            nonce: None,
            ciphertext,
        };
        let opened = open(&ProtectionMode::Dpapi, b"svc\x00acct", &sealed).expect("open");
        assert_eq!(opened.plaintext.as_slice(), b"payload");
        assert_eq!(opened.binding, EntryBinding::Unbound);
    }

    #[test]
    fn parse_env_key_accepts_32_bytes() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let encoded = URL_SAFE_NO_PAD.encode([0x11u8; 32]);
        let key = parse_env_key(&encoded).expect("valid key");
        assert_eq!(key.as_ref(), &[0x11u8; 32]);
    }

    #[test]
    fn parse_env_key_rejects_wrong_length() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let encoded = URL_SAFE_NO_PAD.encode([0x11u8; 16]);
        assert!(matches!(
            parse_env_key(&encoded),
            Err("decoded value must be exactly 32 bytes")
        ));
    }

    #[test]
    fn parse_env_key_rejects_invalid_base64() {
        assert!(matches!(
            parse_env_key("not valid base64!!"),
            Err("value is not valid URL-safe base64")
        ));
    }

    /// A 32-byte key in standard base64 with its `=` padding is refused with
    /// the padding cause and the expected length.
    #[test]
    fn parse_env_key_names_padding() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let padded = STANDARD.encode([0x33u8; 32]);
        assert!(padded.ends_with('=') && !padded.contains(['+', '/']));
        assert!(matches!(
            parse_env_key(&padded),
            Err("value has base64 padding; use URL-safe base64 without padding, 43 characters")
        ));
    }

    /// A padded key in the standard alphabet is refused with the padding
    /// cause, which names the expected length.
    #[test]
    fn parse_env_key_names_padding_before_the_alphabet() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let padded = STANDARD.encode([0xfbu8; 32]);
        assert!(padded.ends_with('=') && padded.contains(['+', '/']));
        assert!(matches!(
            parse_env_key(&padded),
            Err("value has base64 padding; use URL-safe base64 without padding, 43 characters")
        ));
    }

    /// A key in the standard alphabet without padding is refused with the
    /// alphabet cause.
    #[test]
    fn parse_env_key_names_the_standard_alphabet() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        let standard = STANDARD_NO_PAD.encode([0xfbu8; 32]);
        assert!(standard.contains(['+', '/']) && !standard.ends_with('='));
        assert!(matches!(
            parse_env_key(&standard),
            Err("value uses the standard base64 alphabet; use URL-safe base64 without padding")
        ));
    }
}
