//! Encryption of the stored values.
//!
//! Both modes authenticate a value and bind it to its service and account.
//! XChaCha20-Poly1305 takes the two as associated data, and DPAPI takes them as
//! entropy.
//!
//! DPAPI can also open a value that was sealed without entropy. Such a value is
//! not bound and opens under any entry. An ordinary read therefore attempts to
//! seal it again; an inspection leaves it.
//!
//! A failed decryption never says why, because the reason would describe data that
//! may be an attacker's.

use std::sync::Arc;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub(crate) const NONCE_LEN: usize = 24;

pub(crate) const KEY_LEN: usize = 32;

/// Why a value could not be sealed or opened.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// Encryption failed, or the value did not open: it is damaged, was sealed under
    /// another mode or key, or belongs to another entry. For DPAPI the user's master
    /// key can also be out of reach.
    #[error("seal/open operation failed (corrupt or tampered data, or a key mismatch)")]
    SealFailed,
    /// `CryptProtectData` failed. The user's DPAPI master key can be out of reach,
    /// for example in an SSH session with key authentication.
    #[error(
        "DPAPI CryptProtectData failed (error {code}) while writing headless-dpapi; if this session cannot access the user's DPAPI master key, try an interactive desktop logon, or configure STELLAR_AGENT_KEYRING_BACKEND=headless-env and STELLAR_AGENT_HEADLESS_KEYRING_KEY"
    )]
    DpapiProtectFailed {
        /// The Windows error code.
        code: u32,
    },
    /// DPAPI could not seal the value and gave no Windows error code.
    #[error("headless-dpapi could not protect the value")]
    DpapiProtectInternalFailure,
    /// [`ProtectionMode::Dpapi`] is used on another system than Windows.
    #[error("DPAPI protection mode is only available on Windows")]
    DpapiUnsupportedPlatform,
    /// The key is missing or malformed. No function returns it;
    /// [`crate::HeadlessKeyringInitError::InvalidEnvKey`] reports this case.
    #[error("headless keyring env-key: {0}")]
    InvalidEnvKey(&'static str),
}

/// How a [`crate::store::HeadlessStore`] protects its values.
#[derive(Clone)]
pub enum ProtectionMode {
    /// XChaCha20-Poly1305 with the operator's key, which is wiped when the last
    /// clone is dropped.
    EnvKey(Arc<Zeroizing<[u8; KEY_LEN]>>),
    /// DPAPI for the current Windows user. On another system no value can be sealed
    /// or opened.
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
    #[must_use]
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::EnvKey(_) => "headless-env",
            Self::Dpapi => "headless-dpapi",
        }
    }
}

pub(crate) struct Sealed {
    /// `None` for DPAPI, which keeps its own.
    pub(super) nonce: Option<[u8; NONCE_LEN]>,
    pub(super) ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryBinding {
    Bound,
    /// A DPAPI value sealed without entropy, which opens under any entry.
    Unbound,
}

pub(crate) struct Opened {
    pub(super) plaintext: Zeroizing<Vec<u8>>,
    pub(super) binding: EntryBinding,
}

/// Seals `plaintext` for the entry that `aad` names.
///
/// # Panics
///
/// Panics when the operating system's random generator fails.
pub(crate) fn seal(
    mode: &ProtectionMode,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Sealed, CryptoError> {
    match mode {
        ProtectionMode::EnvKey(key) => {
            // Borrowed, because a copy of the key would not be wiped.
            let cipher = XChaCha20Poly1305::new((&***key).into());
            let mut nonce_bytes = [0u8; NONCE_LEN];
            // 24 random bytes do not repeat in practice, so no counter is stored.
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

/// Opens a sealed value.
///
/// An [`EntryBinding::Unbound`] value can be moved to another entry until the caller
/// seals it again.
pub(crate) fn open(
    mode: &ProtectionMode,
    aad: &[u8],
    sealed: &Sealed,
) -> Result<Opened, CryptoError> {
    match mode {
        ProtectionMode::EnvKey(key) => {
            let nonce_bytes = sealed.nonce.ok_or(CryptoError::SealFailed)?;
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
        // A value sealed without entropy opens only this way.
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

/// Parses the key of `headless-env`: 32 bytes in URL-safe base64 without padding.
/// Whitespace around it is ignored.
///
/// # Errors
///
/// A text that names the cause and never repeats the value.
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

/// Names the cause for a value that does not decode. Key generators often add
/// padding or use the standard alphabet, so these two get their own text.
fn undecodable_key_detail(value: &str) -> &'static str {
    if value.ends_with('=') {
        "value has base64 padding; use URL-safe base64 without padding, 43 characters"
    } else if value.contains(['+', '/']) {
        "value uses the standard base64 alphabet; use URL-safe base64 without padding"
    } else {
        "value is not valid URL-safe base64"
    }
}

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
