//! SHA-256 checks of toolset packages.

use std::io::Read;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{MAX_PACKAGE_BYTES, ToolsetInstallError};

/// Returns the SHA-256 of `data` as 64 lowercase hex characters.
pub fn sha256_hex_of(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Refuses a source that is longer than [`MAX_PACKAGE_BYTES`], after reading at
/// most one byte more.
pub(crate) fn read_capped(reader: impl Read) -> Result<Vec<u8>, ToolsetInstallError> {
    stellar_agent_core::audit_log::verify::read_bounded(reader, MAX_PACKAGE_BYTES as u64)
        .map_err(ToolsetInstallError::from_io)?
        .ok_or(ToolsetInstallError::PackageTooLarge {
            cap: MAX_PACKAGE_BYTES,
        })
}

/// Reads a package and checks its SHA-256 against `expected_hex`.
///
/// Extract from the returned buffer and do not read the source again. The source
/// could change between the hash check and a second read.
pub(crate) fn read_and_verify_hash(
    reader: impl Read,
    expected_hex: &str,
) -> Result<Vec<u8>, ToolsetInstallError> {
    let buf = read_capped(reader)?;
    let computed_hex = sha256_hex_of(&buf);

    // The hash is public, so nothing depends on the constant-time comparison.
    let matches = bool::from(computed_hex.as_bytes().ct_eq(expected_hex.as_bytes()));

    if !matches {
        return Err(ToolsetInstallError::HashMismatch);
    }

    Ok(buf)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use sha2::{Digest, Sha256};

    use super::*;

    fn sha256_hex(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        hex::encode(h.finalize())
    }

    #[test]
    fn correct_hash_succeeds() {
        let data = b"hello toolset package";
        let hex = sha256_hex(data);
        let buf = read_and_verify_hash(data.as_ref(), &hex).unwrap();
        assert_eq!(buf, data.as_slice());
    }

    #[test]
    fn reader_error_is_preserved() {
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("read failed"))
            }
        }
        let error = read_and_verify_hash(Broken, &"a".repeat(64)).unwrap_err();
        assert_eq!(error.to_string(), "i/o error: read failed");
    }

    #[test]
    fn wrong_hash_returns_mismatch() {
        let data = b"hello toolset package";
        let wrong_hex = "a".repeat(64);
        let err = read_and_verify_hash(data.as_ref(), &wrong_hex).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::HashMismatch),
            "expected HashMismatch, got: {err:?}"
        );
    }

    #[test]
    fn package_too_large_returns_error() {
        // Create a reader that would deliver more than MAX_PACKAGE_BYTES.
        // We use a slice just over the cap.
        let big = vec![0u8; MAX_PACKAGE_BYTES + 2];
        let correct_hex = sha256_hex(&big); // won't matter; size check is first
        let mut reader = std::io::Cursor::new(big);
        let err = read_and_verify_hash(&mut reader, &correct_hex).unwrap_err();
        assert_eq!(reader.position(), (MAX_PACKAGE_BYTES + 1) as u64);
        assert!(
            matches!(err, ToolsetInstallError::PackageTooLarge { .. }),
            "expected PackageTooLarge, got: {err:?}"
        );
    }

    #[test]
    fn exact_max_size_succeeds() {
        let data = vec![0u8; MAX_PACKAGE_BYTES];
        let hex = sha256_hex(&data);
        let buf = read_and_verify_hash(data.as_slice(), &hex).unwrap();
        assert_eq!(buf.len(), MAX_PACKAGE_BYTES);
    }
}
