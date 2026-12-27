//! Reproducible, single-manifest packages for publisher signatures.

use std::io;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use flate2::{Compression, write::GzEncoder};
use stellar_agent_toolsets::parse::{TOOLSET_MD_FILE_NAME, parse_toolset_md, read_toolset_md};

use crate::{
    CapabilitySet, ToolsetInstallError, extract, parse_version_str, requires_attestation,
    sha256_hex_of, signature, validate_package_name,
};

/// The manifest is public text and never executable.
const MANIFEST_MODE: u32 = 0o644;

/// The archive and its identity stay together until the signature is verified.
pub struct CheckedPackage<'a> {
    name: &'a str,
    version: &'a str,
    manifest: String,
    archive: Vec<u8>,
    shasum: String,
    capabilities: CapabilitySet,
}

/// The bytes and proofs accepted by [`crate::install_toolset`].
pub struct SignedPackage {
    /// The complete gzip member.
    pub archive: Vec<u8>,
    /// Lowercase SHA-256 of the archive.
    pub shasum: String,
    /// Publisher signature over the package identity.
    pub signature: [u8; 64],
    /// The public key that verified the signature.
    pub publisher: [u8; 32],
}

impl<'a> CheckedPackage<'a> {
    /// Reads the only file of a named, unlinked folder once.
    ///
    /// # Errors
    ///
    /// Refuses links, extra entries, unreadable input, and invalid packages.
    pub fn from_dir(dir: &'a Path, version: &'a str) -> Result<Self, ToolsetInstallError> {
        let name = dir.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            ToolsetInstallError::InvalidPackageName {
                detail: "give the named toolset folder, for example ./balance-reporter".into(),
            }
        })?;
        if extract::is_symlink_leaf(dir)? {
            return Err(ToolsetInstallError::InvalidSource {
                detail: "the source folder is a symbolic link. Use the real folder".into(),
            });
        }
        for entry in std::fs::read_dir(dir).map_err(ToolsetInstallError::from_io)? {
            let entry = entry.map_err(ToolsetInstallError::from_io)?;
            if entry.file_name() != TOOLSET_MD_FILE_NAME {
                let extra = stellar_agent_toolsets::sanitise_display(
                    &entry.file_name().to_string_lossy(),
                    crate::MAX_PATH_DISPLAY_CHARS,
                );
                return Err(ToolsetInstallError::InvalidSource {
                    detail: format!("remove extra entry '{extra}' from the source folder"),
                });
            }
        }
        Self::new(name, version, &read_toolset_md(dir)?)
    }

    /// Checks the identity and packs the exact bytes that passed validation.
    ///
    /// # Errors
    ///
    /// Refuses an invalid name, version, or manifest, or an archive write failure.
    pub fn new(
        name: &'a str,
        version: &'a str,
        manifest: &[u8],
    ) -> Result<Self, ToolsetInstallError> {
        validate_package_name(name)
            .map_err(|detail| ToolsetInstallError::InvalidPackageName { detail })?;
        parse_version_str(version)?;
        let toolset = parse_toolset_md(manifest, name)?;
        let archive = archive_manifest(name, manifest).map_err(ToolsetInstallError::from_io)?;
        let manifest = String::from_utf8(manifest.to_vec())
            .map_err(|_| stellar_agent_toolsets::ToolsetFormatError::NotUtf8)?;
        Ok(Self {
            name,
            version,
            manifest,
            shasum: sha256_hex_of(&archive),
            archive,
            capabilities: toolset.capabilities,
        })
    }

    /// The validated package name.
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// The validated version covered by the signature.
    pub fn version(&self) -> &'a str {
        self.version
    }

    /// The complete text packed into the archive, including the frontmatter.
    pub fn manifest(&self) -> &str {
        &self.manifest
    }

    /// The capabilities to show the publisher before signing.
    pub fn capabilities(&self) -> &CapabilitySet {
        &self.capabilities
    }

    /// Whether the installer requires an auditor by default.
    pub fn attestation_required(&self) -> bool {
        requires_attestation(&self.capabilities)
    }

    /// The checksum to show the publisher before signing.
    pub fn shasum(&self) -> &str {
        &self.shasum
    }

    /// Signs the checked archive and verifies the signature as the installer does.
    ///
    /// # Errors
    ///
    /// Returns [`ToolsetInstallError::SignatureInvalid`] if verification fails.
    pub fn sign(self, key: &SigningKey) -> Result<SignedPackage, ToolsetInstallError> {
        let publisher = key.verifying_key().to_bytes();
        let signature = key
            .sign(&signature::build_preimage(
                self.name,
                self.version,
                &self.shasum,
            ))
            .to_bytes();
        signature::verify_signature(
            self.name,
            self.version,
            &self.shasum,
            &signature,
            &publisher,
        )?;
        Ok(SignedPackage {
            archive: self.archive,
            shasum: self.shasum,
            signature,
            publisher,
        })
    }
}

pub(super) fn archive_manifest(name: &str, manifest: &[u8]) -> io::Result<Vec<u8>> {
    // Fresh headers leave tar owners and both timestamps at zero. No source path
    // or file metadata reaches gzip. One bounded manifest fits all archive limits.
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    let mut header = tar::Header::new_gnu();
    header.set_mode(MANIFEST_MODE);
    header.set_size(manifest.len() as u64);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    tar.append_data(
        &mut header,
        format!("{name}/{TOOLSET_MD_FILE_NAME}"),
        manifest,
    )?;
    tar.into_inner()?.finish()
}

/// Tries a forced payment toolset install under the lock contested by lease tests.
///
/// # Errors
///
/// Returns the lock, package, trust file, or installation error.
#[cfg(feature = "test-helpers")]
pub fn reinstall_payment_for_test(
    root: &Path,
    name: &str,
    pin_key: &crate::PinKey,
) -> Result<(), ToolsetInstallError> {
    use crate::{AUDITOR_TRUST_SET_FILE_NAME, InstallOptions, PUBLISHER_TRUST_SET_FILE_NAME};
    let lock = crate::lock_toolsets(root)?;
    let manifest = crate::manifest_for_test(name, &["sign-payment", "propose-transaction"]);
    let signed = CheckedPackage::new(name, "1.0.0", manifest.as_bytes())?
        .sign(&SigningKey::from_bytes(&[17; 32]))?;
    let trust = root.join(PUBLISHER_TRUST_SET_FILE_NAME);
    let auditors = root.join(AUDITOR_TRUST_SET_FILE_NAME);
    std::fs::write(
        &trust,
        stellar_strkey::ed25519::PublicKey(signed.publisher)
            .to_string()
            .as_str(),
    )
    .map_err(ToolsetInstallError::from_io)?;
    std::fs::write(&auditors, "").map_err(ToolsetInstallError::from_io)?;
    crate::install_toolset(
        name,
        "1.0.0",
        &signed.archive,
        &signed.shasum,
        &signed.signature,
        &signed.publisher,
        root,
        &trust,
        None,
        &auditors,
        &InstallOptions {
            force: true,
            override_attestation: true,
            ..InstallOptions::default()
        },
        &lock,
        pin_key,
    )
    .map(drop)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test fixture and archive assertions")]

    use super::*;
    use std::{
        fs,
        time::{Duration, UNIX_EPOCH},
    };

    #[test]
    fn archive_is_independent_of_source_metadata() {
        let root = tempfile::tempdir().unwrap();
        let copies = [("one", 10, 0o600), ("two", 20, 0o755)].map(|(copy, seconds, mode)| {
            let dir = root.path().join(copy).join("reader");
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join(TOOLSET_MD_FILE_NAME);
            fs::write(&path, crate::manifest_for_test("reader", &[])).unwrap();
            let file = fs::File::options().write(true).open(path).unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
                .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(mode))
                    .unwrap();
            }
            #[cfg(not(unix))]
            let _ = mode;
            CheckedPackage::from_dir(&dir, "1.0.0").unwrap().archive
        });
        assert_eq!(copies[0], copies[1]);
        let gzip = flate2::read::GzDecoder::new(copies[0].as_slice());
        let header = gzip.header().unwrap();
        assert_eq!(header.filename(), None);
        assert_eq!(header.mtime(), 0);
        let mut tar = tar::Archive::new(gzip);
        let mut entries = tar.entries().unwrap();
        let entry = entries.next().unwrap().unwrap();
        assert_eq!(entry.path().unwrap(), Path::new("reader/TOOLSET.md"));
        assert_eq!(entry.header().mode().unwrap(), 0o644);
        assert_eq!(entry.header().uid().unwrap(), 0);
        assert_eq!(entry.header().gid().unwrap(), 0);
        assert_eq!(entry.header().mtime().unwrap(), 0);
        assert!(entries.next().is_none());
    }
}
