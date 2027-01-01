//! The TLS certificate and key of a listener.
//!
//! There is no plaintext listener: a start without a usable pair refuses.
//! A running listener does not reload its pair, so a replaced certificate takes effect after a restart.
//!
//! # Configured and generated pairs
//!
//! [`select_tls`] chooses between the configured files and the generated, self-signed pair of [`provision_or_load`].
//!
//! # Pin, fingerprint and browser trust
//!
//! The SPKI pin is the SHA-256 of the leaf's `subjectPublicKeyInfo`, so it survives a renewal with the same key.
//! The fingerprint is the SHA-256 of the whole certificate; see [`ProvisionedTls::fingerprint_sha256_hex`].
//! The browser checks neither: it trusts a public CA, or a private CA or certificate that the operator installed.
//!
//! Issuance, renewal and TLS-terminating proxies are outside this module.

use std::fs;
use std::path::{Path, PathBuf};

use rcgen::{CertifiedKey, generate_simple_self_signed};
use sha2::{Digest as _, Sha256};
use stellar_agent_core::ApprovalFailure;
#[cfg(unix)]
use stellar_agent_core::constants::PRIVATE_DIR_MODE;
use stellar_agent_core::constants::PRIVATE_FILE_MODE;

/// Others may read the certificate, because the listener sends it to every client.
const CERT_FILE_MODE: u32 = 0o644;

/// Why a TLS pair cannot be served.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TlsProvisionError {
    /// A generated file or its folder could not be read or written, or the mode of a key file could not be read.
    #[error("remote-approval TLS I/O error: {kind:?}")]
    Io {
        /// The I/O error kind.
        kind: std::io::ErrorKind,
        /// The source error. It can name a path, so the display text omits it.
        #[source]
        source: std::io::Error,
    },

    /// The generated pair cannot be created or reused.
    ///
    /// Generation failed, `rp_id` is not a DNS name, or the stored certificate cannot be parsed.
    #[error("remote-approval TLS certificate provisioning failed: {detail}")]
    Generation {
        /// Non-secret diagnostic detail.
        detail: String,
    },

    /// Group or other users have access to the private-key file on Unix.
    ///
    /// Such a key may already be known to another local user, so the listener refuses to serve it.
    #[error(
        "remote-approval TLS private key at {path:?} has permissions {mode:o}, \
         which is looser than the required 0600; refusing to start"
    )]
    KeyPermissionsTooOpen {
        /// The key file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },

    /// The data directory of the wallet could not be determined.
    #[error("could not determine the remote-approval TLS state directory")]
    StateDirUnavailable,

    /// A certificate or key file cannot be used. Nothing is generated in its place.
    ///
    /// A generated pair with an unusable key also reports this, as `key_path`.
    #[error("remote-approval TLS {field} {problem}")]
    FileUnavailable {
        /// The configuration field that names the file.
        field: TlsFileField,
        /// What is wrong with it.
        problem: TlsFileProblem,
    },

    /// The key of the leaf certificate is not the pinned one.
    #[error("{}", ApprovalFailure::CertPinMismatch)]
    CertPinMismatch,
}

impl TlsProvisionError {
    /// The wallet error to report.
    ///
    /// A pin mismatch is `approval.cert_pin_mismatch` and an unusable file `approve.remote_tls_unavailable`.
    /// Every other variant is `internal.unexpected_state` naming `approve.remote_tls_provision_failed`.
    #[must_use]
    pub fn wallet_error(&self) -> stellar_agent_core::WalletError {
        use stellar_agent_core::{WalletError, error::InternalError};
        match self {
            Self::CertPinMismatch => WalletError::Approval(ApprovalFailure::CertPinMismatch),
            Self::FileUnavailable { .. } => {
                WalletError::Approval(ApprovalFailure::RemoteTlsUnavailable {
                    detail: self.to_string(),
                })
            }
            _ => WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("approve.remote_tls_provision_failed: {self}"),
            }),
        }
    }

    fn from_io(e: std::io::Error) -> Self {
        Self::Io {
            kind: e.kind(),
            source: e,
        }
    }
}

/// The configuration field that names a TLS file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsFileField {
    /// The PEM certificate chain, leaf first.
    CertPath,
    /// The PEM private key.
    KeyPath,
}

impl TlsFileField {
    #[must_use]
    fn as_str(self) -> &'static str {
        match self {
            Self::CertPath => "cert_path",
            Self::KeyPath => "key_path",
        }
    }
}

impl std::fmt::Display for TlsFileField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a TLS file cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsFileProblem {
    /// No file exists at the path, or the field is not set.
    Missing,
    /// The file cannot be read, or the key path is not a regular file.
    Unreadable,
    /// The certificate file holds no `CERTIFICATE` block.
    NoCertificate,
    /// The certificate file is not valid PEM, or its first certificate has an unexpected structure.
    MalformedCertificate,
    /// The certificate and key do not form a server configuration. It is always reported for `key_path`.
    InvalidPair,
}

impl std::fmt::Display for TlsFileProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "names no file",
            Self::Unreadable => "names a file that cannot be read",
            Self::NoCertificate => "names a file without a CERTIFICATE block",
            Self::MalformedCertificate => "names a file whose first certificate is malformed",
            Self::InvalidPair => "contains malformed PEM or does not match cert_path",
        })
    }
}

/// A certificate and key in PEM form, with the fingerprint of the certificate.
///
/// `Debug` redacts both PEM fields; the key is secret.
pub struct ProvisionedTls {
    /// PEM certificate chain, leaf first.
    pub cert_pem: Vec<u8>,
    /// PEM private key.
    pub key_pem: Vec<u8>,
    /// Lowercase-hex SHA-256 of the leaf's DER.
    ///
    /// The operator compares it over a separate channel before they trust a self-signed certificate
    /// on the approving device.
    pub fingerprint_sha256_hex: String,
}

impl std::fmt::Debug for ProvisionedTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionedTls")
            .field("cert_pem", &"[redacted]")
            .field("key_pem", &"[redacted]")
            .field("fingerprint_sha256_hex", &self.fingerprint_sha256_hex)
            .finish()
    }
}

/// The paths of the generated certificate and key of `profile_name`.
///
/// # Errors
///
/// Returns [`TlsProvisionError::StateDirUnavailable`] when the data directory cannot be determined.
pub fn tls_file_paths(profile_name: &str) -> Result<(PathBuf, PathBuf), TlsProvisionError> {
    let root = stellar_agent_core::profile::schema::canonical_data_root()
        .map_err(|_| TlsProvisionError::StateDirUnavailable)?;
    Ok(stellar_agent_core::profile::ownership::generated_tls_paths(
        &root,
        profile_name,
    ))
}

/// Loads the generated pair of `profile_name`, or generates a new one for `rp_id`.
///
/// It generates a pair when either file is missing, when the stored certificate does not name `rp_id`,
/// because a browser refuses a certificate for another host, and when the stored key belongs to another certificate,
/// because no listener can serve such a pair.
/// The new pair replaces the stored files and has a new fingerprint.
///
/// It returns a pair with a malformed key as it is. [`select_tls`] and the start of a listener refuse that pair.
///
/// A generated certificate is valid until the year 4096, the default of `rcgen`, so no expiry forces a renewal.
/// To replace the pair, for example after a key leak, delete both files and restart.
///
/// # Errors
///
/// - [`TlsProvisionError::KeyPermissionsTooOpen`] when both files exist and group or others have access to the key on Unix.
/// - [`TlsProvisionError::Generation`] when `rp_id` is not a DNS name, the stored certificate cannot be parsed,
///   or generation fails. The stored files stay as they are.
/// - [`TlsProvisionError::Io`] when a file cannot be read or written.
/// - [`TlsProvisionError::StateDirUnavailable`] when the data directory cannot be determined.
pub fn provision_or_load(
    profile_name: &str,
    rp_id: &str,
) -> Result<ProvisionedTls, TlsProvisionError> {
    let (cert_path, key_path) = tls_file_paths(profile_name)?;
    let name = rustls_pki_types::DnsName::try_from(rp_id)
        .map(rustls_pki_types::ServerName::DnsName)
        .map_err(|_| TlsProvisionError::Generation {
            detail: "remote_approval.rp_id is not a DNS name".to_owned(),
        })?;

    if cert_path.exists() && key_path.exists() {
        enforce_key_permissions(&key_path)?;
        let cert_pem = fs::read(&cert_path).map_err(TlsProvisionError::from_io)?;
        let key_pem = fs::read(&key_path).map_err(TlsProvisionError::from_io)?;
        let invalid = || TlsProvisionError::Generation {
            detail: format!(
                "the stored certificate at {} is not a valid certificate; \
                 remove it and its key to create a new pair",
                cert_path.display()
            ),
        };
        let leaf = served_leaf(&cert_pem).map_err(|_| invalid())?;
        let names_rp_id = names_host(&leaf, &name).map_err(|_| invalid())?;
        let stored = ProvisionedTls {
            fingerprint_sha256_hex: hex_sha256(&leaf),
            cert_pem,
            key_pem,
        };
        if names_rp_id && !matches!(rustls_config(&stored), Err(PairFault::Mismatch)) {
            return Ok(stored);
        }
    }

    let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec![rp_id.to_owned()])
        .map_err(|e| TlsProvisionError::Generation {
            detail: e.to_string(),
        })?;
    let cert_pem = cert.pem().into_bytes();
    let key_pem = signing_key.serialize_pem().into_bytes();
    let fingerprint_sha256_hex = hex_sha256(cert.der());

    persist_new_cert_and_key(&cert_path, &key_path, &cert_pem, &key_pem)?;

    Ok(ProvisionedTls {
        cert_pem,
        key_pem,
        fingerprint_sha256_hex,
    })
}

/// `Ok(false)` lets the caller replace the pair. An error means that `leaf` cannot be parsed,
/// so the caller refuses and the stored file stays.
fn names_host(
    leaf: &rustls_pki_types::CertificateDer<'_>,
    name: &rustls_pki_types::ServerName<'_>,
) -> Result<bool, rustls::Error> {
    use rustls::CertificateError::{NotValidForName, NotValidForNameContext};
    let leaf = rustls::server::ParsedCertificate::try_from(leaf)?;
    match rustls::client::verify_server_name(&leaf, name) {
        Ok(()) => Ok(true),
        Err(rustls::Error::InvalidCertificate(NotValidForName | NotValidForNameContext { .. })) => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Loads a configured pair whose leaf key must hash to `pin`, and never generates one.
///
/// It does not parse the key. [`select_tls`] and the start of a listener check that key and certificate form a pair.
///
/// # Errors
///
/// - [`TlsProvisionError::FileUnavailable`] when a file is missing or unreadable, or the certificate is malformed.
/// - [`TlsProvisionError::KeyPermissionsTooOpen`] when group or others have access to the key on Unix.
/// - [`TlsProvisionError::Io`] when the mode of the key file cannot be read.
/// - [`TlsProvisionError::CertPinMismatch`] when the leaf has another key.
pub fn load_pinned(
    cert_path: &Path,
    key_path: &Path,
    pin: &[u8; 32],
) -> Result<ProvisionedTls, TlsProvisionError> {
    let tls = load_configured(cert_path, key_path)?;
    verify_pin(&tls, pin)?;
    Ok(tls)
}

fn load_configured(cert_path: &Path, key_path: &Path) -> Result<ProvisionedTls, TlsProvisionError> {
    let cert_pem = read_configured(cert_path, TlsFileField::CertPath)?;
    let leaf = served_leaf(&cert_pem)?;
    leaf_spki(&leaf).ok_or_else(|| {
        file_problem(TlsFileField::CertPath, TlsFileProblem::MalformedCertificate)
    })?;
    let metadata = fs::metadata(key_path).map_err(|e| file_error(TlsFileField::KeyPath, &e))?;
    if !metadata.is_file() {
        return Err(file_problem(
            TlsFileField::KeyPath,
            TlsFileProblem::Unreadable,
        ));
    }
    enforce_key_permissions(key_path)?;
    let key_pem = read_configured(key_path, TlsFileField::KeyPath)?;
    Ok(ProvisionedTls {
        fingerprint_sha256_hex: hex_sha256(&leaf),
        cert_pem,
        key_pem,
    })
}

/// Guards against serving the signed origin with a key the owner did not approve.
pub(crate) fn verify_pin(tls: &ProvisionedTls, pin: &[u8; 32]) -> Result<(), TlsProvisionError> {
    let leaf = served_leaf(&tls.cert_pem)?;
    let spki = leaf_spki(&leaf).ok_or_else(|| {
        file_problem(TlsFileField::CertPath, TlsFileProblem::MalformedCertificate)
    })?;
    if Sha256::digest(spki).as_slice() != pin.as_slice() {
        return Err(TlsProvisionError::CertPinMismatch);
    }
    Ok(())
}

/// Selects the TLS pair of a profile and checks that it forms a server configuration.
///
/// Both configured paths select those files. With neither path, an unpinned listener uses the generated pair.
/// One path alone, or a `pin` without both paths, refuses.
///
/// # Errors
///
/// Returns the errors of [`load_pinned`] and [`provision_or_load`], or
/// [`TlsProvisionError::FileUnavailable`] for a missing path or an unusable pair.
pub async fn select_tls(
    profile_name: &str,
    config: &stellar_agent_core::profile::schema::RemoteApprovalConfig,
    pin: Option<&[u8; 32]>,
) -> Result<(ProvisionedTls, axum_server::tls_rustls::RustlsConfig), TlsProvisionError> {
    let tls = match (&config.cert_path, &config.key_path) {
        (Some(cert), Some(key)) => match pin {
            Some(pin) => load_pinned(cert, key, pin),
            None => load_configured(cert, key),
        },
        (None, None) if pin.is_none() => provision_or_load(profile_name, &config.rp_id),
        (None, _) => Err(file_problem(
            TlsFileField::CertPath,
            TlsFileProblem::Missing,
        )),
        (_, None) => Err(file_problem(TlsFileField::KeyPath, TlsFileProblem::Missing)),
    }?;
    let server = server_config(&tls)?;
    Ok((tls, server))
}

/// The only protocol a listener of this crate offers.
///
/// The `Host` check reads the HTTP/1.1 header, and HTTP/2 sends `:authority` instead.
/// A client that offers only `h2` fails the handshake.
const LISTENER_ALPN: &[&[u8]] = &[b"http/1.1"];

/// The server configuration of a listener. Every [`PairFault`] is reported as `InvalidPair` of `key_path`.
pub(crate) fn server_config(
    tls: &ProvisionedTls,
) -> Result<axum_server::tls_rustls::RustlsConfig, TlsProvisionError> {
    let config = rustls_config(tls)
        .map_err(|_| file_problem(TlsFileField::KeyPath, TlsFileProblem::InvalidPair))?;
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        std::sync::Arc::new(config),
    ))
}

/// Why a PEM pair forms no `rustls` configuration.
enum PairFault {
    /// The key is well formed and belongs to another certificate.
    Mismatch,
    /// The chain or the key is malformed, or `rustls` cannot use it.
    Unusable,
}

/// The `rustls` configuration of `tls` with [`LISTENER_ALPN`].
///
/// It is built here because `RustlsConfig::from_pem` always offers `h2`.
/// A `key_pem` without exactly one private key refuses.
fn rustls_config(tls: &ProvisionedTls) -> Result<rustls::ServerConfig, PairFault> {
    use rustls_pki_types::pem::PemObject as _;
    let chain = served_chain(&tls.cert_pem).map_err(|_| PairFault::Unusable)?;
    let mut keys = rustls_pki_types::PrivateKeyDer::pem_slice_iter(&tls.key_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| PairFault::Unusable)?;
    let key = match keys.pop() {
        Some(key) if keys.is_empty() => key,
        _ => return Err(PairFault::Unusable),
    };
    let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| PairFault::Unusable)?
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .map_err(|error| match error {
        rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) => {
            PairFault::Mismatch
        }
        _ => PairFault::Unusable,
    })?;
    config.alpn_protocols = LISTENER_ALPN
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    Ok(config)
}

/// The host and pin checks and [`server_config`] all parse PEM bytes with it, so the same bytes give the same leaf.
/// A section starts only at a line that begins with `-----BEGIN `.
fn served_chain(
    cert_pem: &[u8],
) -> Result<Vec<rustls_pki_types::CertificateDer<'static>>, rustls_pki_types::pem::Error> {
    use rustls_pki_types::pem::PemObject as _;
    rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem).collect()
}

fn served_leaf(
    cert_pem: &[u8],
) -> Result<rustls_pki_types::CertificateDer<'static>, TlsProvisionError> {
    served_chain(cert_pem)
        .map_err(|_| file_problem(TlsFileField::CertPath, TlsFileProblem::MalformedCertificate))?
        .into_iter()
        .next()
        .ok_or_else(|| file_problem(TlsFileField::CertPath, TlsFileProblem::NoCertificate))
}

fn read_configured(path: &Path, field: TlsFileField) -> Result<Vec<u8>, TlsProvisionError> {
    fs::read(path).map_err(|e| file_error(field, &e))
}

fn file_error(field: TlsFileField, error: &std::io::Error) -> TlsProvisionError {
    let problem = if error.kind() == std::io::ErrorKind::NotFound {
        TlsFileProblem::Missing
    } else {
        TlsFileProblem::Unreadable
    };
    file_problem(field, problem)
}

fn file_problem(field: TlsFileField, problem: TlsFileProblem) -> TlsProvisionError {
    TlsProvisionError::FileUnavailable { field, problem }
}

const DER_SEQUENCE: u8 = 0x30;
const DER_INTEGER: u8 = 0x02;
/// The tag of the optional explicit version in a `tbsCertificate`.
const DER_VERSION: u8 = 0xa0;
/// Most length octets accepted: four already exceed any certificate a listener serves.
const DER_LENGTH_OCTETS_MAX: usize = 4;

struct DerElement<'a> {
    contents: &'a [u8],
    encoding: &'a [u8],
}

/// Splits the element with `tag` off the start of `input` and returns it with the rest.
///
/// It refuses an indefinite or non-minimal length, which DER forbids, and contents that exceed `input`.
fn der_element(input: &[u8], tag: u8) -> Option<(DerElement<'_>, &[u8])> {
    let (&found, rest) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > DER_LENGTH_OCTETS_MAX || rest.len() < count {
            return None;
        }
        let (octets, rest) = rest.split_at(count);
        if octets.first() == Some(&0) {
            return None;
        }
        let length = octets.iter().try_fold(0usize, |acc, &octet| {
            acc.checked_mul(256)?.checked_add(usize::from(octet))
        })?;
        if length < 0x80 {
            return None;
        }
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (contents, after) = rest.split_at(length);
    let header = input.len() - rest.len();
    Some((
        DerElement {
            contents,
            encoding: &input[..header + length],
        },
        after,
    ))
}

/// The whole encoding of the `subjectPublicKeyInfo` of the certificate `der`.
///
/// Returns `None` when an element up to it has a wrong tag or length, or when bytes follow the certificate.
/// The contents of these elements are not checked, and fields after it are not read.
fn leaf_spki(der: &[u8]) -> Option<&[u8]> {
    let (certificate, trailing) = der_element(der, DER_SEQUENCE)?;
    if !trailing.is_empty() {
        return None;
    }
    let (tbs, _) = der_element(certificate.contents, DER_SEQUENCE)?;
    let mut fields = tbs.contents;
    if fields.first() == Some(&DER_VERSION) {
        fields = der_element(fields, DER_VERSION)?.1;
    }
    let (_serial, fields) = der_element(fields, DER_INTEGER)?;
    let (_signature, fields) = der_element(fields, DER_SEQUENCE)?;
    let (_issuer, fields) = der_element(fields, DER_SEQUENCE)?;
    let (_validity, fields) = der_element(fields, DER_SEQUENCE)?;
    let (_subject, fields) = der_element(fields, DER_SEQUENCE)?;
    let (spki, _) = der_element(fields, DER_SEQUENCE)?;
    Some(spki.encoding)
}

/// Writes each file atomically. On Unix the key has mode `0600` and a folder created here `0700`.
///
/// The certificate comes last, so a stop between the two writes leaves no certificate or the old one.
/// Two starts at the same time can leave files of different pairs. In each case the next start creates a new pair.
fn persist_new_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(), TlsProvisionError> {
    let parent = cert_path
        .parent()
        .ok_or(TlsProvisionError::StateDirUnavailable)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(PRIVATE_DIR_MODE)
            .create(parent)
            .map_err(TlsProvisionError::from_io)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent).map_err(TlsProvisionError::from_io)?;
    }

    write_atomic(key_path, key_pem, PRIVATE_FILE_MODE)?;
    write_atomic(cert_path, cert_pem, CERT_FILE_MODE)?;

    Ok(())
}

/// Replaces `path` atomically with `bytes`. On Unix `mode` is set before the content is
/// written, so a key is at no time readable to others.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), TlsProvisionError> {
    use std::io::Write as _;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(TlsProvisionError::from_io)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(TlsProvisionError::from_io)?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }

    tmp.write_all(bytes).map_err(TlsProvisionError::from_io)?;
    tmp.flush().map_err(TlsProvisionError::from_io)?;
    tmp.persist(path)
        .map_err(|e| TlsProvisionError::from_io(e.error))?;
    Ok(())
}

/// Refuses a key file that group or others can access. It checks nothing on other platforms than Unix.
fn enforce_key_permissions(key_path: &Path) -> Result<(), TlsProvisionError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = fs::metadata(key_path).map_err(TlsProvisionError::from_io)?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(TlsProvisionError::KeyPermissionsTooOpen {
                path: key_path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = key_path;
    }
    Ok(())
}

fn hex_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;
    use serial_test::serial;

    fn with_isolated_home<T>(f: impl FnOnce(&std::path::Path) -> T) -> T {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        f(dir.path())
    }

    #[test]
    #[serial]
    fn isolated_home_restores_previous_home_after_return_and_unwind() {
        let outer = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(outer.path());
        let previous = std::env::var_os("STELLAR_AGENT_HOME");
        for should_panic in [false, true] {
            let outcome = std::panic::catch_unwind(|| {
                with_isolated_home(|home| {
                    assert_ne!(home, outer.path());
                    assert_eq!(
                        stellar_agent_core::profile::schema::canonical_data_root().unwrap(),
                        home
                    );
                    if should_panic {
                        panic!("fixture closure unwinds");
                    }
                });
            });
            assert_eq!(outcome.is_err(), should_panic);
            assert_eq!(std::env::var_os("STELLAR_AGENT_HOME"), previous);
        }
    }

    #[test]
    #[serial]
    fn provisions_fresh_cert_and_key_with_0600_permissions() {
        with_isolated_home(|_home| {
            let provisioned = provision_or_load("test-profile-a", "wallet.internal").unwrap();
            assert!(!provisioned.cert_pem.is_empty());
            assert!(!provisioned.key_pem.is_empty());
            assert_eq!(provisioned.fingerprint_sha256_hex.len(), 64);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let (_, key_path) = tls_file_paths("test-profile-a").unwrap();
                let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, PRIVATE_FILE_MODE, "key file mode, got {mode:o}");
            }
        });
    }

    #[test]
    #[serial]
    fn reuses_existing_cert_and_key_across_calls() {
        with_isolated_home(|_home| {
            let (cert_path, key_path) = tls_file_paths("test-profile-b").unwrap();
            let first = provision_or_load("test-profile-b", "wallet.internal").unwrap();
            let second = provision_or_load("test-profile-b", "wallet.internal").unwrap();
            assert_eq!(first.fingerprint_sha256_hex, second.fingerprint_sha256_hex);
            assert_eq!(first.cert_pem, second.cert_pem);
            assert_eq!(first.key_pem, second.key_pem);
            assert_eq!(fs::read(&cert_path).unwrap(), first.cert_pem);
            assert_eq!(fs::read(&key_path).unwrap(), first.key_pem);
        });
    }

    /// A changed `rp_id` gets a new pair whose certificate names the new host.
    #[test]
    #[serial]
    fn a_changed_host_name_replaces_the_pair() {
        with_isolated_home(|_home| {
            let old = provision_or_load("renamed", "old.internal").unwrap();
            let new = provision_or_load("renamed", "new.internal").unwrap();
            assert_ne!(old.fingerprint_sha256_hex, new.fingerprint_sha256_hex);
            assert_ne!(old.key_pem, new.key_pem);
            let leaf = served_leaf(&new.cert_pem).unwrap();
            for (host, named) in [("new.internal", true), ("old.internal", false)] {
                let name = rustls_pki_types::ServerName::try_from(host).unwrap();
                assert_eq!(names_host(&leaf, &name).unwrap(), named, "{host}");
            }
            let (cert_path, key_path) = tls_file_paths("renamed").unwrap();
            assert_eq!(fs::read(&cert_path).unwrap(), new.cert_pem);
            assert_eq!(fs::read(&key_path).unwrap(), new.key_pem);
            assert!(server_config(&new).is_ok(), "the stored pair matches");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, PRIVATE_FILE_MODE, "key file mode, got {mode:o}");
            }
        });
    }

    /// A stored key of another certificate gets a new pair that a listener
    /// serves, and the next start keeps that pair.
    #[test]
    #[serial]
    fn a_key_of_another_certificate_replaces_the_pair() {
        with_isolated_home(|_home| {
            let old = provision_or_load("mixed", "wallet.internal").unwrap();
            let other = provision_or_load("other", "wallet.internal").unwrap();
            let (cert_path, key_path) = tls_file_paths("mixed").unwrap();
            fs::write(&key_path, &other.key_pem).unwrap();

            let new = provision_or_load("mixed", "wallet.internal").unwrap();
            assert!(server_config(&new).is_ok(), "the new pair matches");
            assert_ne!(new.fingerprint_sha256_hex, old.fingerprint_sha256_hex);
            assert_ne!(new.key_pem, other.key_pem);
            assert_eq!(fs::read(&cert_path).unwrap(), new.cert_pem);
            assert_eq!(fs::read(&key_path).unwrap(), new.key_pem);

            let kept = provision_or_load("mixed", "wallet.internal").unwrap();
            assert_eq!(kept.fingerprint_sha256_hex, new.fingerprint_sha256_hex);
        });
    }

    /// A stored key file with no key, a damaged key or two keys is no key of
    /// another certificate: the listener refuses it, and the files stay.
    #[test]
    #[serial]
    fn a_malformed_stored_key_refuses_and_stays() {
        with_isolated_home(|_home| {
            let stored = provision_or_load("damaged-key", "wallet.internal").unwrap();
            let (cert_path, key_path) = tls_file_paths("damaged-key").unwrap();
            for damaged in [
                b"not a key".to_vec(),
                b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_vec(),
                stored.key_pem.repeat(2),
            ] {
                fs::write(&key_path, &damaged).unwrap();
                let loaded = provision_or_load("damaged-key", "wallet.internal").unwrap();
                assert_eq!(
                    server_config(&loaded).unwrap_err().to_string(),
                    "remote-approval TLS key_path contains malformed PEM or does not match \
                     cert_path"
                );
                assert_eq!(fs::read(&key_path).unwrap(), damaged);
                assert_eq!(fs::read(&cert_path).unwrap(), stored.cert_pem);
            }
        });
    }

    /// A stored file that is no PEM, or whose block is no certificate, refuses
    /// with its path and stays, and so does an `rp_id` that is no DNS name.
    #[test]
    #[serial]
    fn an_invalid_stored_certificate_refuses_and_stays() {
        with_isolated_home(|_home| {
            let stored = provision_or_load("damaged", "wallet.internal").unwrap();
            let (cert_path, key_path) = tls_file_paths("damaged").unwrap();
            for damaged in [
                "not a certificate",
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            ] {
                fs::write(&cert_path, damaged).unwrap();
                let error = provision_or_load("damaged", "wallet.internal").unwrap_err();
                assert_eq!(
                    error.to_string(),
                    format!(
                        "remote-approval TLS certificate provisioning failed: the stored \
                         certificate at {} is not a valid certificate; remove it and its key \
                         to create a new pair",
                        cert_path.display()
                    )
                );
                assert_eq!(fs::read_to_string(&cert_path).unwrap(), damaged);
                assert_eq!(fs::read(&key_path).unwrap(), stored.key_pem);
            }
            fs::write(&cert_path, &stored.cert_pem).unwrap();
            let error = provision_or_load("damaged", "192.0.2.1").unwrap_err();
            assert!(
                error.to_string().contains("rp_id is not a DNS name"),
                "{error}"
            );
            assert_eq!(fs::read(&cert_path).unwrap(), stored.cert_pem);
        });
    }

    #[cfg(unix)]
    #[test]
    #[serial]
    fn refuses_to_start_when_existing_key_has_loose_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        with_isolated_home(|_home| {
            let _ = provision_or_load("test-profile-c", "wallet.internal").unwrap();
            let (_, key_path) = tls_file_paths("test-profile-c").unwrap();
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

            let err = provision_or_load("test-profile-c", "wallet.internal").unwrap_err();
            assert!(matches!(
                err,
                TlsProvisionError::KeyPermissionsTooOpen { .. }
            ));
        });
    }

    /// The pinned load, over certificates from the test generator.
    #[cfg(feature = "test-helpers")]
    mod pinned {
        use super::*;
        use crate::test_helpers::{PinnedLeaf, pinned_leaf};

        const HOST: &str = "approve.example.invalid";

        /// The DER of the first `CERTIFICATE` block of `pem`.
        fn der_of(pem: &str) -> Vec<u8> {
            served_leaf(pem.as_bytes()).unwrap().to_vec()
        }

        /// Writes `cert` and `key` into `dir`, the key at mode `0600`, and
        /// returns their paths.
        fn write_pair(dir: &Path, cert: &str, key: &str) -> (PathBuf, PathBuf) {
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");
            fs::write(&cert_path, cert).unwrap();
            fs::write(&key_path, key).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&key_path, fs::Permissions::from_mode(PRIVATE_FILE_MODE))
                    .unwrap();
            }
            (cert_path, key_path)
        }

        fn leaves() -> [(&'static str, PinnedLeaf); 2] {
            [
                ("P-256", pinned_leaf(HOST, &rcgen::PKCS_ECDSA_P256_SHA256)),
                ("Ed25519", pinned_leaf(HOST, &rcgen::PKCS_ED25519)),
            ]
        }

        /// The walked SPKI hashes to the pin rcgen derives from the key pair,
        /// for a single leaf and for a chain file whose leaf comes first.
        /// The load serves the whole file and fingerprints the leaf.
        #[test]
        fn spki_walk_matches_the_independent_spki() {
            for (label, leaf) in leaves() {
                for (form, pem) in [("leaf", leaf.cert_pem.clone()), ("chain", leaf.chain_pem())] {
                    let der = der_of(&pem);
                    let spki = leaf_spki(&der).unwrap();
                    assert_eq!(Sha256::digest(spki).as_slice(), leaf.pin, "{label} {form}");
                    let dir = tempfile::TempDir::new().unwrap();
                    let (cert_path, key_path) = write_pair(dir.path(), &pem, &leaf.key_pem);
                    let tls = load_pinned(&cert_path, &key_path, &leaf.pin).unwrap();
                    assert_eq!(tls.cert_pem, pem.as_bytes(), "{label} {form}");
                    assert_eq!(tls.key_pem, leaf.key_pem.as_bytes(), "{label} {form}");
                    assert_eq!(
                        tls.fingerprint_sha256_hex,
                        hex_sha256(&der),
                        "{label} {form}"
                    );
                }
                let issuer_first = format!("{}{}", leaf.issuer_pem, leaf.cert_pem);
                let issuer_der = der_of(&issuer_first);
                let issuer_spki = leaf_spki(&issuer_der).unwrap();
                assert_ne!(Sha256::digest(issuer_spki).as_slice(), leaf.pin, "{label}");
            }
        }

        /// The minimal DER length octets of `length`.
        fn length_octets(length: usize) -> Vec<u8> {
            if length < 0x80 {
                return vec![u8::try_from(length).unwrap()];
            }
            let octets: Vec<u8> = length
                .to_be_bytes()
                .into_iter()
                .skip_while(|&b| b == 0)
                .collect();
            let mut out = vec![0x80 | u8::try_from(octets.len()).unwrap()];
            out.extend(octets);
            out
        }

        /// The minimal DER encoding of `tag` over `contents`.
        fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            out.extend(length_octets(contents.len()));
            out.extend_from_slice(contents);
            out
        }

        /// The header length and contents length of the element at the
        /// start of `der`, read without the walk's checks.
        fn header(der: &[u8]) -> (usize, usize) {
            if der[1] < 0x80 {
                return (2, usize::from(der[1]));
            }
            let count = usize::from(der[1] & 0x7f);
            let length = der[2..2 + count]
                .iter()
                .fold(0usize, |acc, &b| acc * 256 + usize::from(b));
            (2 + count, length)
        }

        /// A certificate taken apart: the whole encodings of the
        /// `tbsCertificate` fields, and the bytes after `tbsCertificate`.
        #[derive(Clone)]
        struct Parts {
            fields: Vec<Vec<u8>>,
            after_tbs: Vec<u8>,
        }

        impl Parts {
            fn of(der: &[u8]) -> Self {
                let (cert_header, cert_length) = header(der);
                let contents = &der[cert_header..cert_header + cert_length];
                let (tbs_header, tbs_length) = header(contents);
                let mut rest = &contents[tbs_header..tbs_header + tbs_length];
                let after_tbs = contents[tbs_header + tbs_length..].to_vec();
                let mut fields = Vec::new();
                while !rest.is_empty() {
                    let (h, l) = header(rest);
                    fields.push(rest[..h + l].to_vec());
                    rest = &rest[h + l..];
                }
                Self { fields, after_tbs }
            }

            /// The certificate with `tbs_tag` and `cert_tag`, minimal lengths.
            fn build_with(&self, tbs_tag: u8, cert_tag: u8) -> Vec<u8> {
                let mut contents = tlv(tbs_tag, &self.fields.concat());
                contents.extend_from_slice(&self.after_tbs);
                tlv(cert_tag, &contents)
            }

            fn build(&self) -> Vec<u8> {
                self.build_with(0x30, 0x30)
            }
        }

        /// The walk refuses each shape other than a minimal definite
        /// certificate with the expected tags and nothing after it.
        #[test]
        fn spki_walk_refuses_every_other_shape() {
            let leaf = pinned_leaf(HOST, &rcgen::PKCS_ECDSA_P256_SHA256);
            let der = der_of(&leaf.cert_pem);
            let parts = Parts::of(&der);
            assert_eq!(
                parts.build(),
                der,
                "the generated certificate is minimal DER"
            );
            assert_eq!(
                parts.fields[0][0], DER_VERSION,
                "the leaf names its version"
            );
            assert!(parts.fields.len() >= 7);
            assert!(leaf_spki(&der).is_some());

            let mut shapes: Vec<(String, Vec<u8>)> = Vec::new();
            for tag in [0x31, 0x04, 0xa0] {
                let mut certificate = der.clone();
                certificate[0] = tag;
                shapes.push((format!("Certificate tag {tag:#04x}"), certificate));
                shapes.push((
                    format!("tbsCertificate tag {tag:#04x}"),
                    parts.build_with(tag, 0x30),
                ));
            }
            for (index, name) in [
                "version",
                "serialNumber",
                "signature",
                "issuer",
                "validity",
                "subject",
                "subjectPublicKeyInfo",
            ]
            .into_iter()
            .enumerate()
            {
                let mut changed = parts.clone();
                changed.fields[index][0] = 0x04;
                shapes.push((format!("{name} tag"), changed.build()));
            }

            let (cert_header, cert_length) = header(&der);
            let mut indefinite = vec![0x30, 0x80];
            indefinite.extend_from_slice(&der[cert_header..cert_header + cert_length]);
            indefinite.extend_from_slice(&[0, 0]);
            shapes.push(("indefinite Certificate length".to_owned(), indefinite));
            let mut changed = parts.clone();
            let subject = changed.fields[5].clone();
            let (h, l) = header(&subject);
            let mut indefinite_subject = vec![subject[0], 0x80];
            indefinite_subject.extend_from_slice(&subject[h..h + l]);
            indefinite_subject.extend_from_slice(&[0, 0]);
            changed.fields[5] = indefinite_subject;
            shapes.push(("indefinite subject length".to_owned(), changed.build()));

            let mut padded = vec![0x30, 0x80 | u8::try_from(cert_header - 1).unwrap(), 0];
            padded.extend_from_slice(&der[2..]);
            shapes.push(("leading zero length octet".to_owned(), padded));
            let mut changed = parts.clone();
            let serial = changed.fields[1].clone();
            assert!(serial[1] < 0x80, "the serial number has a short length");
            let mut long_serial = vec![serial[0], 0x81, serial[1]];
            long_serial.extend_from_slice(&serial[2..]);
            changed.fields[1] = long_serial;
            shapes.push(("long form of a short length".to_owned(), changed.build()));
            let mut five_octets = vec![0x30, 0x85, 0, 0, 0];
            five_octets.extend_from_slice(&der[2..]);
            shapes.push(("five length octets".to_owned(), five_octets));

            let mut longer = vec![0x30];
            longer.extend(length_octets(cert_length + 1));
            longer.extend_from_slice(&der[cert_header..]);
            shapes.push(("Certificate length past the input".to_owned(), longer));
            let mut changed = parts.clone();
            let spki_index = 6;
            changed.fields.truncate(spki_index + 1);
            let spki = changed.fields[spki_index].clone();
            let mut past = spki.clone();
            assert!(past[1] < 0x7f, "the P-256 key info has a short length");
            past[1] += 1;
            changed.fields[spki_index] = past;
            shapes.push((
                "subjectPublicKeyInfo length past tbsCertificate".to_owned(),
                changed.build(),
            ));

            shapes.push(("truncated".to_owned(), der[..der.len() - 1].to_vec()));
            let mut trailing = der.clone();
            trailing.push(0);
            shapes.push(("one trailing byte".to_owned(), trailing));
            let mut second = der.clone();
            second.extend_from_slice(&der);
            shapes.push(("a second certificate in one block".to_owned(), second));
            shapes.push(("empty".to_owned(), Vec::new()));

            for (label, shape) in shapes {
                assert!(leaf_spki(&shape).is_none(), "{label}");
            }

            let dir = tempfile::TempDir::new().unwrap();
            let (cert_path, key_path) = write_pair(
                dir.path(),
                "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
                &leaf.key_pem,
            );
            assert!(matches!(
                load_pinned(&cert_path, &key_path, &leaf.pin),
                Err(TlsProvisionError::FileUnavailable {
                    field: TlsFileField::CertPath,
                    problem: TlsFileProblem::MalformedCertificate,
                })
            ));
        }

        /// A leaf of another key refuses with the pin mismatch code and its
        /// message, and returns no certificate.
        #[test]
        fn signed_origin_refuses_cert_pin_mismatch() {
            let served = pinned_leaf(HOST, &rcgen::PKCS_ECDSA_P256_SHA256);
            let signed = pinned_leaf(HOST, &rcgen::PKCS_ECDSA_P256_SHA256);
            assert_ne!(served.pin, signed.pin);
            let dir = tempfile::TempDir::new().unwrap();
            for pem in [served.cert_pem.clone(), served.chain_pem()] {
                let (cert_path, key_path) = write_pair(dir.path(), &pem, &served.key_pem);
                let error = load_pinned(&cert_path, &key_path, &signed.pin).unwrap_err();
                assert!(matches!(error, TlsProvisionError::CertPinMismatch));
                let failure = error.wallet_error();
                assert_eq!(failure.code(), "approval.cert_pin_mismatch");
                assert_eq!(
                    error.to_string(),
                    "The served certificate does not match the owner-signed pin; install the pinned certificate or sign a new pin."
                );
                assert_eq!(error.to_string(), failure.to_string());
            }
            let (cert_path, key_path) = write_pair(dir.path(), &signed.issuer_pem, &signed.key_pem);
            assert!(matches!(
                load_pinned(&cert_path, &key_path, &signed.pin),
                Err(TlsProvisionError::CertPinMismatch)
            ));
        }

        /// The pin check reads the leaf the listener presents. In a file of
        /// one prefix byte, the pinned certificate, then another
        /// certificate, the server's chain starts with the other
        /// certificate, so the signed pin refuses with that certificate's
        /// key, and the other certificate's own pin loads, fingerprints it,
        /// and builds the server.
        #[test]
        fn signed_origin_pin_names_the_leaf_the_listener_presents() {
            let signed = pinned_leaf(HOST, &rcgen::PKCS_ECDSA_P256_SHA256);
            let other = pinned_leaf(HOST, &rcgen::PKCS_ECDSA_P256_SHA256);
            assert_ne!(signed.pin, other.pin);
            let dir = tempfile::TempDir::new().unwrap();
            for prefix in [" ", "#"] {
                let crafted = format!("{prefix}{}{}", signed.cert_pem, other.cert_pem);
                let (cert_path, key_path) = write_pair(dir.path(), &crafted, &other.key_pem);
                assert!(
                    matches!(
                        load_pinned(&cert_path, &key_path, &signed.pin),
                        Err(TlsProvisionError::CertPinMismatch)
                    ),
                    "prefix {prefix:?}"
                );
                let tls = load_pinned(&cert_path, &key_path, &other.pin).unwrap();
                assert_eq!(
                    tls.fingerprint_sha256_hex,
                    hex_sha256(&der_of(&other.cert_pem)),
                    "prefix {prefix:?}"
                );
                assert!(server_config(&tls).is_ok(), "prefix {prefix:?}");
            }
        }

        /// Each missing, unreadable or certificate-less file names its field
        /// and refuses; no certificate is generated under the state
        /// directory.
        #[test]
        #[serial]
        fn signed_origin_refuses_missing_pem_without_fallback() {
            with_isolated_home(|home| {
                let leaf = pinned_leaf(HOST, &rcgen::PKCS_ECDSA_P256_SHA256);
                let dir = tempfile::TempDir::new().unwrap();
                let (cert_path, key_path) = write_pair(dir.path(), &leaf.cert_pem, &leaf.key_pem);
                let absent = dir.path().join("absent.pem");
                let directory = dir.path().join("directory.pem");
                std::fs::create_dir(&directory).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
                }
                let no_block = dir.path().join("no-block.pem");
                fs::write(&no_block, leaf.key_pem.as_bytes()).unwrap();
                let cases = [
                    (
                        &absent,
                        &key_path,
                        TlsFileField::CertPath,
                        TlsFileProblem::Missing,
                    ),
                    (
                        &cert_path,
                        &absent,
                        TlsFileField::KeyPath,
                        TlsFileProblem::Missing,
                    ),
                    (
                        &directory,
                        &key_path,
                        TlsFileField::CertPath,
                        TlsFileProblem::Unreadable,
                    ),
                    (
                        &cert_path,
                        &directory,
                        TlsFileField::KeyPath,
                        TlsFileProblem::Unreadable,
                    ),
                    (
                        &no_block,
                        &key_path,
                        TlsFileField::CertPath,
                        TlsFileProblem::NoCertificate,
                    ),
                ];
                for (cert, key, field, problem) in cases {
                    let error = load_pinned(cert, key, &leaf.pin).unwrap_err();
                    match &error {
                        TlsProvisionError::FileUnavailable {
                            field: named,
                            problem: found,
                        } => assert_eq!((*named, *found), (field, problem), "{error}"),
                        other => panic!("{field} {problem:?}: {other:?}"),
                    }
                    assert!(error.to_string().contains(field.as_str()), "{error}");
                    assert_eq!(
                        error.wallet_error().code(),
                        "approve.remote_tls_unavailable"
                    );
                }
                let (generated_cert, generated_key) = tls_file_paths("default").unwrap();
                assert!(generated_cert.starts_with(home));
                assert!(!home.join("remote-approval-tls").exists());
                assert!(!generated_cert.exists() && !generated_key.exists());
            });
        }

        /// A key file other users can read refuses as a generated key does.
        #[cfg(unix)]
        #[test]
        fn signed_origin_keeps_key_permission_refusal() {
            use std::os::unix::fs::PermissionsExt as _;
            let leaf = pinned_leaf(HOST, &rcgen::PKCS_ECDSA_P256_SHA256);
            let dir = tempfile::TempDir::new().unwrap();
            let (cert_path, key_path) = write_pair(dir.path(), &leaf.cert_pem, &leaf.key_pem);
            assert!(load_pinned(&cert_path, &key_path, &leaf.pin).is_ok());
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                load_pinned(&cert_path, &key_path, &leaf.pin),
                Err(TlsProvisionError::KeyPermissionsTooOpen { mode: 0o644, .. })
            ));
        }
    }
}
