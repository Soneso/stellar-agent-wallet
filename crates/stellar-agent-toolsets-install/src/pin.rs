//! The authenticated install record of a toolset.
//!
//! The record is stored as `<toolsets_root>/<package>/.stellar-agent-toolset-pin.json`:
//! the record fields, the format version `v` and a `tag` of 64 lowercase hex
//! characters. The tag is an HMAC-SHA256 under the installation's [`PinKey`], so
//! write access to the toolsets directory is not enough to forge a record.

use std::io::Write;
use std::path::{Path, PathBuf};

use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use stellar_agent_core::hex::is_lower_hex;
use stellar_agent_toolsets::CapabilitySet;
use stellar_agent_toolsets::parse::MAX_FILE_BYTES;
use zeroize::Zeroizing;

use stellar_agent_core::approval::toolset_grant::{
    TOOLSET_INSTALL_ID_HEX_LEN, TOOLSET_PACKAGE_SHASUM_HEX_LEN,
};
use stellar_agent_core::audit_log::outbox::{sync_file, sync_parent_dir};
use stellar_agent_core::regular_file::{FinalLink, RegularFileError, read_regular_file};

use crate::error::PIN_RECORD_REMEDY;
use crate::{MAX_PACKAGE_NAME_LEN, ToolsetInstallError, validate_package_name};

pub(crate) const PIN_FILE_NAME: &str = ".stellar-agent-toolset-pin.json";

/// Maximum size of a stored pin record in bytes (2 MiB).
///
/// The limit admits every record that an install writes. The one long field is
/// `allowed_tools`, which comes from a `TOOLSET.md` of at most
/// [`MAX_FILE_BYTES`]. In the worst case, a tool name of one character takes 2
/// bytes there with its separator. In the record it takes 14: escaped, quoted and
/// on a line of its own. The factor 8 instead of 7 leaves room for the short
/// fields.
const MAX_PIN_RECORD_BYTES: u64 = 8 * MAX_FILE_BYTES;

/// Format version of a stored record, which [`PIN_TAG_DOMAIN`] also names.
const PIN_RECORD_VERSION: u32 = 3;

/// Label that starts the tagged bytes.
const PIN_TAG_DOMAIN: &[u8] = b"stellar-agent-toolset-pin:v3";

type HmacSha256 = Hmac<Sha256>;

/// The key that authenticates the pin records of an installation.
///
/// Every profile uses the same key, because the profiles share the toolsets
/// directory. The bytes are wiped on drop, and `Debug` does not print them.
#[derive(Clone)]
pub struct PinKey(Zeroizing<[u8; 32]>);

impl PinKey {
    /// Wraps the key bytes read from the keyring.
    #[must_use]
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for PinKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinKey([REDACTED])")
    }
}

/// What an install recorded about a toolset.
///
/// In production builds, other crates get a record only from [`read_pin`], which
/// verifies its tag. Its fields are therefore those that an install wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ToolsetPinRecord {
    /// Package name, which is also the name of the toolset directory.
    pub package: String,

    /// Installed version, as SemVer text.
    pub version: String,

    /// SHA-256 of the package file as 64 lowercase hex characters.
    ///
    /// The package file is not kept, so this value cannot be checked again.
    pub shasum: String,

    /// Publisher key as a G-strkey.
    pub(super) publisher: String,

    /// Install time in UTC, such as `2026-01-31T12:00:00Z`.
    ///
    /// The runtime honors only first-invoke grants issued after this second.
    pub installed_at: String,

    /// Capabilities that the verified manifest declares.
    pub capabilities: CapabilitySet,

    /// Tool names from the manifest's `allowed-tools`.
    ///
    /// A list that is not empty narrows the capabilities to these tools. An empty
    /// list narrows nothing.
    pub allowed_tools: Vec<String>,

    /// SHA-256 of the package's `TOOLSET.md` as 64 lowercase hex characters.
    ///
    /// The runtime refuses a toolset whose installed file has another digest. The
    /// digest covers only this file, not the other files of the package.
    pub toolset_md_shasum: String,

    /// Random identity of this install, as 32 lowercase hex characters.
    pub install_id: String,
}

impl ToolsetPinRecord {
    #[must_use]
    fn pin_path(&self, toolsets_root: &Path) -> PathBuf {
        toolsets_root.join(&self.package).join(PIN_FILE_NAME)
    }

    /// Constructs a `ToolsetPinRecord` for use in tests and integration fixtures.
    ///
    /// This constructor exists because `ToolsetPinRecord` is `#[non_exhaustive]`:
    /// struct expressions are only legal within the defining crate.  External
    /// test code (e.g. sibling runtime-layer unit tests) needs a way to build a
    /// pin without going through the full install pipeline.
    ///
    /// Only available under `#[cfg(any(test, feature = "test-helpers"))]`, not
    /// reachable from production binaries.
    ///
    /// # Examples
    ///
    /// ```rust,ignore
    /// // Available in test builds or with the "test-helpers" feature.
    /// use stellar_agent_toolsets::CapabilitySet;
    /// use stellar_agent_toolsets_install::ToolsetPinRecord;
    ///
    /// let pin = ToolsetPinRecord::build_for_test(
    ///     "my-toolset",
    ///     "1.0.0",
    ///     &"a".repeat(64),
    ///     "GABC...",
    ///     "2026-06-12T00:00:00Z",
    ///     CapabilitySet::empty(),
    ///     vec![],
    ///     "b".repeat(64),
    ///     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    /// );
    /// ```
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn build_for_test(
        package: impl Into<String>,
        version: impl Into<String>,
        shasum: impl Into<String>,
        publisher: impl Into<String>,
        installed_at: impl Into<String>,
        capabilities: stellar_agent_toolsets::CapabilitySet,
        allowed_tools: Vec<String>,
        toolset_md_shasum: impl Into<String>,
        install_id: impl Into<String>,
    ) -> Self {
        Self {
            package: package.into(),
            version: version.into(),
            shasum: shasum.into(),
            publisher: publisher.into(),
            installed_at: installed_at.into(),
            capabilities,
            allowed_tools,
            toolset_md_shasum: toolset_md_shasum.into(),
            install_id: install_id.into(),
        }
    }
}

#[derive(Serialize)]
struct StoredPinOut<'a> {
    v: u32,
    #[serde(flatten)]
    record: &'a ToolsetPinRecord,
    tag: String,
}

/// Missing fields are accepted here, so that a record of an earlier format is
/// refused as unverifiable and not as malformed.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StoredPin {
    v: Option<u32>,
    package: String,
    version: String,
    shasum: String,
    publisher: String,
    installed_at: String,
    capabilities: CapabilitySet,
    allowed_tools: Vec<String>,
    toolset_md_shasum: Option<String>,
    install_id: Option<String>,
    tag: Option<String>,
}

/// Feeds a field behind its length as a big-endian `u32`, or returns `None` when
/// the length does not fit.
fn put_bytes(mac: &mut HmacSha256, bytes: &[u8]) -> Option<()> {
    let len = u32::try_from(bytes.len()).ok()?;
    mac.update(&len.to_be_bytes());
    mac.update(bytes);
    Some(())
}

fn put_count(mac: &mut HmacSha256, count: usize) -> Option<()> {
    let count = u32::try_from(count).ok()?;
    mac.update(&count.to_be_bytes());
    Some(())
}

/// Computes the tag of a record.
///
/// The tag covers [`PIN_TAG_DOMAIN`] and then each record field in declaration
/// order. Texts are prefixed by their byte length and lists by their element
/// count, so moving bytes between fields changes the tag.
///
/// Returns `None` when a length or a count does not fit a `u32`.
fn tag_mac(record: &ToolsetPinRecord, key: &PinKey) -> Option<HmacSha256> {
    let mut mac = HmacSha256::new_from_slice(key.0.as_ref()).ok()?;
    mac.update(PIN_TAG_DOMAIN);
    put_bytes(&mut mac, record.package.as_bytes())?;
    put_bytes(&mut mac, record.version.as_bytes())?;
    put_bytes(&mut mac, record.shasum.as_bytes())?;
    put_bytes(&mut mac, record.publisher.as_bytes())?;
    put_bytes(&mut mac, record.installed_at.as_bytes())?;
    put_count(&mut mac, record.capabilities.len())?;
    for capability in record.capabilities.iter() {
        put_bytes(&mut mac, capability.to_string().as_bytes())?;
    }
    put_count(&mut mac, record.allowed_tools.len())?;
    for tool in &record.allowed_tools {
        put_bytes(&mut mac, tool.as_bytes())?;
    }
    put_bytes(&mut mac, record.toolset_md_shasum.as_bytes())?;
    put_bytes(&mut mac, record.install_id.as_bytes())?;
    Some(mac)
}

fn encode_pin(record: &ToolsetPinRecord, key: &PinKey) -> Result<String, ToolsetInstallError> {
    let tag = tag_mac(record, key)
        .ok_or_else(|| {
            ToolsetInstallError::from_io(std::io::Error::other(
                "pin record field exceeds the encodable length",
            ))
        })?
        .finalize()
        .into_bytes();
    let stored = StoredPinOut {
        v: PIN_RECORD_VERSION,
        record,
        tag: hex::encode(tag),
    };
    serde_json::to_string_pretty(&stored)
        .map_err(|e| ToolsetInstallError::from_io(std::io::Error::other(e.to_string())))
}

/// Writes a tagged record below `toolsets_root` and syncs it to disk.
///
/// An install passes its staging directory. The temporary file lies there too, so
/// that the rename stays on one file system.
pub(crate) fn write_pin_atomic(
    record: &ToolsetPinRecord,
    toolsets_root: &Path,
    key: &PinKey,
) -> Result<(), ToolsetInstallError> {
    let json = encode_pin(record, key)?;

    let target_path = record.pin_path(toolsets_root);

    let tmp =
        tempfile::NamedTempFile::new_in(toolsets_root).map_err(ToolsetInstallError::from_io)?;
    {
        let mut writer = std::io::BufWriter::new(tmp.as_file());
        writer
            .write_all(json.as_bytes())
            .map_err(ToolsetInstallError::from_io)?;
        writer.flush().map_err(ToolsetInstallError::from_io)?;
    }
    sync_file(tmp.as_file(), &target_path).map_err(ToolsetInstallError::from_io)?;

    tmp.persist(&target_path).map_err(|e| {
        // Dropping the rest of `e` deletes the temporary file.
        ToolsetInstallError::from_io(e.error)
    })?;
    sync_parent_dir(&target_path).map_err(ToolsetInstallError::from_io)
}

/// Writes `record` as an installed toolset's pin record, tagged under `key`,
/// creating `<toolsets_root>/<package>/` first.
///
/// Test fixtures use it to set up an installed toolset without the install
/// pipeline.  Only available under `#[cfg(any(test, feature = "test-helpers"))]`.
///
/// # Errors
///
/// - [`ToolsetInstallError::Io`]: the directory or the record cannot be written.
#[cfg(any(test, feature = "test-helpers"))]
pub fn write_pin_for_test(
    record: &ToolsetPinRecord,
    toolsets_root: &Path,
    key: &PinKey,
) -> Result<(), ToolsetInstallError> {
    std::fs::create_dir_all(toolsets_root.join(&record.package))
        .map_err(ToolsetInstallError::from_io)?;
    write_pin_atomic(record, toolsets_root, key)
}

/// Builds the manifest shared by installation and lease fixtures.
#[cfg(any(test, feature = "test-helpers"))]
pub fn manifest_for_test(package: &str, capabilities: &[&str]) -> String {
    format!(
        "---\nname: {package}\ndescription: test toolset.\nmetadata:\n  \
         stellar-agent-capabilities: {}\n---\n\nBody.\n",
        capabilities.join(" ")
    )
}

/// Writes an installed toolset as an install leaves it: a `TOOLSET.md` for
/// `package` declaring `capabilities`, and a version `1.0.0` record of
/// `package` declaring the same capabilities and `allowed_tools`, carrying the
/// manifest's digest and tagged under `key`. Returns the record.
///
/// `capabilities` are display tokens such as `"sign-payment"`; a token the
/// capability set does not know is dropped, as the record parse drops it.
/// Only available under `#[cfg(any(test, feature = "test-helpers"))]`.
///
/// # Errors
///
/// - [`ToolsetInstallError::Io`]: the directory, the manifest or the record
///   cannot be written.
#[cfg(any(test, feature = "test-helpers"))]
pub fn write_toolset_for_test(
    toolsets_root: &Path,
    package: &str,
    capabilities: &[&str],
    allowed_tools: &[&str],
    installed_at: &str,
    install_id: &str,
    key: &PinKey,
) -> Result<ToolsetPinRecord, ToolsetInstallError> {
    let manifest = manifest_for_test(package, capabilities);
    let toolset_dir = toolsets_root.join(package);
    std::fs::create_dir_all(&toolset_dir).map_err(ToolsetInstallError::from_io)?;
    std::fs::write(toolset_dir.join("TOOLSET.md"), &manifest)
        .map_err(ToolsetInstallError::from_io)?;
    let capability_set: CapabilitySet = serde_json::from_value(serde_json::json!(capabilities))
        .map_err(|e| ToolsetInstallError::Io {
            detail: format!("capability tokens: {e}"),
        })?;
    let record = ToolsetPinRecord::build_for_test(
        package,
        "1.0.0",
        "0".repeat(64),
        "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN",
        installed_at,
        capability_set,
        allowed_tools
            .iter()
            .map(|tool| (*tool).to_owned())
            .collect(),
        crate::hash::sha256_hex_of(manifest.as_bytes()),
        install_id,
    );
    write_pin_atomic(&record, toolsets_root, key)?;
    Ok(record)
}

/// Reads the pin record of `package` and verifies its tag under `key`.
///
/// Returns `None` when the toolset has no record. The name is checked before it
/// becomes part of a path, so a name such as `../x` cannot read another file.
///
/// The tag authenticates the returned fields, not the JSON text of the file. A
/// capability token that this version does not know is dropped before the check,
/// so adding one to the file is not noticed.
///
/// # Errors
///
/// - [`ToolsetInstallError::InvalidPackageName`]: `package` fails
///   [`validate_package_name`].
/// - [`ToolsetInstallError::PinRecordUnverifiable`]: `key` is `None`, the record
///   has another format version, a required field is missing, or the tag does not
///   verify.
/// - [`ToolsetInstallError::PinRecordMalformed`]: the file is not a regular file,
///   is too large or is not a pin record. A verified record that names another
///   package or has a malformed digest or install identity is refused too.
/// - [`ToolsetInstallError::Io`]: the file exists and cannot be read.
pub fn read_pin(
    package: &str,
    toolsets_root: &Path,
    key: Option<&PinKey>,
) -> Result<Option<ToolsetPinRecord>, ToolsetInstallError> {
    validate_package_name(package)
        .map_err(|detail| ToolsetInstallError::InvalidPackageName { detail })?;

    let pin_path = toolsets_root.join(package).join(PIN_FILE_NAME);

    let malformed = |what: std::fmt::Arguments<'_>| ToolsetInstallError::PinRecordMalformed {
        detail: format!("{what}; {PIN_RECORD_REMEDY}"),
    };

    let content = match read_regular_file(&pin_path, FinalLink::Refuse, MAX_PIN_RECORD_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(malformed(format_args!(
                "pin record for '{package}' exceeds {MAX_PIN_RECORD_BYTES} bytes"
            )));
        }
        Err(RegularFileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(RegularFileError::Io(e)) => return Err(ToolsetInstallError::from_io(e)),
        Err(e @ RegularFileError::NotRegular) => {
            return Err(malformed(format_args!("pin record for '{package}': {e}")));
        }
    };

    let stored: StoredPin = serde_json::from_slice(&content).map_err(|_| {
        malformed(format_args!(
            "pin record for '{package}' is not a valid pin record"
        ))
    })?;

    let unverifiable = || ToolsetInstallError::PinRecordUnverifiable {
        package: package.to_owned(),
    };
    let key = key.ok_or_else(unverifiable)?;
    if stored.v != Some(PIN_RECORD_VERSION) {
        return Err(unverifiable());
    }
    let (Some(tag_hex), Some(toolset_md_shasum), Some(install_id)) =
        (stored.tag, stored.toolset_md_shasum, stored.install_id)
    else {
        return Err(unverifiable());
    };
    if !is_lower_hex(&tag_hex, TOOLSET_PACKAGE_SHASUM_HEX_LEN) {
        return Err(unverifiable());
    }
    let tag = hex::decode(&tag_hex).map_err(|_| unverifiable())?;

    let record = ToolsetPinRecord {
        package: stored.package,
        version: stored.version,
        shasum: stored.shasum,
        publisher: stored.publisher,
        installed_at: stored.installed_at,
        capabilities: stored.capabilities,
        allowed_tools: stored.allowed_tools,
        toolset_md_shasum,
        install_id,
    };

    let mac = tag_mac(&record, key).ok_or_else(unverifiable)?;
    mac.verify_slice(&tag).map_err(|_| unverifiable())?;

    if !is_lower_hex(&record.install_id, TOOLSET_INSTALL_ID_HEX_LEN) {
        return Err(malformed(format_args!(
            "pin record for '{package}' carries an install identity that is not 32 lowercase hex \
             characters"
        )));
    }

    if record.package != package {
        return Err(malformed(format_args!(
            "pin record names package '{}', stored under '{package}'",
            stellar_agent_toolsets::sanitise_display(&record.package, MAX_PACKAGE_NAME_LEN),
        )));
    }

    if !is_lower_hex(&record.toolset_md_shasum, TOOLSET_PACKAGE_SHASUM_HEX_LEN) {
        return Err(malformed(format_args!(
            "pin record for '{package}' carries a TOOLSET.md digest that is not 64 lowercase hex \
             characters"
        )));
    }

    Ok(Some(record))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use tempfile::TempDir;

    use super::*;

    fn key(byte: u8) -> PinKey {
        PinKey::from_bytes(Zeroizing::new([byte; 32]))
    }

    fn test_record() -> ToolsetPinRecord {
        ToolsetPinRecord {
            package: "my-toolset".to_owned(),
            version: "1.0.0".to_owned(),
            shasum: "a".repeat(64),
            publisher: "GABC...XYZ".to_owned(),
            installed_at: "2026-06-01T00:00:00Z".to_owned(),
            capabilities: stellar_agent_toolsets::CapabilitySet::empty(),
            allowed_tools: vec![],
            toolset_md_shasum: "c".repeat(64),
            install_id: "a".repeat(TOOLSET_INSTALL_ID_HEX_LEN),
        }
    }

    fn tag_hex(record: &ToolsetPinRecord, key: &PinKey) -> String {
        hex::encode(tag_mac(record, key).unwrap().finalize().into_bytes())
    }

    /// Reads the stored JSON of `package`, applies `edit`, and writes it back.
    fn edit_stored(toolsets_root: &Path, package: &str, edit: impl FnOnce(&mut serde_json::Value)) {
        let path = toolsets_root.join(package).join(PIN_FILE_NAME);
        let mut value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        edit(&mut value);
        std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    }

    fn assert_unverifiable(result: Result<Option<ToolsetPinRecord>, ToolsetInstallError>) {
        let err = result.unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::PinRecordUnverifiable { .. }),
            "expected PinRecordUnverifiable, got: {err:?}"
        );
    }

    #[test]
    fn a_tagged_pin_round_trips() {
        let dir = TempDir::new().unwrap();
        let record = test_record();
        write_pin_for_test(&record, dir.path(), &key(1)).unwrap();

        let loaded = read_pin("my-toolset", dir.path(), Some(&key(1)))
            .unwrap()
            .unwrap();
        assert_eq!(loaded, record);

        let stored: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(record.pin_path(dir.path())).unwrap())
                .unwrap();
        assert_eq!(stored["v"], 3);
        assert_eq!(stored["tag"], tag_hex(&record, &key(1)));
    }

    /// The record is synced before the rename publishes it, its directory after.
    #[cfg(unix)]
    #[test]
    fn a_pin_write_syncs_the_record_and_its_directory() {
        use stellar_agent_core::audit_log::outbox::test_seam::{
            SyncStep, record_syncs, take_syncs,
        };
        let dir = TempDir::new().unwrap();
        let record = test_record();
        let path = record.pin_path(dir.path());
        record_syncs(&path);
        write_pin_for_test(&record, dir.path(), &key(1)).unwrap();
        assert_eq!(take_syncs(&path), [SyncStep::File, SyncStep::Directory]);
    }

    #[test]
    fn an_oversized_pin_is_malformed() {
        let dir = TempDir::new().unwrap();
        let mut record = test_record();
        record.allowed_tools = vec!["a".repeat(MAX_PIN_RECORD_BYTES as usize)];
        write_pin_for_test(&record, dir.path(), &key(1)).unwrap();

        let err = read_pin("my-toolset", dir.path(), Some(&key(1))).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "pin record malformed: pin record for 'my-toolset' exceeds 2097152 bytes; \
                 {PIN_RECORD_REMEDY}"
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_as_pin_is_malformed_without_waiting() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let path = test_record().pin_path(&root);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let err = stellar_agent_test_support::fifo::read_planted_fifo(&path, move || {
            read_pin("my-toolset", &root, Some(&key(1)))
        })
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "pin record malformed: pin record for 'my-toolset': the path must name a regular \
                 file; {PIN_RECORD_REMEDY}"
            )
        );
    }

    #[test]
    fn missing_pin_returns_none() {
        let dir = TempDir::new().unwrap();
        let result = read_pin("nonexistent", dir.path(), Some(&key(1))).unwrap();
        assert!(result.is_none());
        let result = read_pin("nonexistent", dir.path(), None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn malformed_pin_returns_error() {
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path();
        let pkg_dir = toolsets_root.join("bad-toolset");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let pin_path = pkg_dir.join(PIN_FILE_NAME);
        std::fs::write(&pin_path, b"not json").unwrap();

        let err = read_pin("bad-toolset", toolsets_root, Some(&key(1))).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::PinRecordMalformed { .. }),
            "expected PinRecordMalformed, got: {err:?}"
        );
    }

    /// The expected tag comes from an independent calculation of the documented preimage.
    /// The test covers the record fields and the allowed-tool order.
    #[test]
    fn the_tag_covers_every_field() {
        let base = ToolsetPinRecord {
            package: "vector-toolset".to_owned(),
            version: "1.2.3".to_owned(),
            shasum: "a".repeat(64),
            publisher: "GABC".to_owned(),
            installed_at: "2026-06-01T00:00:00Z".to_owned(),
            capabilities: stellar_agent_toolsets::parse_capability_value_pub(
                "sign-payment read-balance",
            )
            .unwrap(),
            allowed_tools: vec![
                "stellar_pay_commit".to_owned(),
                "stellar_balances".to_owned(),
            ],
            toolset_md_shasum: "b".repeat(64),
            install_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        };
        let vector_key = key(0x42);
        let expected = "fd3339efa4c44078576c17433f5dd7a047da52c04e9dbe3e0a5dd1d96c1a74d7";
        assert_eq!(tag_hex(&base, &vector_key), expected);

        fn prefixed(preimage: &mut Vec<u8>, bytes: &[u8]) {
            preimage.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
            preimage.extend_from_slice(bytes);
        }
        let mut preimage = PIN_TAG_DOMAIN.to_vec();
        prefixed(&mut preimage, b"vector-toolset");
        prefixed(&mut preimage, b"1.2.3");
        prefixed(&mut preimage, "a".repeat(64).as_bytes());
        prefixed(&mut preimage, b"GABC");
        prefixed(&mut preimage, b"2026-06-01T00:00:00Z");
        preimage.extend_from_slice(&2u32.to_be_bytes());
        prefixed(&mut preimage, b"read-balance");
        prefixed(&mut preimage, b"sign-payment");
        preimage.extend_from_slice(&2u32.to_be_bytes());
        prefixed(&mut preimage, b"stellar_pay_commit");
        prefixed(&mut preimage, b"stellar_balances");
        prefixed(&mut preimage, "b".repeat(64).as_bytes());
        prefixed(&mut preimage, "a".repeat(32).as_bytes());
        let mut mac = HmacSha256::new_from_slice(&[0x42; 32]).unwrap();
        mac.update(&preimage);
        assert_eq!(hex::encode(mac.finalize().into_bytes()), expected);

        let mut variants: Vec<(&str, ToolsetPinRecord)> = Vec::new();
        let mut v = base.clone();
        v.package = "vector-toolsets".to_owned();
        variants.push(("package", v));
        let mut v = base.clone();
        v.version = "1.2.4".to_owned();
        variants.push(("version", v));
        let mut v = base.clone();
        v.shasum = "d".repeat(64);
        variants.push(("shasum", v));
        let mut v = base.clone();
        v.publisher = "GABD".to_owned();
        variants.push(("publisher", v));
        let mut v = base.clone();
        v.installed_at = "2026-05-01T00:00:00Z".to_owned();
        variants.push(("installed_at", v));
        let mut v = base.clone();
        v.capabilities =
            stellar_agent_toolsets::parse_capability_value_pub("read-balance").unwrap();
        variants.push(("capabilities", v));
        let mut v = base.clone();
        v.allowed_tools = vec!["stellar_pay_commit".to_owned()];
        variants.push(("allowed_tools", v));
        let mut v = base.clone();
        v.allowed_tools.reverse();
        variants.push(("allowed_tools order", v));
        let mut v = base.clone();
        v.toolset_md_shasum = "e".repeat(64);
        variants.push(("toolset_md_shasum", v));
        assert_eq!(variants.len(), 9);
        for (field, variant) in &variants {
            assert_ne!(
                tag_hex(variant, &vector_key),
                expected,
                "a record differing only in {field} must carry a different tag"
            );
        }
        assert_ne!(
            tag_hex(&base, &key(0x43)),
            expected,
            "the tag depends on the key"
        );
    }

    #[test]
    fn an_edited_capability_fails_verification() {
        let dir = TempDir::new().unwrap();
        let mut record = test_record();
        record.capabilities =
            stellar_agent_toolsets::parse_capability_value_pub("read-balance").unwrap();
        write_pin_for_test(&record, dir.path(), &key(1)).unwrap();
        edit_stored(dir.path(), "my-toolset", |value| {
            value["capabilities"] = serde_json::json!(["read-balance", "sign-payment"]);
        });

        assert_unverifiable(read_pin("my-toolset", dir.path(), Some(&key(1))));
    }

    #[test]
    fn a_pin_without_a_tag_is_unverifiable() {
        let dir = TempDir::new().unwrap();
        let pkg_dir = dir.path().join("legacy-toolset");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let without_digest = r#"{
            "package": "legacy-toolset",
            "version": "1.0.0",
            "shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "publisher": "GABC...XYZ",
            "installed_at": "2026-06-01T00:00:00Z",
            "capabilities": ["sign-payment"],
            "allowed_tools": []
        }"#;
        let with_digest = r#"{
            "package": "legacy-toolset",
            "version": "1.0.0",
            "shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "publisher": "GABC...XYZ",
            "installed_at": "2026-06-01T00:00:00Z",
            "capabilities": ["sign-payment"],
            "allowed_tools": [],
            "toolset_md_shasum": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        }"#;
        for json in [without_digest, with_digest] {
            std::fs::write(pkg_dir.join(PIN_FILE_NAME), json).unwrap();
            assert_unverifiable(read_pin("legacy-toolset", dir.path(), Some(&key(1))));
        }
    }

    #[test]
    fn a_pin_of_another_format_version_is_unverifiable() {
        let dir = TempDir::new().unwrap();
        write_pin_for_test(&test_record(), dir.path(), &key(1)).unwrap();
        edit_stored(dir.path(), "my-toolset", |value| {
            value["v"] = serde_json::json!(4);
        });
        assert_unverifiable(read_pin("my-toolset", dir.path(), Some(&key(1))));
    }

    #[test]
    fn a_pin_without_a_digest_is_unverifiable() {
        let dir = TempDir::new().unwrap();
        write_pin_for_test(&test_record(), dir.path(), &key(1)).unwrap();
        edit_stored(dir.path(), "my-toolset", |value| {
            value.as_object_mut().unwrap().remove("toolset_md_shasum");
        });
        assert_unverifiable(read_pin("my-toolset", dir.path(), Some(&key(1))));
    }

    #[test]
    fn a_pin_under_another_key_is_unverifiable() {
        let dir = TempDir::new().unwrap();
        write_pin_for_test(&test_record(), dir.path(), &key(1)).unwrap();
        assert_unverifiable(read_pin("my-toolset", dir.path(), Some(&key(2))));
        assert_unverifiable(read_pin("my-toolset", dir.path(), None));
    }

    #[test]
    fn a_pin_copied_under_another_name_is_refused() {
        let dir = TempDir::new().unwrap();
        let mut alpha = test_record();
        alpha.package = "alpha".to_owned();
        write_pin_for_test(&alpha, dir.path(), &key(1)).unwrap();
        std::fs::create_dir_all(dir.path().join("beta")).unwrap();
        std::fs::copy(
            alpha.pin_path(dir.path()),
            dir.path().join("beta").join(PIN_FILE_NAME),
        )
        .unwrap();

        let err = read_pin("beta", dir.path(), Some(&key(1))).unwrap_err();
        assert!(
            matches!(
                &err,
                ToolsetInstallError::PinRecordMalformed { detail }
                    if detail.contains("'alpha'") && detail.contains("'beta'")
            ),
            "the refusal must be PinRecordMalformed naming both packages, got: {err:?}"
        );
    }

    #[test]
    fn a_tagged_pin_naming_an_invalid_package_is_refused() {
        let dir = TempDir::new().unwrap();
        let pkg_dir = dir.path().join("good-name");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let mut record = test_record();
        record.package = "é".repeat(MAX_PACKAGE_NAME_LEN + 1);
        std::fs::write(
            pkg_dir.join(PIN_FILE_NAME),
            encode_pin(&record, &key(1)).unwrap(),
        )
        .unwrap();

        let err = read_pin("good-name", dir.path(), Some(&key(1))).unwrap_err();
        assert!(
            matches!(&err, ToolsetInstallError::PinRecordMalformed { .. }),
            "expected PinRecordMalformed for a stored name other than the requested one, got: {err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!(
                "pin record malformed: pin record names package '{}…', stored under 'good-name'; \
                 {PIN_RECORD_REMEDY}",
                "é".repeat(64)
            )
        );
    }

    #[test]
    fn a_pin_with_a_malformed_digest_is_refused() {
        let dir = TempDir::new().unwrap();
        let mut record = test_record();
        record.toolset_md_shasum = "C".repeat(64);
        write_pin_for_test(&record, dir.path(), &key(1)).unwrap();

        let err = read_pin("my-toolset", dir.path(), Some(&key(1))).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::PinRecordMalformed { .. }),
            "expected PinRecordMalformed for an uppercase digest, got: {err:?}"
        );
    }

    #[test]
    fn an_unknown_field_is_refused() {
        let dir = TempDir::new().unwrap();
        write_pin_for_test(&test_record(), dir.path(), &key(1)).unwrap();
        edit_stored(dir.path(), "my-toolset", |value| {
            value["extra"] = serde_json::json!("x");
        });

        let err = read_pin("my-toolset", dir.path(), Some(&key(1))).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::PinRecordMalformed { .. }),
            "expected PinRecordMalformed for an unknown field, got: {err:?}"
        );
    }

    // Verify that read_pin rejects attacker-controlled package names containing
    // path traversal sequences BEFORE constructing any filesystem path.
    #[test]
    fn read_pin_dotdot_slash_rejected() {
        let dir = TempDir::new().unwrap();
        let err = read_pin("../foo", dir.path(), Some(&key(1))).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::InvalidPackageName { .. }),
            "expected InvalidPackageName for '../foo', got: {err:?}"
        );
    }

    #[test]
    fn read_pin_slash_in_name_rejected() {
        let dir = TempDir::new().unwrap();
        let err = read_pin("a/b", dir.path(), Some(&key(1))).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::InvalidPackageName { .. }),
            "expected InvalidPackageName for 'a/b', got: {err:?}"
        );
    }

    #[test]
    fn read_pin_backslash_in_name_rejected() {
        let dir = TempDir::new().unwrap();
        let err = read_pin("..\\foo", dir.path(), Some(&key(1))).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::InvalidPackageName { .. }),
            "expected InvalidPackageName for '..\\\\foo', got: {err:?}"
        );
    }

    #[test]
    fn pin_key_debug_prints_no_key_bytes() {
        let rendered = format!("{:?}", key(0xab));
        assert_eq!(rendered, "PinKey([REDACTED])");
        assert!(!rendered.contains("171"), "{rendered}");
    }

    // `build_for_test` is compiled under `test` or the `test-helpers` feature;
    // every argument lands in its field.
    #[test]
    fn build_for_test_constructs_matching_record() {
        use stellar_agent_toolsets::parse_capability_value_pub;

        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let record = ToolsetPinRecord::build_for_test(
            "test-toolset",
            "1.2.3",
            "a".repeat(64),
            "GABC...XYZ",
            "2026-06-22T00:00:00Z",
            caps.clone(),
            vec!["stellar_pay".to_owned()],
            "dead".repeat(16),
            "b".repeat(TOOLSET_INSTALL_ID_HEX_LEN),
        );

        assert_eq!(record.package, "test-toolset");
        assert_eq!(record.version, "1.2.3");
        assert_eq!(record.shasum, "a".repeat(64));
        assert_eq!(record.publisher, "GABC...XYZ");
        assert_eq!(record.installed_at, "2026-06-22T00:00:00Z");
        assert_eq!(record.capabilities, caps);
        assert_eq!(record.allowed_tools, vec!["stellar_pay"]);
        assert_eq!(record.toolset_md_shasum, "dead".repeat(16));
        assert_eq!(record.install_id, "b".repeat(TOOLSET_INSTALL_ID_HEX_LEN));
    }

    #[test]
    fn pin_with_capabilities_roundtrip() {
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path();

        // Build a pin with capabilities.
        let caps =
            stellar_agent_toolsets::parse_capability_value_pub("read-balance propose-transaction")
                .unwrap();
        let record = ToolsetPinRecord {
            package: "rich-toolset".to_owned(),
            version: "2.0.0".to_owned(),
            shasum: "b".repeat(64),
            publisher: "GDEF...UVW".to_owned(),
            installed_at: "2026-06-01T12:00:00Z".to_owned(),
            capabilities: caps,
            allowed_tools: vec!["stellar_balances".to_owned(), "stellar_pay".to_owned()],
            toolset_md_shasum: "c".repeat(64),
            install_id: "a".repeat(TOOLSET_INSTALL_ID_HEX_LEN),
        };

        write_pin_for_test(&record, toolsets_root, &key(3)).unwrap();
        let loaded = read_pin("rich-toolset", toolsets_root, Some(&key(3)))
            .unwrap()
            .unwrap();

        assert!(
            loaded
                .capabilities
                .contains(stellar_agent_toolsets::Capability::ReadBalance)
        );
        assert!(
            loaded
                .capabilities
                .contains(stellar_agent_toolsets::Capability::ProposeTransaction)
        );
        assert!(
            !loaded
                .capabilities
                .contains(stellar_agent_toolsets::Capability::SuggestDestination)
        );
        assert_eq!(
            loaded.allowed_tools,
            vec!["stellar_balances", "stellar_pay"]
        );
    }

    #[test]
    fn the_tag_covers_the_install_id() {
        let dir = TempDir::new().unwrap();
        let record = test_record();
        write_pin_for_test(&record, dir.path(), &key(1)).unwrap();
        edit_stored(dir.path(), &record.package, |value| {
            value["install_id"] = "b".repeat(TOOLSET_INSTALL_ID_HEX_LEN).into()
        });
        assert!(matches!(
            read_pin(&record.package, dir.path(), Some(&key(1))),
            Err(ToolsetInstallError::PinRecordUnverifiable { .. })
        ));
    }

    #[test]
    fn a_version_2_record_is_unverifiable() {
        let dir = TempDir::new().unwrap();
        let package_dir = dir.path().join("vector-toolset");
        std::fs::create_dir_all(&package_dir).unwrap();
        // This fixed tag authenticates the complete v2 preimage under key 0x42.
        let record = serde_json::json!({
            "v": 2, "package": "vector-toolset", "version": "1.2.3",
            "shasum": "a".repeat(64), "publisher": "GABC",
            "installed_at": "2026-06-01T00:00:00Z",
            "capabilities": ["read-balance", "sign-payment"],
            "allowed_tools": ["stellar_pay_commit", "stellar_balances"],
            "toolset_md_shasum": "b".repeat(64),
            "tag": "8fa792e3db0e65cdff5cf0e95dbc437014fca6a597b9621b40fe4b72e9ce3fd4"
        });
        std::fs::write(
            package_dir.join(PIN_FILE_NAME),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            read_pin("vector-toolset", dir.path(), Some(&key(0x42))),
            Err(ToolsetInstallError::PinRecordUnverifiable { .. })
        ));
    }

    #[test]
    fn a_malformed_install_id_is_refused_without_its_value() {
        let dir = TempDir::new().unwrap();
        for identity in [
            "a".repeat(TOOLSET_INSTALL_ID_HEX_LEN - 1),
            "a".repeat(TOOLSET_INSTALL_ID_HEX_LEN + 1),
            "A".repeat(TOOLSET_INSTALL_ID_HEX_LEN),
            "g".repeat(TOOLSET_INSTALL_ID_HEX_LEN),
        ] {
            let record = ToolsetPinRecord {
                install_id: identity.clone(),
                ..test_record()
            };
            write_pin_for_test(&record, dir.path(), &key(1)).unwrap();
            let error = read_pin(&record.package, dir.path(), Some(&key(1))).unwrap_err();
            assert!(matches!(
                error,
                ToolsetInstallError::PinRecordMalformed { .. }
            ));
            assert!(error.to_string().contains("32 lowercase hex characters"));
            assert!(!error.to_string().contains(&identity));
            assert!(!format!("{error:?}").contains(&identity));
            assert!(std::error::Error::source(&error).is_none());
        }
    }
}
