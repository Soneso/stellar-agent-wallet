//! Marked directories that a test build of the wallet accepts as storage.
//!
//! With its `test-helpers` feature, `stellar-agent-core` uses a directory as
//! wallet storage only when it holds the file [`MARKER`]. A test that forgets its
//! sandbox therefore fails and does not reach the real wallet folder.

use std::path::Path;

/// The reason why a directory was not marked.
#[derive(Debug)]
pub enum SandboxError {
    /// The path is relative, resolves to a place outside the allowed roots, or
    /// has a marker that is a symbolic link.
    OutsideAllowedRoot,
    /// A file system operation failed.
    Io(std::io::Error),
}

impl std::fmt::Display for SandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutsideAllowedRoot => f.write_str(
                "STELLAR_AGENT_TEST_STORAGE_ISOLATED: sandbox requires the temporary or workspace target directory",
            ),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SandboxError {}

impl From<std::io::Error> for SandboxError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<SandboxError> for std::io::Error {
    fn from(error: SandboxError) -> Self {
        Self::other(error)
    }
}

// Resolves the existing part of `path` first, so that `mark_sandbox` checks the
// real destination before it creates anything.
fn resolved_destination(path: &Path) -> std::io::Result<std::path::PathBuf> {
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or(error)?;
            let resolved = resolved_destination(parent)?;
            Ok(resolved.join(path.file_name().ok_or_else(|| {
                std::io::Error::other("sandbox destination must name a directory")
            })?))
        }
        Err(error) => Err(error),
    }
}

/// The name of the empty file that marks a directory as test storage.
pub const MARKER: &str = ".stellar-agent-test-sandbox";

/// The Linux wallet folder as the documentation writes it, below the home
/// directory and with a line break at the end.
pub const LINUX_WALLET_SUFFIX: &str = include_str!("../docs/linux-wallet-suffix.txt");

/// The name of the macOS wallet folder as the documentation writes it, with a
/// line break at the end.
pub const MACOS_WALLET_SUFFIX: &str = include_str!("../docs/macos-wallet-suffix.txt");

/// The text that both folder names contain, with a line break at the end.
pub const WALLET_DIRECTORY_COMPONENT: &str = include_str!("../docs/wallet-directory-component.txt");

/// Marks a directory as wallet storage for tests, and creates it if it is absent.
///
/// Other files in an existing directory stay. Allowed are places below the
/// system's temporary directory and below the `target` directory of the
/// workspace. Symbolic links are resolved first, so none leads outside.
///
/// The temporary directory does not count when it is the root of the file system
/// or contains `HOME`. Otherwise `TMPDIR` could allow a mark on the real wallet
/// folder.
///
/// # Errors
///
/// - [`SandboxError::OutsideAllowedRoot`] when the path is not allowed. Nothing is
///   created then.
/// - [`SandboxError::Io`] when a path cannot be resolved or the marker cannot be
///   written.
pub fn mark_sandbox(path: &Path) -> Result<(), SandboxError> {
    mark_sandbox_with_target(
        path,
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"),
    )
}

fn mark_sandbox_with_target(path: &Path, target: &Path) -> Result<(), SandboxError> {
    if !path.is_absolute() {
        return Err(SandboxError::OutsideAllowedRoot);
    }
    let destination = resolved_destination(path)?;
    let temporary = std::env::temp_dir().canonicalize()?;
    let home = std::env::var_os("HOME")
        .map(|home| resolved_destination(Path::new(&home)))
        .transpose()?;
    let temporary_allowed =
        temporary.parent().is_some() && home.is_none_or(|home| !home.starts_with(&temporary));
    let target = match target.canonicalize() {
        Ok(target) => Some(target),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if !(temporary_allowed && destination.starts_with(temporary))
        && !target.is_some_and(|target| destination.starts_with(target))
    {
        return Err(SandboxError::OutsideAllowedRoot);
    }
    let marker = destination.join(MARKER);
    if std::fs::symlink_metadata(&marker).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(SandboxError::OutsideAllowedRoot);
    }
    std::fs::create_dir_all(&destination)?;
    Ok(std::fs::write(marker, b"")?)
}

/// Refuses an executable that lacks the text of the isolation refusals.
///
/// Call it before a test starts a wallet binary: a normally built one ignores
/// `STELLAR_AGENT_HOME` and writes to the real wallet folder. See
/// [`isolated_executable`] for the limit of this check.
///
/// # Errors
///
/// Returns an error when the file cannot be read or lacks that text.
pub fn require_isolated_executable(path: &Path) -> std::io::Result<()> {
    let bytes = std::fs::read(path)?;
    if isolated_executable(&bytes) {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "Build the child with test-helpers and stellar-agent-core/test-helpers before running acceptance.",
        ))
    }
}

/// Whether the bytes of an executable contain the text of the isolation
/// refusals.
///
/// `stellar-agent-core` and `stellar-agent-network` compile that text in only
/// with `test-helpers`. This crate contains it too, so a binary that links this
/// crate can pass without an isolated core. A build with `live-platform-keyring`
/// passes as well, and it can open the real keyring when a test asks for it.
#[must_use]
pub fn isolated_executable(bytes: &[u8]) -> bool {
    const MARKER: &[u8] = b"STELLAR_AGENT_TEST_STORAGE_ISOLATED";
    bytes.windows(MARKER.len()).any(|window| window == MARKER)
}

/// A marked temporary directory that is deleted when it drops.
///
/// Drop every [`StellarAgentHomeGuard`](crate::env_guard::StellarAgentHomeGuard)
/// on it and end every child process that uses it before that.
#[cfg(feature = "test-helpers")]
pub struct StateSandbox(tempfile::TempDir);

#[cfg(feature = "test-helpers")]
impl StateSandbox {
    /// Creates the directory in the system's temporary directory.
    ///
    /// Use it in a test that can run on a machine without the workspace.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory or its marker cannot be created.
    pub fn temporary() -> std::io::Result<Self> {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
        mark_sandbox(dir.path())?;
        Ok(Self(dir))
    }

    /// Creates the directory in the `target` directory of the workspace, at the
    /// path that was known when this crate was compiled.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory or its marker cannot be created.
    pub fn new() -> std::io::Result<Self> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp/test-sandboxes");
        std::fs::create_dir_all(&root)?;
        let dir = tempfile::tempdir_in(root.canonicalize()?)?;
        mark_sandbox(dir.path())?;
        Ok(Self(dir))
    }

    /// The canonical path of the directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

#[cfg(all(test, feature = "test-helpers"))]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "fixture assertions"
    )]
    use super::*;
    use crate::env_guard::StellarAgentHomeGuard;

    #[test]
    #[serial_test::serial]
    fn mark_sandbox_allows_temporary_without_compile_host_target() {
        use crate::env_guard::ScopedEnvVar;
        let temporary = tempfile::tempdir().unwrap();
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let fixture = tempfile::tempdir_in(&workspace).unwrap();
        let missing = fixture.path().join("absent-target");
        let destination = temporary.path().join("wallet");
        assert!(
            mark_sandbox_with_target(&destination, &missing).is_ok(),
            "an absent compile-host target must not prevent a temporary sandbox"
        );
        assert!(destination.join(MARKER).is_file());
        assert!(
            !missing.exists(),
            "root resolution must not create the target"
        );
        let outside = fixture.path().join("outside");
        assert!(matches!(
            mark_sandbox_with_target(&outside, &missing),
            Err(SandboxError::OutsideAllowedRoot)
        ));
        assert!(!outside.exists());
        let target = fixture.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let target_destination = target.join("wallet");
        mark_sandbox_with_target(&target_destination, &target).unwrap();
        assert!(target_destination.join(MARKER).is_file());
        {
            let _tmp = ScopedEnvVar::new("TMPDIR", Some(temporary.path().as_os_str()));
            let _home = ScopedEnvVar::new("HOME", Some(temporary.path().as_os_str()));
            assert!(matches!(
                mark_sandbox_with_target(&temporary.path().join("home"), &missing),
                Err(SandboxError::OutsideAllowedRoot)
            ));
        }
        #[cfg(unix)]
        {
            let escape = temporary.path().join("escape");
            std::os::unix::fs::symlink(fixture.path(), &escape).unwrap();
            assert!(matches!(
                mark_sandbox_with_target(&escape.join("wallet"), &missing),
                Err(SandboxError::OutsideAllowedRoot)
            ));
            let marked = temporary.path().join("marked");
            std::fs::create_dir(&marked).unwrap();
            std::os::unix::fs::symlink(&outside, marked.join(MARKER)).unwrap();
            assert!(matches!(
                mark_sandbox_with_target(&marked, &missing),
                Err(SandboxError::OutsideAllowedRoot)
            ));
            assert!(!outside.exists());
        }
    }

    #[test]
    fn child_executable_requires_the_isolation_literal() {
        assert!(isolated_executable(
            b"prefix STELLAR_AGENT_TEST_STORAGE_ISOLATED suffix"
        ));
        assert!(!isolated_executable(b"production executable"));
    }

    #[test]
    #[serial_test::serial]
    fn state_sandbox_keeps_home_valid_until_guard_drop() {
        let previous = std::env::var_os("STELLAR_AGENT_HOME");
        let sandbox = StateSandbox::new().unwrap();
        let path = sandbox.path().to_path_buf();
        assert!(
            path.join(MARKER).is_file(),
            "the owner marks storage before any home guard"
        );
        assert_eq!(path, path.canonicalize().unwrap());
        assert_eq!(std::env::var_os("STELLAR_AGENT_HOME"), previous);
        {
            let _home = StellarAgentHomeGuard::new(&path);
            assert_eq!(std::env::var_os("STELLAR_AGENT_HOME").unwrap(), path);
            assert!(path.join(MARKER).is_file());
        }
        assert_eq!(std::env::var_os("STELLAR_AGENT_HOME"), previous);
        assert!(path.is_dir(), "restoration precedes directory deletion");
        drop(sandbox);
        assert!(!path.exists(), "the owner removes its directory on drop");
        let temporary = StateSandbox::temporary().unwrap();
        let path = temporary.path().to_path_buf();
        assert!(path.join(MARKER).is_file());
        assert_eq!(path, path.canonicalize().unwrap());
        assert_eq!(std::env::var_os("STELLAR_AGENT_HOME"), previous);
        {
            let _home = StellarAgentHomeGuard::new(&path);
            assert_eq!(std::env::var_os("STELLAR_AGENT_HOME").unwrap(), path);
            assert!(path.join(MARKER).is_file());
        }
        assert_eq!(std::env::var_os("STELLAR_AGENT_HOME"), previous);
        drop(temporary);
        assert!(!path.exists());
        #[cfg(unix)]
        {
            use crate::env_guard::ScopedEnvVar;
            let holder = tempfile::tempdir().unwrap();
            let real_tmp = holder.path().join("real-tmp");
            let link_tmp = holder.path().join("link-tmp");
            std::fs::create_dir(&real_tmp).unwrap();
            std::os::unix::fs::symlink(&real_tmp, &link_tmp).unwrap();
            let _tmp = ScopedEnvVar::new("TMPDIR", Some(link_tmp.as_os_str()));
            let symlinked = StateSandbox::temporary().unwrap();
            let resolved = symlinked.path().to_path_buf();
            assert_eq!(resolved, resolved.canonicalize().unwrap());
            let _home = StellarAgentHomeGuard::new(&resolved);
            assert_eq!(std::env::var_os("STELLAR_AGENT_HOME").unwrap(), resolved);
        }
    }

    fn refuse_temporary_root_in_child(temporary: &Path, test: &str) {
        const DESTINATION: &str = "STELLAR_AGENT_TEST_SANDBOX_DESTINATION";
        if let Some(path) = std::env::var_os(DESTINATION) {
            let path = Path::new(&path);
            assert!(!path.exists());
            assert!(matches!(
                mark_sandbox(path),
                Err(SandboxError::OutsideAllowedRoot)
            ));
            assert!(!path.exists());
            return;
        }
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let fixture = tempfile::tempdir_in(workspace).unwrap();
        let home = StateSandbox::new().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test])
            .env("TMPDIR", temporary)
            .env("TMP", temporary)
            .env("TEMP", temporary)
            .env("HOME", home.path())
            .env(DESTINATION, fixture.path().join("wallet"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[serial_test::serial]
    fn sandbox_refuses_a_filesystem_temporary_root_before_creating_it() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let root = workspace.ancestors().last().unwrap();
        refuse_temporary_root_in_child(
            root,
            "sandbox::tests::sandbox_refuses_a_filesystem_temporary_root_before_creating_it",
        );
    }

    #[test]
    #[serial_test::serial]
    fn sandbox_refuses_a_temporary_root_containing_home_before_creating_it() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        refuse_temporary_root_in_child(
            &workspace,
            "sandbox::tests::sandbox_refuses_a_temporary_root_containing_home_before_creating_it",
        );
    }

    #[test]
    #[serial_test::serial]
    fn sandbox_accepts_the_system_temporary_root() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("wallet");
        mark_sandbox(&path).unwrap();
        let _home = StellarAgentHomeGuard::new(&path);
        assert!(path.join(MARKER).is_file());
        assert_eq!(
            std::env::var_os("STELLAR_AGENT_HOME").unwrap(),
            path.canonicalize().unwrap()
        );
    }

    #[test]
    #[serial_test::serial]
    fn sandbox_accepts_the_workspace_target_root() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .canonicalize()
            .unwrap();
        let temporary = tempfile::tempdir_in(target).unwrap();
        // `TMPDIR` can lie below `target`, so the test moves it elsewhere to
        // check the `target` root alone.
        let system = tempfile::tempdir().unwrap();
        let _tmp = crate::env_guard::ScopedEnvVar::new("TMPDIR", Some(system.path().as_os_str()));
        mark_sandbox(temporary.path()).unwrap();
        let _home = StellarAgentHomeGuard::new(temporary.path());
        assert!(temporary.path().join(MARKER).is_file());
    }

    #[test]
    #[serial_test::serial]
    fn sandbox_refuses_every_other_root_before_creating_it() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let path = workspace.join("forbidden-sandbox-fixture");
        assert!(!path.exists());
        let error = mark_sandbox(&path).unwrap_err();
        assert!(matches!(error, SandboxError::OutsideAllowedRoot));
        assert!(
            error
                .to_string()
                .contains("STELLAR_AGENT_TEST_STORAGE_ISOLATED")
        );
        let panic = std::panic::catch_unwind(|| StellarAgentHomeGuard::new(&path))
            .err()
            .expect("home guard must refuse");
        let reason = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap();
        assert!(reason.contains("STELLAR_AGENT_TEST_STORAGE_ISOLATED"));
        assert!(!path.exists());
    }
}
