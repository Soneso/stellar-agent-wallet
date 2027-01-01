//! The server child of the integration tests: the unified `stellar-agent`
//! executable, started under its `stellar-agent-mcp` alias.
//!
//! The executable belongs to `stellar-agent-cli`, so a test run builds it only
//! when it selects that package too:
//! `cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-run` with the
//! run's `--target` and feature flags. Building both packages together gives
//! the child the dev-dependency features of both.
//!
//! The canonical file sits in the run's target and profile directory, which
//! [`bin_dir_of`] derives from the test executable's path. Before any test
//! spawns it, its bytes must carry the storage isolation literal, and on Unix
//! it must refuse `profile list` from an unmarked home (see
//! [`require_sandboxed_data_root`]). Its `--version` marker must match this
//! test build's `mainnet-write` state. The alias is a complete copy below
//! `<bin dir>/../tmp/server-alias-<len>-<mtime_ns>/`. It is published without
//! overwriting an existing file, so concurrent test processes share one
//! alias, and an existing alias is used only when its bytes equal the
//! canonical file. Each process resolves the alias once. The caller owns the marked home through child shutdown.

#![allow(dead_code, reason = "shared helper; each suite uses the part it needs")]

use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

/// File name of the unified executable.
fn canonical_name() -> String {
    format!("stellar-agent{}", std::env::consts::EXE_SUFFIX)
}

/// File name of the server alias.
fn alias_name() -> String {
    format!("stellar-agent-mcp{}", std::env::consts::EXE_SUFFIX)
}

/// Starts the server alias with a caller-owned marked home and no usable keyring.
/// Explicit fixture overrides apply after the ordinary environment filter.
///
/// # Panics
/// Panics if the isolated executable or its matching version cannot be verified.
#[must_use]
#[allow(clippy::expect_used, reason = "fixture setup must succeed")]
pub fn server_command(home: &Path) -> Command {
    static CACHE: AliasCache = AliasCache::new();
    let path = CACHE
        .get_with(|| {
            let exe = std::env::current_exe().map_err(|err| format!("test executable: {err}"))?;
            resolve(&bin_dir_of(&exe)?)
        })
        .as_ref()
        .expect("resolve isolated server alias");
    let mut command = stellar_agent_test_support::cli_child::cli_command(path, home)
        .expect("isolated server command");
    command
        .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
        .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", "invalid-fixture-key")
        .env("STELLAR_AGENT_LOG", "error");
    command
}

/// One alias resolution per process.
struct AliasCache(OnceLock<Result<PathBuf, String>>);

impl AliasCache {
    /// An empty cache.
    #[must_use]
    const fn new() -> Self {
        Self(OnceLock::new())
    }

    /// The cached result, computed by `resolve` on the first call only.
    fn get_with(
        &self,
        resolve: impl FnOnce() -> Result<PathBuf, String>,
    ) -> &Result<PathBuf, String> {
        self.0.get_or_init(resolve)
    }
}

/// The target and profile directory that holds the executables of the run
/// that built the test executable `exe`.
///
/// Cargo places a test executable at `<bin dir>/deps/<name>` or at
/// `<bin dir>/build/<package>/<hash>/out/<name>`.
///
/// # Errors
///
/// Returns the reason when `exe` sits in neither layout.
fn bin_dir_of(exe: &Path) -> Result<PathBuf, String> {
    let up = |count: usize| exe.ancestors().nth(count);
    let named = |count: usize, expected: &str| {
        up(count).and_then(Path::file_name) == Some(std::ffi::OsStr::new(expected))
    };
    let dir = if named(1, "deps") {
        up(2)
    } else if named(1, "out") && named(4, "build") {
        up(5)
    } else {
        None
    };
    dir.map(Path::to_path_buf)
        .ok_or_else(|| format!("{} is in no known Cargo layout", exe.display()))
}

/// Locates the canonical executable in `dir`, checks its feature marker, and
/// returns its published alias.
///
/// # Errors
///
/// Returns the reason when any step refuses.
fn resolve(dir: &Path) -> Result<PathBuf, String> {
    let canonical = locate_in(dir)?;
    let bytes = std::fs::read(&canonical).map_err(|error| error.to_string())?;
    if !stellar_agent_test_support::sandbox::isolated_executable(&bytes) {
        return Err("child lacks storage isolation; run cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-run".to_owned());
    }
    require_sandboxed_data_root(&canonical)?;
    verify_marker(&canonical, cfg!(feature = "mainnet-write"))?;
    let alias = alias_path(&canonical)?;
    publish(&canonical, &alias)?;
    Ok(alias)
}

/// The canonical executable in `dir`.
///
/// # Errors
/// Returns the build command when no regular file is there.
fn locate_in(dir: &Path) -> Result<PathBuf, String> {
    let path = dir.join(canonical_name());
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "the unified binary is not built at {}; run cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-run with this run's --target and feature flags",
            path.display()
        ))
    }
}

/// The refusal an isolated build gives for a data root outside a marked
/// sandbox.
const UNMARKED_ROOT_REFUSAL: &str = "could not determine OS-conventional state directory";

/// Requires that `canonical` refuses a data root outside a marked sandbox.
///
/// The check runs `profile list`, which reads only the profile directory
/// and touches no keyring, with an empty environment: `HOME` and
/// `XDG_DATA_HOME` name a fresh empty directory and `STELLAR_AGENT_HOME` is
/// unset. A build with the test helpers refuses, because its data root
/// needs a marked sandbox. A plain build answers from the empty directory,
/// so the child would use storage outside the test sandbox. Windows derives
/// the data root from no environment variable, so the check runs on Unix
/// only.
///
/// # Errors
///
/// Returns the reason when the run fails or the build answers.
fn require_sandboxed_data_root(
    #[cfg_attr(not(unix), allow(unused_variables))] canonical: &Path,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        let root = canonical
            .parent()
            .ok_or_else(|| format!("{} has no directory", canonical.display()))?
            .join("..")
            .join("tmp");
        std::fs::create_dir_all(&root).map_err(|err| format!("{}: {err}", root.display()))?;
        let home = tempfile::Builder::new()
            .prefix("unmarked-home-")
            .tempdir_in(&root)
            .map_err(|err| format!("{}: {err}", root.display()))?;
        let output = Command::new(canonical)
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_DATA_HOME", home.path())
            .current_dir(home.path())
            .args(["profile", "list"])
            .output()
            .map_err(|err| format!("{} profile list: {err}", canonical.display()))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        if output.status.success() || !stdout.contains(UNMARKED_ROOT_REFUSAL) {
            return Err(format!(
                "child ignores the test sandbox: {} answered profile list from an unmarked home ({}: {}); run cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-run with this run's feature flags",
                canonical.display(),
                output.status,
                stdout.trim_end()
            ));
        }
    }
    Ok(())
}

/// Requires a successful `--version` whose second line is the marker for
/// `mainnet_write`.
///
/// # Errors
///
/// Returns the reason when the run fails or the marker differs.
fn verify_marker(canonical: &Path, mainnet_write: bool) -> Result<(), String> {
    let home =
        stellar_agent_test_support::sandbox::StateSandbox::new().map_err(|e| e.to_string())?;
    let output = stellar_agent_test_support::cli_child::cli_command(canonical, home.path())
        .map_err(|e| e.to_string())?
        .arg("--version")
        .output()
        .map_err(|err| format!("{} --version: {err}", canonical.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} --version exited with {}",
            canonical.display(),
            output.status
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let state = if mainnet_write { "on" } else { "off" };
    let expected = format!("{}{}{state}", "STELLAR_AGENT_BUILD_", "MAINNET_WRITE=");
    let line = stdout
        .lines()
        .nth(1)
        .map(|line| line.trim_end_matches('\r'));
    if line == Some(expected.as_str()) {
        Ok(())
    } else {
        Err(format!(
            "{} reports {line:?}, this test build expects {expected}; build both packages with this run's feature flags",
            canonical.display()
        ))
    }
}

/// The alias path for `canonical`, keyed by its length and modification time.
///
/// # Errors
///
/// Returns the reason when the metadata is unreadable.
fn alias_path(canonical: &Path) -> Result<PathBuf, String> {
    let meta =
        std::fs::metadata(canonical).map_err(|err| format!("{}: {err}", canonical.display()))?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_nanos())
        .ok_or_else(|| format!("{}: no modification time", canonical.display()))?;
    let bin_dir = canonical
        .parent()
        .ok_or_else(|| format!("{} has no directory", canonical.display()))?;
    Ok(bin_dir
        .join("..")
        .join("tmp")
        .join(format!("server-alias-{}-{mtime_ns}", meta.len()))
        .join(alias_name()))
}

/// How [`publish`] obtained the alias.
#[derive(Debug, PartialEq, Eq)]
enum Publication {
    /// This call placed the alias.
    Published,
    /// An equal alias was already there and stays unchanged.
    Existing,
}

/// Places a copy of `canonical` at `alias` unless a file is already there,
/// then requires equal bytes at `alias`.
///
/// The copy is complete, carries the canonical permissions, and has no open
/// handle when it is published. Publication never replaces a file at `alias`.
/// Successful publication may leave a temporary hard link; failed
/// publication drops its temporary path.
///
/// # Errors
///
/// Returns the reason when the copy fails or the alias differs.
fn publish(canonical: &Path, alias: &Path) -> Result<Publication, String> {
    let dir = alias
        .parent()
        .ok_or_else(|| format!("{} has no directory", alias.display()))?;
    std::fs::create_dir_all(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    let outcome = if alias.symlink_metadata().is_ok() {
        Publication::Existing
    } else {
        let temp = copy_to_temp(canonical, dir)?;
        match temp.persist_noclobber(alias) {
            Ok(()) => Publication::Published,
            Err(err) if err.error.kind() == ErrorKind::AlreadyExists => Publication::Existing,
            Err(err) if alias.symlink_metadata().is_ok() => {
                drop(err.path);
                Publication::Existing
            }
            Err(err) => return Err(format!("publish {}: {}", alias.display(), err.error)),
        }
    };
    require_equal(canonical, alias)?;
    Ok(outcome)
}

/// A complete copy of `canonical` in `dir`, with its handle closed.
fn copy_to_temp(canonical: &Path, dir: &Path) -> Result<tempfile::TempPath, String> {
    let fail =
        |err: std::io::Error| format!("copy {} to {}: {err}", canonical.display(), dir.display());
    let mut source = File::open(canonical).map_err(fail)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".alias-")
        .tempfile_in(dir)
        .map_err(fail)?;
    std::io::copy(&mut source, temp.as_file_mut()).map_err(fail)?;
    let permissions = source.metadata().map_err(fail)?.permissions();
    temp.as_file().set_permissions(permissions).map_err(fail)?;
    temp.as_file().sync_all().map_err(fail)?;
    Ok(temp.into_temp_path())
}

/// Requires a regular file at `alias` with the bytes of `canonical`.
fn require_equal(canonical: &Path, alias: &Path) -> Result<(), String> {
    let meta = alias
        .symlink_metadata()
        .map_err(|err| format!("{}: {err}", alias.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", alias.display()));
    }
    let expected =
        std::fs::read(canonical).map_err(|err| format!("{}: {err}", canonical.display()))?;
    let actual = std::fs::read(alias).map_err(|err| format!("{}: {err}", alias.display()))?;
    if expected == actual {
        Ok(())
    } else {
        Err(format!(
            "{} differs from {}; it is never replaced",
            alias.display(),
            canonical.display()
        ))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test assertions; a failed expectation fails the test"
)]
mod tests {
    use super::*;

    /// A plain build of the CLI, named by `STELLAR_AGENT_TEST_PLAIN_BINARY`
    /// and built into its own target directory, is refused before any
    /// spawn: its bytes lack the isolation literal. The run check alone
    /// also refuses it, because it answers `profile list` from an unmarked
    /// home.
    ///
    /// The live driver runs every ignored test of a suite and names no plain
    /// build, so a `testnet-acceptance` build compiles this test out.
    #[cfg(all(unix, not(feature = "testnet-acceptance")))]
    #[test]
    #[ignore = "needs a plain build named by STELLAR_AGENT_TEST_PLAIN_BINARY"]
    fn resolve_refuses_a_plain_build_before_any_spawn() {
        let plain = PathBuf::from(
            std::env::var_os("STELLAR_AGENT_TEST_PLAIN_BINARY")
                .expect("STELLAR_AGENT_TEST_PLAIN_BINARY names a plain build"),
        );
        assert_eq!(
            plain.file_name().unwrap().to_string_lossy(),
            canonical_name()
        );
        let alias = alias_path(&plain).unwrap();
        let reason = resolve(plain.parent().unwrap()).unwrap_err();
        assert!(reason.contains("child lacks storage isolation"), "{reason}");
        assert!(reason.contains("--no-run"), "{reason}");
        assert!(
            alias.symlink_metadata().is_err(),
            "a refused build publishes no alias"
        );
        let reason = require_sandboxed_data_root(&plain).unwrap_err();
        assert!(
            reason.contains("child ignores the test sandbox"),
            "{reason}"
        );
        assert!(reason.contains("--no-run"), "{reason}");
    }

    #[test]
    fn the_server_command_targets_the_alias() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let command = server_command(sandbox.path());
        let program = Path::new(command.get_program());
        assert_eq!(
            program.file_name().unwrap().to_str(),
            Some(alias_name().as_str())
        );
        // `<bin dir>/../tmp/<alias dir>/<alias>`: four components up.
        let canonical = program.ancestors().nth(4).unwrap().join(canonical_name());
        assert_eq!(
            std::fs::read(program).unwrap(),
            std::fs::read(canonical).unwrap()
        );
        let home = command
            .get_envs()
            .find(|(name, _)| *name == "STELLAR_AGENT_HOME")
            .and_then(|(_, value)| value)
            .map(PathBuf::from)
            .unwrap();
        assert!(home.is_dir(), "{}", home.display());
        assert_eq!(home, sandbox.path());
    }
}
