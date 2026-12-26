//! A separate verifier registry for a testnet deployment.

#![allow(
    clippy::panic,
    reason = "test-helper constructors panic on tempdir-creation failure; acceptable in test-only code"
)]

use std::path::PathBuf;

/// Creates an empty directory and returns it with the path of a registry file in
/// it.
///
/// Pass the path as `registry_path_override` of `WebAuthnVerifierDeployArgs`.
/// The file itself does not exist yet. A deployment that finds the same WASM for
/// its network in a registry returns `already_deployed` with the recorded
/// address. Every deployment that needs its own contract therefore needs its own
/// registry.
///
/// Bind the directory to a named variable such as `_dir`, and keep it until the
/// deployment ends. The pattern `_` would delete it at once.
///
/// # Panics
///
/// Panics with `label` if the directory cannot be created.
pub fn fresh_verifier_registry_tempdir(label: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir()
        .unwrap_or_else(|e| panic!("{label}: verifier-registry tempdir must succeed: {e}"));
    let path = dir.path().join("networks.toml");
    (dir, path)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;

    #[test]
    fn fresh_tempdir_returns_isolated_networks_toml_path() {
        let (dir, path) = fresh_verifier_registry_tempdir("unit");
        assert!(dir.path().is_dir(), "tempdir must exist");
        assert_eq!(path.file_name().unwrap(), "networks.toml");
        assert!(
            path.starts_with(dir.path()),
            "path must be inside the tempdir"
        );
    }

    #[test]
    fn two_calls_yield_distinct_directories() {
        let (d1, p1) = fresh_verifier_registry_tempdir("a");
        let (d2, p2) = fresh_verifier_registry_tempdir("b");
        assert_ne!(d1.path(), d2.path());
        assert_ne!(p1, p2);
    }
}
