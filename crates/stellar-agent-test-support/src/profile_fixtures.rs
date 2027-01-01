//! Profile files for the tests of both binaries, and unique profile names.
//!
//! `stellar-agent` and `stellar-agent-mcp` refuse a profile whose keyring entries
//! name another profile. A test that both refuse the same file needs one source
//! for its bytes, which is this module.

/// Returns a minimal valid profile of version 2 with the `noop` policy engine.
///
/// Every keyring entry derives from `owner_profile`. Pass the file's own name for
/// a profile as `stellar-agent profile init` writes it. Another name gives a copy
/// of another profile, which the wallet refuses.
///
/// The `noop` engine is intended. The check for a copied profile has to run for
/// every engine. With the V1 engine, a test could not tell whether the check runs
/// only while that engine is built.
///
/// The prefix `stellar-agent-owner-` is written out, because a dependency on
/// `stellar-agent-core` would be a cycle. The test
/// `the_cli_and_the_mcp_server_agree_on_the_same_mismatched_file` of
/// `stellar-agent-cli` compares it with the constant there.
#[must_use]
pub fn noop_profile_toml(owner_profile: &str, chain_id: &str, rpc_url: &str) -> String {
    format!(
        r#"
version = 2
chain_id = "{chain_id}"
rpc_url = "{rpc_url}"

[mcp_signer_default]
service = "stellar-agent-signer-{owner_profile}"
account = "init"

[mcp_nonce_key_alias]
service = "stellar-agent-nonce-{owner_profile}"
account = "default"

[audit_log_hash_chain_key_id]
service = "stellar-agent-audit-{owner_profile}"
account = "default"

[policy_owner_key_id]
service = "stellar-agent-owner-{owner_profile}"
account = "default"

[attestation_key_id]
service = "stellar-agent-attestation-{owner_profile}"
account = "default"

[counterparty_cache_key_id]
service = "stellar-agent-counterparty-{owner_profile}"
account = "default"

[policy]
engine = "noop"
"#
    )
}

/// A wallet folder whose default profile exists but cannot be read.
///
/// Both binaries have to refuse it. They must not treat it as a first run and use
/// the built-in testnet profile.
#[derive(Debug, Clone, Copy)]
pub enum UnusableDefaultProfile {
    /// `profiles/default.toml` is a directory.
    Directory,
    /// `profiles/default.toml` is a link without a target.
    #[cfg(unix)]
    DanglingFile,
    /// `profiles` is a link without a target.
    #[cfg(unix)]
    DanglingProfilesDir,
}

impl UnusableDefaultProfile {
    /// Every state that this platform can build without extra privileges.
    pub const ALL: &[Self] = &[
        Self::Directory,
        #[cfg(unix)]
        Self::DanglingFile,
        #[cfg(unix)]
        Self::DanglingProfilesDir,
    ];

    /// Builds the state in the wallet folder `home`, which has no profile yet.
    ///
    /// # Errors
    ///
    /// Returns the error of the file system operation that fails.
    pub fn create(self, home: &std::path::Path) -> std::io::Result<()> {
        let profiles = home.join("profiles");
        match self {
            Self::Directory => std::fs::create_dir_all(profiles.join("default.toml")),
            #[cfg(unix)]
            Self::DanglingFile => {
                std::fs::create_dir_all(&profiles)?;
                std::os::unix::fs::symlink(home.join("gone"), profiles.join("default.toml"))
            }
            #[cfg(unix)]
            Self::DanglingProfilesDir => {
                if profiles.is_dir() {
                    std::fs::remove_dir(&profiles)?;
                }
                std::os::unix::fs::symlink(home.join("gone"), profiles)
            }
        }
    }
}

/// Returns the new profile name `<prefix>-<pid>-<unix_secs>-<n>`.
///
/// Process ID and time separate names in the keyring of the platform, which all
/// processes share. The counter `n` separates names inside one process, where the
/// registry of audit writers is keyed by them.
#[must_use]
pub fn unique_profile_name(prefix: &str) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    format!(
        "{prefix}-{}-{unix_secs}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_profile_names_differ_within_one_process() {
        let first = unique_profile_name("fixture");
        let second = unique_profile_name("fixture");
        assert_ne!(first, second);
        let pid = std::process::id().to_string();
        for name in [&first, &second] {
            assert!(name.starts_with(&format!("fixture-{pid}-")), "{name}");
        }
    }
}
