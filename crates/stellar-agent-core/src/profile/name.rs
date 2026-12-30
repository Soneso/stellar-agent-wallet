//! Selection of a profile by name, and the checks of that name.
//!
//! The CLI and the MCP server share these functions, so both select the same
//! profile from the same input and refuse the same names.

use crate::profile::schema::Profile;

/// Returns the name that the profile's owner coordinate holds, or `default`.
///
/// The fallback would open the approvals of another profile. The caller must
/// have refused a mismatch through [`profile_name_mismatch_refusal`] first.
#[must_use]
pub fn profile_name_for_approval(profile: &Profile) -> String {
    derive_profile_name_from_owner_key(profile)
        .unwrap_or("default")
        .to_owned()
}

/// Quotes one argument for a POSIX shell, for a command the user can paste.
/// Double quotes around an apostrophe avoid a backslash that terminal output would double.
#[must_use]
pub fn shell_word(word: &str) -> String {
    if !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:@-".contains(&b))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r#"'"'"'"#))
    }
}

// A shell reads `<VAR>` as a redirection, so omit angle brackets.
const OWNER_SEED_PLACEHOLDER: &str = "OWNER_SEED";

/// The command that signs the rules of `profile_name`.
///
/// `OWNER_SEED` stands for the environment variable with the owner's secret
/// key, which only the user knows.
#[must_use]
pub fn sign_policy_command(profile_name: &str) -> String {
    format!(
        "stellar-agent profile sign-policy --profile {} --secret-env {OWNER_SEED_PLACEHOLDER}",
        shell_word(profile_name)
    )
}

/// The command that binds and signs the rules of a protected installation.
/// `OWNER_SEED` stands as in [`sign_policy_command`].
#[must_use]
pub fn enable_protections_command(profile_name: &str) -> String {
    format!(
        "stellar-agent profile enable-protections --profile {} --secret-env {OWNER_SEED_PLACEHOLDER}",
        shell_word(profile_name)
    )
}

/// The first signature must include the installation binding on protected profiles.
#[must_use]
pub fn first_signature_command(profile_name: &str, protected: bool) -> String {
    if protected {
        enable_protections_command(profile_name)
    } else {
        sign_policy_command(profile_name)
    }
}

/// The command that enrolls the owner key of `profile_name`. A caller adds
/// `--force` where an enrolled key is replaced.
///
/// `OWNER_SEED` stands as in [`sign_policy_command`].
#[must_use]
pub fn enroll_owner_key_command(profile_name: &str) -> String {
    enroll_owner_key_command_with_env(profile_name, OWNER_SEED_PLACEHOLDER)
}

/// Like [`enroll_owner_key_command`], using the name of the owner's secret variable.
#[must_use]
pub fn enroll_owner_key_command_with_env(profile_name: &str, secret_env: &str) -> String {
    format!(
        "stellar-agent profile enroll-owner-key --profile {} --secret-env {}",
        shell_word(profile_name),
        shell_word(secret_env)
    )
}

/// The command that explains how to change the owner. A message quotes it
/// instead of `enroll-owner-key --force`, which an established wallet refuses
/// until the previous owner has confirmed the new one.
pub const ENROLL_OWNER_KEY_HELP_COMMAND: &str = "stellar-agent profile enroll-owner-key --help";

/// The command that binds the signer of `profile_name` to its owner.
///
/// `OWNER_SEED` stands as in [`sign_policy_command`].
#[must_use]
pub fn bind_signer_command(profile_name: &str) -> String {
    bind_signer_command_with_env(profile_name, OWNER_SEED_PLACEHOLDER)
}

/// Like [`bind_signer_command`], using the name of the owner's secret variable.
#[must_use]
pub fn bind_signer_command_with_env(profile_name: &str, secret_env: &str) -> String {
    format!(
        "stellar-agent profile bind-signer --profile {} --owner-secret-env {}",
        shell_word(profile_name),
        shell_word(secret_env)
    )
}

/// The options of [`enroll_signer_command`] that enroll a key.
///
/// `SIGNER_SEED` stands for the environment variable with the signer's secret
/// key, as `OWNER_SEED` does in [`sign_policy_command`] for the owner's.
pub const ENROLL_SIGNER_OPTIONS: &str = "--secret-env SIGNER_SEED";

/// The option of [`enroll_signer_command`] that writes the identity record of
/// the stored key.
pub const REPAIR_SIGNER_OPTIONS: &str = "--repair-identity";

/// The `enroll-signer` command for `profile_name` with `options`, which are
/// [`ENROLL_SIGNER_OPTIONS`] or [`REPAIR_SIGNER_OPTIONS`]. A caller adds
/// `--force` where an enrolled key is replaced.
#[must_use]
pub fn enroll_signer_command(profile_name: &str, options: &str) -> String {
    format!(
        "stellar-agent profile enroll-signer --profile {} {options}",
        shell_word(profile_name)
    )
}

/// Where a resolved profile name came from.
///
/// Use this to tell a named profile from an unnamed one. The name alone does
/// not: `--profile default` names a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileNameSource {
    /// An explicit command-line argument (`--profile <NAME>`).
    Flag,
    /// The `STELLAR_AGENT_PROFILE` environment variable.
    Env,
    /// Neither input was given, so the name is `default`.
    Default,
}

impl ProfileNameSource {
    pub(crate) fn selection_description(self) -> &'static str {
        match self {
            Self::Flag => "it was selected by `--profile`",
            Self::Env => "it was selected by the `STELLAR_AGENT_PROFILE` environment variable",
            Self::Default => "no `--profile` flag was given",
        }
    }

    /// Returns the stable value for log fields.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Env => "env",
            Self::Default => "default",
        }
    }

    /// Returns `true` when the operator named a profile.
    ///
    /// A named profile without a file must refuse. Only an unnamed one may be
    /// replaced by the built-in testnet profile.
    #[must_use]
    pub fn is_explicit(self) -> bool {
        !matches!(self, Self::Default)
    }
}

impl std::fmt::Display for ProfileNameSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A resolved profile name together with the input it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfileName {
    /// The profile name, which is not yet checked as a path component.
    pub name: String,
    /// Which input supplied it.
    pub source: ProfileNameSource,
}

impl ResolvedProfileName {
    /// Creates the result for a name that the operator gave as an argument.
    ///
    /// This source passes [`check_explicit_selection`], so never call it with a
    /// name from the environment or a default.
    #[must_use]
    pub fn from_flag(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            source: ProfileNameSource::Flag,
        }
    }
}

/// Refuses a protected profile that the operator did not name with `--profile`.
///
/// A forgotten environment variable or the default must not direct a command
/// at real funds.
///
/// # Errors
/// Returns `ProfileLoadError::ProtectedRequiresExplicitProfile` for a profile
/// with mainnet protections whose name has another source than the flag.
pub fn check_explicit_selection(
    profile: &Profile,
    resolved: &ResolvedProfileName,
) -> Result<(), super::loader::ProfileLoadError> {
    if profile.protection_requirements().is_protected() {
        match resolved.source {
            ProfileNameSource::Flag => {}
            ProfileNameSource::Env | ProfileNameSource::Default => {
                return Err(
                    super::loader::ProfileLoadError::ProtectedRequiresExplicitProfile {
                        name: resolved.name.clone(),
                        named_by: resolved.source,
                    },
                );
            }
        }
    }
    Ok(())
}

/// Resolves the profile name from `arg`, then `STELLAR_AGENT_PROFILE`, then
/// `default`.
///
/// The name is not checked. A caller that joins it into a path must first call
/// [`validate_path_component_ascii_safe`]; the profile loader does so itself.
///
/// A value of the variable that is not valid UTF-8 is not skipped, so that it
/// cannot select `default`. Each invalid part becomes U+FFFD, which no valid name
/// holds.
#[must_use]
pub fn resolve_profile_name(arg: Option<&str>) -> ResolvedProfileName {
    let env_value = std::env::var_os(PROFILE_ENV_VAR);
    resolve_from_parts(
        arg,
        env_value.map(|value| value.to_string_lossy().into_owned()),
    )
}

/// The environment variable that names the profile without `--profile`.
pub const PROFILE_ENV_VAR: &str = "STELLAR_AGENT_PROFILE";

/// The longest name that [`validate_path_component_ascii_safe`] accepts, in
/// bytes. A text that holds a name can derive its own longest form from it.
pub const MAX_PATH_COMPONENT_BYTES: usize = 64;

/// Takes the environment value as an argument, because a test cannot set the
/// variable without unsafe code.
fn resolve_from_parts(arg: Option<&str>, env_value: Option<String>) -> ResolvedProfileName {
    if let Some(name) = arg {
        return ResolvedProfileName::from_flag(name);
    }
    match env_value {
        Some(name) => ResolvedProfileName {
            name,
            source: ProfileNameSource::Env,
        },
        None => ResolvedProfileName {
            name: "default".to_owned(),
            source: ProfileNameSource::Default,
        },
    }
}

/// Checks that a name is safe as one component of a file path.
///
/// It stops a name that leaves the directory of the wallet or that opens a
/// device. The rules hold on each platform, so a profile can move between them.
///
/// The name must have 1 to 64 printable ASCII characters. It must not contain
/// `/`, `\`, `:` or `..`, equal `.`, or begin with `-`. It must not name a
/// Windows device. A leading `-` is refused, because an operator types the name
/// into commands, where it would read as a flag.
///
/// # Errors
///
/// Returns the rule that the name breaks, as fixed text. For a device the text
/// shows the device name from a table, not the input.
pub fn validate_path_component_ascii_safe(s: &str) -> Result<(), &'static str> {
    if s.is_empty() {
        return Err("must not be empty");
    }
    if s.len() > MAX_PATH_COMPONENT_BYTES {
        return Err("must be at most 64 characters");
    }
    if s == "." || s == ".." {
        return Err("must not be '.' or '..'");
    }
    for ch in s.chars() {
        if !ch.is_ascii() || ch.is_ascii_control() {
            return Err("must contain only printable ASCII characters");
        }
        if matches!(ch, '/' | '\\' | ':') {
            return Err(r"must not contain '/', '\', or ':' characters");
        }
    }
    if s.contains("..") {
        return Err("must not contain '..' (path traversal)");
    }
    if s.starts_with('-') {
        return Err("must not begin with '-'");
    }
    if let Some(refusal) = windows_reserved_device_refusal(s) {
        return Err(refusal);
    }
    if let Some(refusal) = windows_console_device_refusal(s) {
        return Err(refusal);
    }
    Ok(())
}

/// Pairs each device with its refusal, so that no row can name another device.
macro_rules! windows_device_table {
    ($kind:literal; $($device:literal),+ $(,)?) => {
        [$((
            $device,
            concat!("must not be the Windows ", $kind, " device name '", $device, "'"),
        )),+]
    };
}

/// The names that Windows resolves to a device by their stem.
///
/// The superscript forms, such as `COM¹`, are absent because both consumers
/// remove or refuse non-ASCII characters first.
const WINDOWS_RESERVED_DEVICES: [(&str, &str); 22] = windows_device_table![
    "reserved";
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// The names that Windows resolves to a device only as a whole name.
const WINDOWS_CONSOLE_DEVICES: [(&str, &str); 2] =
    windows_device_table!["console"; "CONIN$", "CONOUT$"];

/// Returns the refusal when Windows would open a reserved device for `name`.
///
/// A file such as `NUL.toml` opens the device, so a write to it is lost.
///
/// The name is cut at the first `.` and then loses its trailing spaces. The
/// other order would miss `nul .toml`, which Windows also resolves to the
/// device.
///
/// The path builders in [`crate::profile::schema`] use this table too, but
/// prefix such a stem with `_` instead of refusing it.
#[must_use]
pub(super) fn windows_reserved_device_refusal(name: &str) -> Option<&'static str> {
    let truncated = name
        .split_once('.')
        .map_or(name, |(head, _)| head)
        .trim_end_matches(' ');
    WINDOWS_RESERVED_DEVICES
        .iter()
        .find(|(device, _)| truncated.eq_ignore_ascii_case(device))
        .map(|&(_, refusal)| refusal)
}

/// Returns the refusal when `name` as a whole is a Windows console device.
///
/// The directory `<data_root>/counterparty/<profile>` uses the bare name. A
/// name with an extension, such as `CONIN$.toml`, is an ordinary file and stays
/// valid.
#[must_use]
fn windows_console_device_refusal(name: &str) -> Option<&'static str> {
    WINDOWS_CONSOLE_DEVICES
        .iter()
        .find(|(device, _)| name.eq_ignore_ascii_case(device))
        .map(|&(_, refusal)| refusal)
}

/// The keyring service prefix of owner keys; the profile name follows it.
pub const OWNER_KEY_SERVICE_PREFIX: &str = "stellar-agent-owner-";

/// Returns the profile name that the owner-key coordinate holds.
///
/// `None` means that the service lacks [`OWNER_KEY_SERVICE_PREFIX`]. The caller
/// must refuse then and not use `default`, which can be another profile.
#[must_use]
pub fn derive_profile_name_from_owner_key(profile: &Profile) -> Option<&str> {
    profile
        .policy_owner_key_id
        .service
        .strip_prefix(OWNER_KEY_SERVICE_PREFIX)
}

/// What a name mismatch does to the state of a profile on one surface.
///
/// The caller passes the layout of its own surface, so that the refusal
/// describes the right files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileStateLayout {
    /// The layout of the MCP server: the signed policy, the approval store and
    /// the window state all follow the derived name.
    DerivedThroughout,
    /// The layout of the CLI: the signed policy and the owner key follow the
    /// derived name, the approval store and the window state file the selected
    /// one.
    ///
    /// The audit log and the window-state key are in neither group, because the
    /// profile file can name both itself.
    PolicyDerivedStateRequested,
}

impl ProfileStateLayout {
    fn consequence_clause(self) -> &'static str {
        match self {
            Self::DerivedThroughout => {
                "the signed policy file, pending-approval store, and policy-window \
                 state would be read and written under the name that field derives, \
                 not the selected one"
            }
            Self::PolicyDerivedStateRequested => {
                "the signed policy file and the owner-key keyring entry would be \
                 read under the name that field derives while the pending-approval \
                 store and the policy-window state file stay keyed on the selected \
                 name, so the run would be governed by one profile's policy and \
                 accounted against another's state"
            }
        }
    }
}

/// The owner-key coordinate of a profile does not hold the selected name.
///
/// The text repeats neither name nor the stored service: the profile file can
/// hold anything in that field. Show [`Self::message`] to the operator, because
/// `Display` omits the consequence and the recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileNameMismatch {
    names_another_profile: bool,
}

impl ProfileNameMismatch {
    /// Returns `true` when the coordinate holds the name of another profile, and
    /// `false` when it holds none.
    #[must_use]
    pub fn names_another_profile(&self) -> bool {
        self.names_another_profile
    }

    /// Returns the refusal text with the consequence under `layout` and the
    /// recovery.
    #[must_use]
    pub fn message(&self, layout: ProfileStateLayout) -> String {
        format!(
            "{self}; {}. A profile file renamed or copied from another profile must \
             be re-created with `stellar-agent profile init --profile NAME`, or its \
             policy_owner_key_id.service corrected to '{OWNER_KEY_SERVICE_PREFIX}NAME', \
             where NAME is the selected profile name",
            layout.consequence_clause()
        )
    }
}

impl std::fmt::Display for ProfileNameMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.names_another_profile {
            f.write_str(
                "the selected profile's policy_owner_key_id.service names a different \
                 profile",
            )
        } else {
            write!(
                f,
                "the selected profile's policy_owner_key_id.service does not carry the \
                 '{OWNER_KEY_SERVICE_PREFIX}' prefix a profile name is derived from"
            )
        }
    }
}

/// Returns a refusal when the profile does not hold the name it was selected by.
///
/// A copied or renamed profile file still names its source. Parts of its state
/// would then come from the other profile. The caller must refuse before it
/// derives a store, a policy path or a key from the profile.
///
/// The check does not depend on the policy engine, because the derivations run
/// for each engine.
#[must_use]
pub fn profile_name_mismatch_refusal(
    profile: &Profile,
    requested_name: &str,
) -> Option<ProfileNameMismatch> {
    let derived = derive_profile_name_from_owner_key(profile);
    if derived == Some(requested_name) {
        return None;
    }
    Some(ProfileNameMismatch {
        names_another_profile: derived.is_some(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    // ── validate_path_component_ascii_safe ───────────────────────────────────

    fn named_profile_on(
        chain: super::super::caip2::Caip2,
        name: &str,
        signer_service: &str,
        signer_account: &str,
        nonce_service: &str,
        nonce_account: &str,
    ) -> Profile {
        let mut profile = Profile::builder_testnet_named(
            name,
            signer_service,
            signer_account,
            nonce_service,
            nonce_account,
        )
        .build();
        profile.chain_id = chain;
        profile
    }

    fn selection_profile(chain: super::super::caip2::Caip2, name: &str) -> Profile {
        named_profile_on(chain, name, "s", "a", "n", "a")
    }

    fn protected_testnet_profile(name: &str) -> Profile {
        Profile::builder_testnet_named(name, "s", "a", "n", "a")
            .protections(super::super::protections::ProtectionSetting::MainnetEquivalent)
            .build()
    }

    #[test]
    #[serial_test::serial]
    fn protected_selection_flag_passes_for_both_chains_and_default_name() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::caip2::Caip2;
        for name in ["alice", "default"] {
            let resolved = ResolvedProfileName::from_flag(name);
            assert_eq!(resolved.source, ProfileNameSource::Flag);
            assert_eq!(resolved.name, name);
            for profile in [
                selection_profile(Caip2::Testnet, name),
                selection_profile(Caip2::Mainnet, name),
                protected_testnet_profile(name),
            ] {
                assert!(check_explicit_selection(&profile, &resolved).is_ok());
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_selection_environment_refuses() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::caip2::Caip2;
        let resolved = resolve_from_parts(None, Some("alice".to_owned()));
        for profile in [
            selection_profile(Caip2::Mainnet, "alice"),
            protected_testnet_profile("alice"),
        ] {
            let err = check_explicit_selection(&profile, &resolved)
                .expect_err("implicit protected selection refuses");
            assert!(matches!(
                err,
                super::super::loader::ProfileLoadError::ProtectedRequiresExplicitProfile {
                    ref name,
                    named_by: ProfileNameSource::Env,
                } if name == "alice"
            ));
            let rendered = err.to_string();
            assert!(
                rendered.contains("carries mainnet protections"),
                "{rendered}"
            );
            assert!(
                rendered.contains("`STELLAR_AGENT_PROFILE` environment variable"),
                "{rendered}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_selection_default_refuses() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::caip2::Caip2;
        let resolved = resolve_from_parts(None, None);
        for profile in [
            selection_profile(Caip2::Mainnet, "default"),
            protected_testnet_profile("default"),
        ] {
            let err = check_explicit_selection(&profile, &resolved)
                .expect_err("implicit protected selection refuses");
            assert!(matches!(
                err,
                super::super::loader::ProfileLoadError::ProtectedRequiresExplicitProfile {
                    ref name,
                    named_by: ProfileNameSource::Default,
                } if name == "default"
            ));
            let rendered = err.to_string();
            assert!(
                rendered.contains("carries mainnet protections"),
                "{rendered}"
            );
            assert!(
                rendered.contains("no `--profile` flag was given"),
                "{rendered}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn testnet_selection_environment_and_default_pass() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::caip2::Caip2;
        for resolved in [
            resolve_from_parts(None, Some("alice".to_owned())),
            resolve_from_parts(None, None),
        ] {
            assert!(
                check_explicit_selection(
                    &selection_profile(Caip2::Testnet, &resolved.name),
                    &resolved
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn validate_path_component_accepts_simple_names() {
        assert!(validate_path_component_ascii_safe("default").is_ok());
        assert!(validate_path_component_ascii_safe("profile123").is_ok());
    }

    #[test]
    fn validate_path_component_rejects_empty() {
        assert!(validate_path_component_ascii_safe("").is_err());
    }

    #[test]
    fn validate_path_component_rejects_dot_dot() {
        assert!(validate_path_component_ascii_safe("..").is_err());
    }

    #[test]
    fn validate_path_component_rejects_traversal_slash() {
        assert!(validate_path_component_ascii_safe("../foo").is_err());
    }

    #[test]
    fn validate_path_component_rejects_slash() {
        assert!(validate_path_component_ascii_safe("a/b").is_err());
    }

    #[test]
    fn validate_path_component_rejects_backslash() {
        assert!(validate_path_component_ascii_safe("a\\b").is_err());
    }

    #[test]
    fn validate_path_component_rejects_embedded_dot_dot() {
        assert!(validate_path_component_ascii_safe("foo..bar").is_err());
    }

    #[test]
    fn validate_path_component_rejects_over_64_chars() {
        let long = "a".repeat(65);
        assert!(validate_path_component_ascii_safe(&long).is_err());
    }

    // ── validate_path_component_ascii_safe: Windows reserved device names ────

    /// Returns `name` with every second character lower-cased, so a validator
    /// that compared case-sensitively passes neither the upper nor the lower
    /// form by accident.
    fn alternating_case(name: &str) -> String {
        name.char_indices()
            .map(|(index, ch)| {
                if index % 2 == 0 {
                    ch.to_ascii_uppercase()
                } else {
                    ch.to_ascii_lowercase()
                }
            })
            .collect()
    }

    #[test]
    fn every_windows_reserved_device_is_rejected_in_any_letter_case() {
        for (device, _) in WINDOWS_RESERVED_DEVICES {
            for form in [
                device.to_ascii_uppercase(),
                device.to_ascii_lowercase(),
                alternating_case(device),
            ] {
                let reason = validate_path_component_ascii_safe(&form).expect_err(
                    "a Windows reserved device name must be refused in any letter case",
                );
                assert!(
                    reason.contains(device),
                    "the refusal for '{form}' must name the device it matched: {reason}"
                );
            }
        }
    }

    #[test]
    fn a_windows_reserved_device_is_rejected_with_an_extension() {
        // Windows resolves `NUL.toml` to the device, not to a file, so an
        // extension does not make a reserved name usable.
        for (device, _) in WINDOWS_RESERVED_DEVICES {
            for suffix in [".toml", ".jsonl", ".a.b"] {
                let name = format!("{}{suffix}", device.to_ascii_lowercase());
                let reason = validate_path_component_ascii_safe(&name)
                    .expect_err("a reserved device name with an extension must be refused");
                assert!(
                    reason.contains(device),
                    "the refusal for '{name}' must name the device it matched: {reason}"
                );
            }
        }
    }

    #[test]
    fn a_windows_reserved_device_is_rejected_with_trailing_spaces_and_dots() {
        // NT truncates at the first `.` and strips trailing spaces from what is
        // left, in that order. `"nul .toml"` is the case that separates the two
        // orders: it ends in `l`, so a trim-then-split reading leaves the stem
        // `"nul "` and accepts the name, while NT opens the device.
        for name in [
            "nul ",
            "nul.",
            "NUL  ",
            "nul. ",
            "nul .",
            "nul .toml",
            "con .cfg",
            "com1 .x",
            "LPT9   .jsonl",
            "nul.toml ",
            "COM1.",
            "lpt9 .",
        ] {
            let reason = validate_path_component_ascii_safe(name).expect_err(
                "trailing spaces and dots must not smuggle a reserved device name through",
            );
            assert!(
                reason.contains("Windows reserved device name"),
                "'{name}' must be refused as a device, not for another reason: {reason}"
            );
        }

        // A doubled dot is refused earlier, by the traversal rule, whatever the
        // stem in front of it: the two refusals overlap here and traversal is
        // the stronger claim about the name.
        assert_eq!(
            validate_path_component_ascii_safe("NUL..")
                .expect_err("a name carrying '..' must be refused"),
            "must not contain '..' (path traversal)"
        );
    }

    #[test]
    fn names_that_only_resemble_a_reserved_device_are_accepted() {
        // `COM0`, `COM10`, and `LPT0` are not devices on Windows, and neither
        // is any name that merely starts with a device name.
        for name in [
            "COM0",
            "com0",
            "COM10",
            "com10",
            "LPT0",
            "lpt0",
            "connect",
            "prolog",
            "auxiliary",
            "nullify",
            "combo",
            "laptop",
            "com1x",
            "nul-1",
            "console.toml",
            "nul x",
            "x nul",
        ] {
            assert!(
                validate_path_component_ascii_safe(name).is_ok(),
                "'{name}' is not a Windows device and must stay a valid profile name"
            );
        }
    }

    // ── validate_path_component_ascii_safe: console device names ─────────────

    #[test]
    fn the_console_device_names_are_rejected_in_any_letter_case() {
        // A profile name reaches the filesystem unprefixed as the
        // counterparty-cache directory component, which is the shape the
        // console layer resolves.
        for (name, device) in [
            ("CONIN$", "CONIN$"),
            ("conin$", "CONIN$"),
            ("CoNiN$", "CONIN$"),
            ("CONOUT$", "CONOUT$"),
            ("conout$", "CONOUT$"),
        ] {
            let reason = validate_path_component_ascii_safe(name)
                .expect_err("a console device name must be refused in any letter case");
            assert_eq!(
                reason,
                format!("must not be the Windows console device name '{device}'")
            );
        }
    }

    #[test]
    fn only_the_exact_console_device_name_is_rejected() {
        // The console layer matches the whole name (no truncation at `.`, no
        // trailing-space trim), so each of these is an ordinary file on Windows.
        // They pass only if the console check is exact rather than stem-matched.
        for name in ["conin$.toml", "conin$ ", "myconin$", "conin$x", "conout$.x"] {
            assert!(
                validate_path_component_ascii_safe(name).is_ok(),
                "'{name}' is not the console device and must stay a valid profile name"
            );
        }
    }

    #[test]
    fn a_leading_dot_does_not_make_the_extension_the_stem() {
        // NT truncates at the first `.`, so `.nul` reduces to the empty name and
        // resolves to no device: the device has to be what precedes the dot.
        assert!(validate_path_component_ascii_safe(".nul").is_ok());
    }

    // ── validate_path_component_ascii_safe: leading '-' ──────────────────────

    #[test]
    fn a_leading_dash_is_rejected() {
        for name in ["-x", "-", "--profile", "-rf"] {
            let reason = validate_path_component_ascii_safe(name)
                .expect_err("a name beginning with '-' must be refused");
            assert_eq!(reason, "must not begin with '-'");
        }
    }

    #[test]
    fn dashes_anywhere_but_the_first_character_are_accepted() {
        for name in ["x-", "a-b", "smoke-fp2", "alice-prod", "a--b"] {
            assert!(
                validate_path_component_ascii_safe(name).is_ok(),
                "'{name}' carries a dash away from the first character and must be accepted"
            );
        }
    }

    // ── windows_reserved_device_refusal / windows_console_device_refusal ─────

    #[test]
    fn the_console_device_table_holds_exactly_the_two_console_names() {
        let devices: Vec<&str> = WINDOWS_CONSOLE_DEVICES
            .iter()
            .map(|&(device, _)| device)
            .collect();
        assert_eq!(devices, vec!["CONIN$", "CONOUT$"]);
    }

    #[test]
    fn the_path_builders_never_see_a_console_device_name() {
        // `audit_log_file_stem` maps `$` to `_`, so `CONIN$` reaches the path
        // builders as `CONIN_`. The console check is therefore the validator's
        // alone, and the sanitizing consumers cannot be affected by it.
        assert!(windows_console_device_refusal("CONIN$").is_some());
        assert!(windows_console_device_refusal("CONIN_").is_none());
        assert!(windows_reserved_device_refusal("CONIN$").is_none());
        assert!(windows_reserved_device_refusal("CONIN_").is_none());
    }

    #[test]
    fn the_reserved_device_table_holds_exactly_the_windows_devices() {
        let devices: Vec<&str> = WINDOWS_RESERVED_DEVICES
            .iter()
            .map(|&(device, _)| device)
            .collect();
        assert_eq!(
            devices,
            vec![
                "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
                "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8",
                "LPT9",
            ]
        );
    }

    #[test]
    fn the_sanitised_stem_shape_the_path_builders_pass_is_answered_identically() {
        // `audit_log_file_stem` maps every character outside `[A-Za-z0-9_-]` to
        // `_` before consulting this table, so its input can carry neither a
        // `.` nor a trailing space. Pinning both shapes keeps the shared table
        // from changing the path builders' answers.
        assert!(windows_reserved_device_refusal("CON").is_some());
        assert!(windows_reserved_device_refusal("_CON").is_none());
        assert!(windows_reserved_device_refusal("CON_toml").is_none());
        assert!(windows_reserved_device_refusal("connect").is_none());
    }

    #[test]
    fn the_validator_refuses_colons_before_the_device_table() {
        assert!(
            validate_path_component_ascii_safe("nul:stream")
                .expect_err("a name carrying ':' must be refused")
                .contains("':'"),
            "the validator refuses ':' before the device table is reached"
        );
    }

    // ── resolve_profile_name ─────────────────────────────────────────────────

    #[test]
    fn arg_wins_and_reports_flag() {
        let resolved = resolve_from_parts(Some("myprofile"), None);
        assert_eq!(resolved.name, "myprofile");
        assert_eq!(resolved.source, ProfileNameSource::Flag);
    }

    #[test]
    fn env_is_used_when_no_arg() {
        let resolved = resolve_from_parts(None, Some("from-env".to_owned()));
        assert_eq!(resolved.name, "from-env");
        assert_eq!(resolved.source, ProfileNameSource::Env);
    }

    #[test]
    fn arg_beats_env() {
        let resolved = resolve_from_parts(Some("explicit"), Some("from-env".to_owned()));
        assert_eq!(resolved.name, "explicit");
        assert_eq!(resolved.source, ProfileNameSource::Flag);
    }

    #[test]
    fn neither_input_falls_back_to_default() {
        let resolved = resolve_from_parts(None, None);
        assert_eq!(resolved.name, "default");
        assert_eq!(resolved.source, ProfileNameSource::Default);
    }

    #[test]
    fn explicit_default_name_is_not_the_default_source() {
        // The distinction the MCP server's no-fallback rule depends on: an
        // explicitly-named `default` is a named profile, not an absent name.
        // Both explicit inputs must report an explicit source even though the
        // resolved string is identical to the fallback.
        let from_flag = resolve_from_parts(Some("default"), None);
        assert_eq!(from_flag.name, "default");
        assert_eq!(from_flag.source, ProfileNameSource::Flag);
        assert!(from_flag.source.is_explicit());

        let from_env = resolve_from_parts(None, Some("default".to_owned()));
        assert_eq!(from_env.name, "default");
        assert_eq!(from_env.source, ProfileNameSource::Env);
        assert!(from_env.source.is_explicit());
    }

    #[test]
    fn public_entry_point_gives_the_argument_precedence() {
        // Covers the wiring from `resolve_profile_name` into the table above
        // for the one arm that is independent of ambient environment state.
        let resolved = resolve_profile_name(Some("acme"));
        assert_eq!(resolved.name, "acme");
        assert_eq!(resolved.source, ProfileNameSource::Flag);
    }

    #[test]
    fn source_tokens_are_stable() {
        assert_eq!(ProfileNameSource::Flag.as_str(), "flag");
        assert_eq!(ProfileNameSource::Env.as_str(), "env");
        assert_eq!(ProfileNameSource::Default.as_str(), "default");
        assert!(!ProfileNameSource::Default.is_explicit());
    }

    // ── profile_name_mismatch_refusal ────────────────────────────────────────

    /// Builds a profile whose per-profile keyring coordinates are derived from
    /// `name`, as `profile init --profile <name>` writes them.
    fn named_profile(name: &str) -> Profile {
        named_profile_on(
            super::super::caip2::Caip2::Testnet,
            name,
            "svc",
            "acct",
            "nonce-svc",
            "nonce-acct",
        )
    }

    #[test]
    #[serial_test::serial]
    fn matching_names_produce_no_refusal() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = named_profile("alice");
        assert_eq!(profile_name_mismatch_refusal(&profile, "alice"), None);
    }

    #[test]
    #[serial_test::serial]
    fn copied_profile_file_refuses_and_names_the_field() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The realistic path: `default.toml` copied to `alice.toml` without
        // re-deriving its keyring coordinates.
        let profile = named_profile("default");
        let refusal = profile_name_mismatch_refusal(&profile, "alice")
            .expect("a profile naming 'default' must not serve as 'alice'");

        assert!(refusal.names_another_profile());

        for message in [
            refusal.message(ProfileStateLayout::DerivedThroughout),
            refusal.message(ProfileStateLayout::PolicyDerivedStateRequested),
        ] {
            assert!(
                message.contains("policy_owner_key_id.service names a different profile"),
                "refusal must name the offending field: {message}"
            );
            assert!(
                message.contains("profile init --profile NAME"),
                "refusal must name the recovery command: {message}"
            );
            assert!(
                message.contains(
                    "policy_owner_key_id.service corrected to 'stellar-agent-owner-NAME'"
                ),
                "refusal must name the field-edit recovery path: {message}"
            );
            for value in ["'alice'", "'default'", "stellar-agent-owner-default"] {
                assert!(
                    !message.contains(value),
                    "refusal must not repeat a name or the stored service: {message}"
                );
            }
        }
    }

    /// A seed pasted into the owner-key coordinate or typed as the profile
    /// name never reaches the refusal, its `Debug`, or either layout's text.
    #[test]
    #[serial_test::serial]
    fn a_mismatch_never_repeats_the_service_or_the_name() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::rejected_value::{assert_no_marker_in_text, seed_marker};
        let seed = seed_marker();
        let mut profile = named_profile("alice");
        let named_by_seed = format!("{OWNER_KEY_SERVICE_PREFIX}{seed}");
        let named_alice = format!("{OWNER_KEY_SERVICE_PREFIX}alice");
        for (service, requested) in [
            (named_by_seed.as_str(), "alice"),
            (seed.as_str(), "alice"),
            (seed.as_str(), seed.as_str()),
            (named_alice.as_str(), seed.as_str()),
        ] {
            profile.policy_owner_key_id =
                crate::profile::schema::KeyringEntryRef::new(service, "default");
            let refusal = profile_name_mismatch_refusal(&profile, requested)
                .expect("the coordinate names another profile or none");
            assert_no_marker_in_text(&format!("{refusal} {refusal:?}"), &seed);
            for layout in [
                ProfileStateLayout::DerivedThroughout,
                ProfileStateLayout::PolicyDerivedStateRequested,
            ] {
                assert_no_marker_in_text(&refusal.message(layout), &seed);
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn each_layout_states_its_own_state_placement() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The two surfaces do not key their per-profile state the same way, so
        // one message cannot be truthful for both. The MCP reads and writes all
        // of it under the derived name; the CLI keys the approval store and
        // window state on the SELECTED name while the signed policy and owner
        // key follow the derived one.
        let profile = named_profile("default");
        let refusal =
            profile_name_mismatch_refusal(&profile, "alice").expect("mismatch must be reported");

        let derived_throughout = refusal.message(ProfileStateLayout::DerivedThroughout);
        assert!(
            derived_throughout.contains("read and written under the name that field derives"),
            "the derived-throughout layout must say all state moves: {derived_throughout}"
        );
        assert!(
            !derived_throughout.contains("stay keyed on"),
            "the derived-throughout layout must not claim a split: {derived_throughout}"
        );

        let split = refusal.message(ProfileStateLayout::PolicyDerivedStateRequested);
        assert!(
            split.contains("stay keyed on the selected name"),
            "the split layout must name the state that follows the selected name: {split}"
        );
        assert!(
            !split.contains("read and written under the name that field derives"),
            "the split layout must not repeat the derived-throughout claim: {split}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn noop_engine_profile_is_checked_too() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The check must not be attached to the V1 policy-engine derivation:
        // Noop profiles never reach it, yet the approval-store derivation,
        // which resolves a mismatch to `default`, runs for every engine.
        let mut profile = named_profile("default");
        profile.policy.engine = crate::profile::schema::PolicyEngineKind::Noop;
        let refusal = profile_name_mismatch_refusal(&profile, "alice")
            .expect("a Noop-engine profile must be reconciled exactly like a V1 one");
        assert!(
            refusal
                .message(ProfileStateLayout::PolicyDerivedStateRequested)
                .contains("policy_owner_key_id.service names a different profile")
        );
    }

    #[test]
    #[serial_test::serial]
    fn absent_owner_key_prefix_is_a_mismatch_not_a_default() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = named_profile("alice");
        profile.policy_owner_key_id =
            crate::profile::schema::KeyringEntryRef::new("hand-written", "default");

        assert_eq!(
            derive_profile_name_from_owner_key(&profile),
            None,
            "a coordinate without the prefix yields no name at all"
        );

        let refusal = profile_name_mismatch_refusal(&profile, "alice")
            .expect("a service field without the owner-key prefix must refuse");
        assert!(!refusal.names_another_profile());

        let message = refusal.message(ProfileStateLayout::DerivedThroughout);
        assert!(
            message.contains("does not carry the 'stellar-agent-owner-' prefix"),
            "refusal must explain the absent prefix: {message}"
        );
        assert!(
            !message.contains("names a different profile"),
            "no profile name can be derived, so none may be claimed: {message}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_prefixless_service_never_resolves_to_the_default_profile() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The failure this guards: treating a prefix-less coordinate as
        // `"default"` would let a hand-written profile silently operate on the
        // default profile's state under any requested name.
        let mut profile = named_profile("default");
        profile.policy_owner_key_id =
            crate::profile::schema::KeyringEntryRef::new("hand-written", "default");
        assert!(
            profile_name_mismatch_refusal(&profile, "default").is_some(),
            "a prefix-less coordinate must refuse even when 'default' is requested"
        );
    }

    #[test]
    #[serial_test::serial]
    fn the_synthesised_first_run_profile_reconciles_as_default() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The zero-config startup path loads or synthesizes `default`; that
        // profile must pass the reconciliation check unchanged.
        let profile = named_profile("default");
        assert_eq!(profile_name_mismatch_refusal(&profile, "default"), None);
    }

    #[test]
    #[serial_test::serial]
    fn the_display_rendering_carries_no_state_layout_claim() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // `Display` is layout-independent by construction: a caller that has
        // not chosen a `ProfileStateLayout` must not emit a claim about where
        // the operator's state lives.
        let profile = named_profile("default");
        let refusal =
            profile_name_mismatch_refusal(&profile, "alice").expect("mismatch must be reported");
        let display = refusal.to_string();
        assert!(display.contains("policy_owner_key_id.service names a different profile"));
        assert!(!display.contains("policy-window state"));
    }

    #[test]
    #[serial_test::serial]
    fn the_derived_name_matches_the_constructor_it_inverts() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The constructor and this inverse are the two halves of one contract;
        // pinning them against each other is what keeps the prefix single.
        let coord = crate::profile::schema::KeyringEntryRef::default_owner_key("acme");
        let mut profile = named_profile("acme");
        profile.policy_owner_key_id = coord;
        assert_eq!(derive_profile_name_from_owner_key(&profile), Some("acme"));
    }

    #[test]
    fn shell_word_quotes_one_argument() {
        for (input, expected) in [
            ("alpha_1./:@-", "alpha_1./:@-"),
            ("", "''"),
            ("two words", "'two words'"),
            ("owner's", r#"'owner'"'"'s'"#),
            ("a;b", "'a;b'"),
            ("$name", "'$name'"),
            ("`id`", "'`id`'"),
        ] {
            assert_eq!(shell_word(input), expected);
        }
    }

    #[test]
    fn owner_commands_quote_the_variable_name() {
        let env = "owner's seed";
        assert!(
            enroll_owner_key_command_with_env("p", env)
                .ends_with(r#"--secret-env 'owner'"'"'s seed'"#)
        );
        assert!(
            bind_signer_command_with_env("p", env)
                .ends_with(r#"--owner-secret-env 'owner'"'"'s seed'"#)
        );
        assert_eq!(
            enroll_owner_key_command_with_env("p", OWNER_SEED_PLACEHOLDER),
            enroll_owner_key_command("p")
        );
        assert_eq!(
            bind_signer_command_with_env("p", OWNER_SEED_PLACEHOLDER),
            bind_signer_command("p")
        );
    }
}
