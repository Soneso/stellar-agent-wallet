//! The oracle a protected profile needs before enablement and protected writes.
//!
//! An oracle is usable when the profile sets `oracle_provider_url` and holds
//! the matching `providers.oracle` record. The profile loader checks that
//! record when it reads the file: an HTTPS endpoint, a host other than the
//! primary's, an operator other than the primary's, and the independence
//! assertion.
//! [`require_protected_oracle`](crate::protected::oracle::require_protected_oracle)
//! decides presence on a supplied profile, so `profile enable-protections`, the CLI
//! write path, and the MCP write admission refuse with the same code.

use crate::error::{ProtectedOracleGap, ValidationError};
use crate::profile::schema::Profile;

fn present_protected_oracle_url(profile: &Profile) -> Result<&url::Url, ValidationError> {
    let refuse = |gap| Err(ValidationError::ProtectedOracleRequired { gap });
    let Some(url) = profile.oracle_provider_url.as_ref() else {
        return refuse(ProtectedOracleGap::UrlMissing);
    };
    if profile
        .providers
        .as_ref()
        .and_then(|providers| providers.oracle.as_ref())
        .is_none()
    {
        return refuse(ProtectedOracleGap::RecordMissing);
    }
    Ok(url)
}

/// Checks oracle URL and record presence without selecting scope or reading disk.
///
/// The check reads presence only; whether the endpoint answers is the
/// action's own concern when it reads the oracle.
///
/// # Errors
///
/// [`ValidationError::ProtectedOracleRequired`] with
/// [`ProtectedOracleGap::UrlMissing`] when `oracle_provider_url` is unset, and
/// with [`ProtectedOracleGap::RecordMissing`] when the URL is set and the
/// profile holds no `providers.oracle` record.
pub fn require_protected_oracle(profile: &Profile) -> Result<(), ValidationError> {
    present_protected_oracle_url(profile).map(|_| ())
}

/// Checks the consumed oracle and primary records against the stored profile.
///
/// This local check performs no network or keyring access.
///
/// # Errors
/// Returns the oracle presence refusal, or `ProtectionsEnablementInvalid` naming
/// `on_disk` for an invalid stored profile and `oracle_provider` for invalid
/// supplied provider configuration or record drift.
pub fn verify_enablement_oracle(
    name: &str,
    profile: &Profile,
    dir: &std::path::Path,
) -> Result<(), ValidationError> {
    let invalid = |binding| ValidationError::ProtectionsEnablementInvalid { binding };
    let oracle_url = present_protected_oracle_url(profile)?;
    let stored = crate::profile::loader::load_from_dir_without_overlays(name, dir, None)
        .map_err(|_| invalid("on_disk"))?;
    require_protected_oracle(&stored)?;
    crate::profile::schema::check_profile_role_provider(
        profile,
        crate::profile::schema::ProviderRole::Oracle,
        oracle_url.as_str(),
    )
    .map_err(|_| invalid("oracle_provider"))?;
    let records = |p: &Profile| {
        p.providers
            .as_ref()
            .map(|providers| (providers.primary.clone(), providers.oracle.clone()))
    };
    if stored.oracle_provider_url != profile.oracle_provider_url
        || records(&stored) != records(profile)
    {
        return Err(invalid("oracle_provider"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        reason = "test fixtures fail loudly"
    )]
    use super::*;
    use crate::profile::schema::{PrimaryProviderRecord, ProviderRecord};

    fn builder() -> crate::profile::schema::ProfileBuilder {
        Profile::builder_mainnet_named(
            "operator",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .primary_provider(PrimaryProviderRecord::new(
            "Primary operator",
            "rpc.example.invalid",
        ))
    }

    fn oracle_url() -> url::Url {
        url::Url::parse("https://oracle.example.invalid").unwrap()
    }

    fn oracle_record() -> ProviderRecord {
        ProviderRecord::new("Oracle operator", "oracle.example.invalid", true)
    }

    fn gap(result: Result<(), ValidationError>) -> ProtectedOracleGap {
        match result {
            Err(ValidationError::ProtectedOracleRequired { gap }) => gap,
            other => panic!("expected the oracle refusal, got {other:?}"),
        }
    }

    /// A profile without `oracle_provider_url` is refused with the missing
    /// URL, even when it holds an oracle record, and the refusal carries the
    /// profile code.
    #[test]
    #[serial_test::serial]
    fn protected_oracle_required_refuses_a_profile_without_the_url() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for profile in [
            builder().build(),
            builder().oracle_provider(oracle_record()).build(),
        ] {
            let error = require_protected_oracle(&profile).unwrap_err();
            assert_eq!(error.code(), "profile.protected_oracle_required");
            assert_eq!(error.to_string(), ProtectedOracleGap::UrlMissing.text());
            assert!(error.to_string().contains("sets no oracle_provider_url"));
            assert_eq!(
                gap(require_protected_oracle(&profile)),
                ProtectedOracleGap::UrlMissing
            );
        }
    }

    /// A profile whose `oracle_provider_url` has no `providers.oracle`
    /// record is refused with the missing record, with and without other
    /// provider records.
    #[test]
    #[serial_test::serial]
    fn protected_oracle_required_refuses_a_url_without_its_record() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let bare = Profile::builder_mainnet_named(
            "operator",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .oracle_provider_url(oracle_url())
        .build();
        assert!(bare.providers.is_none());
        let with_primary = builder().oracle_provider_url(oracle_url()).build();
        assert!(with_primary.providers.is_some());
        for profile in [bare, with_primary] {
            let error = require_protected_oracle(&profile).unwrap_err();
            assert_eq!(error.code(), "profile.protected_oracle_required");
            assert_eq!(error.to_string(), ProtectedOracleGap::RecordMissing.text());
            assert!(
                error
                    .to_string()
                    .contains("without a providers.oracle record")
            );
            assert_eq!(
                gap(require_protected_oracle(&profile)),
                ProtectedOracleGap::RecordMissing
            );
        }
    }

    /// A profile with the URL and its record passes.
    #[test]
    #[serial_test::serial]
    fn protected_oracle_required_accepts_a_complete_oracle() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = builder()
            .oracle_provider_url(oracle_url())
            .oracle_provider(oracle_record())
            .build();
        assert!(require_protected_oracle(&profile).is_ok());
    }
}
