//! The oracle a protected profile needs before enablement and before a write.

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

/// Refuses a profile that names no oracle.
///
/// The check reads two fields and nothing else. The profile loader has already
/// checked the record of a stored profile: its host, its operator, and its
/// independence of the primary. Whether the oracle answers shows only when a
/// write reads it.
///
/// # Errors
///
/// [`ValidationError::ProtectedOracleRequired`] with
/// [`ProtectedOracleGap::UrlMissing`] when `oracle_provider_url` is unset, and
/// with [`ProtectedOracleGap::RecordMissing`] when only the `providers.oracle`
/// record is missing.
pub fn require_protected_oracle(profile: &Profile) -> Result<(), ValidationError> {
    present_protected_oracle_url(profile).map(|_| ())
}

/// Checks the oracle of `profile` and compares it with the stored profile.
///
/// The oracle URL and the primary and oracle provider records must equal the
/// stored ones, so the check rejects a `profile` that disagrees with the stored
/// profile. The primary URL is not compared;
/// [`verify_enablement`](crate::protected::enablement::verify_enablement)
/// compares the primary host. The check uses neither the network nor the
/// keyring.
///
/// # Errors
///
/// - [`ValidationError::ProtectedOracleRequired`] when `profile` or the stored
///   profile names no oracle.
/// - [`ValidationError::ProtectionsEnablementInvalid`] with the binding
///   `on_disk` when the stored profile does not load. The binding is
///   `oracle_provider` when an endpoint URL or a provider record of `profile` is
///   invalid, or when the oracle URL or a record differs from the stored one.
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
