//! Binds a signed policy to one installation of a protected profile.
//!
//! The owner signs the profile name, the two endpoint hosts, and the digest of a
//! nonce in this installation's keyring. [`verify_enablement`] compares them
//! with the installation, so a signed policy that is copied to another profile
//! or another machine enables nothing.
//!
//! An [`EnablementRecord`] is the proof of that comparison. The snippets below
//! are tests that code outside this crate cannot make one:
//!
//! ```compile_fail,E0451
//! use stellar_agent_core::protected::enablement::EnablementRecord;
//! fn forge(p: EnablementRecord) -> EnablementRecord { EnablementRecord { ..p } }
//! ```
//!
//! The import alone resolves:
//!
//! ```
//! use stellar_agent_core::protected::enablement::EnablementRecord;
//! fn need(_: Option<EnablementRecord>) {}
//! need(None);
//! ```
//!
//! It implements none of `Serialize`, `Deserialize`, or `Default`:
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::protected::enablement::EnablementRecord;
//! fn need<T: serde::Serialize>() {}
//! need::<EnablementRecord>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::protected::enablement::EnablementRecord;
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<EnablementRecord>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::protected::enablement::EnablementRecord;
//! fn need<T: Default>() {}
//! need::<EnablementRecord>();
//! ```
//!
//! Its constructor is private:
//!
//! ```compile_fail,E0624
//! use stellar_agent_core::protected::enablement::EnablementRecord;
//! let record = EnablementRecord::from_verified(
//!     "operator".into(), "rpc.example.invalid".into(), "oracle.example.invalid".into(),
//!     [0; 32], 1, 100, None, None,
//! );
//! ```

use std::collections::BTreeMap;

use super::fact::{FACT_LABEL_ENABLEMENT, FactDigest};

/// Proof that a signed policy is bound to this installation. It does not permit
/// a write by itself.
///
/// No field is accessible outside this crate, so a caller cannot change one:
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::enablement::EnablementRecord;
/// fn inspect(p: &EnablementRecord) { let _ = &p.profile; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::enablement::EnablementRecord;
/// fn inspect(p: &EnablementRecord) { let _ = &p.endpoint_host; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::enablement::EnablementRecord;
/// fn inspect(p: &EnablementRecord) { let _ = &p.oracle_host; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::enablement::EnablementRecord;
/// fn inspect(p: &EnablementRecord) { let _ = &p.nonce_digest; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::enablement::EnablementRecord;
/// fn inspect(p: &EnablementRecord) { let _ = &p.policy_sequence; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::enablement::EnablementRecord;
/// fn inspect(p: &EnablementRecord) { let _ = &p.fee_cap; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::enablement::EnablementRecord;
/// fn inspect(p: &EnablementRecord) { let _ = &p.authorization_ttl; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::enablement::EnablementRecord;
/// fn inspect(p: &EnablementRecord) { let _ = &p.thresholds; }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnablementRecord {
    profile: String,
    endpoint_host: String,
    oracle_host: String,
    nonce_digest: [u8; 32],
    policy_sequence: i64,
    fee_cap: u32,
    authorization_ttl: Option<u32>,
    thresholds: Option<BTreeMap<String, i128>>,
}

impl EnablementRecord {
    #[allow(
        clippy::too_many_arguments,
        reason = "one constructor records every verified enablement fact"
    )]
    fn from_verified(
        profile: String,
        endpoint_host: String,
        oracle_host: String,
        nonce_digest: [u8; 32],
        policy_sequence: i64,
        fee_cap: u32,
        authorization_ttl: Option<u32>,
        thresholds: Option<BTreeMap<String, i128>>,
    ) -> Self {
        Self {
            profile,
            endpoint_host,
            oracle_host,
            nonce_digest,
            policy_sequence,
            fee_cap,
            authorization_ttl,
            thresholds,
        }
    }

    /// The name of the enabled profile.
    #[must_use]
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// The primary endpoint host the owner signed.
    #[must_use]
    pub fn endpoint_host(&self) -> &str {
        &self.endpoint_host
    }

    /// The oracle host the owner signed. A witness from another host is refused.
    #[must_use]
    pub fn oracle_host(&self) -> &str {
        &self.oracle_host
    }

    /// SHA-256 of this installation's enablement nonce.
    #[must_use]
    pub fn nonce_digest(&self) -> &[u8; 32] {
        &self.nonce_digest
    }

    /// The sequence of the policy the enablement was verified against.
    #[must_use]
    pub fn policy_sequence(&self) -> i64 {
        self.policy_sequence
    }

    /// The highest fee per classic operation, in stroops.
    #[must_use]
    pub fn fee_cap(&self) -> u32 {
        self.fee_cap
    }

    /// The lifetime of an authorization in seconds, when the policy sets one.
    #[must_use]
    pub fn authorization_ttl(&self) -> Option<u32> {
        self.authorization_ttl
    }

    /// The signed cross-check thresholds in base units, when the policy sets
    /// them.
    #[must_use]
    pub fn thresholds(&self) -> Option<&BTreeMap<String, i128>> {
        self.thresholds.as_ref()
    }

    /// The fact digest under `stellar-agent-authz-fact:enablement:v1`.
    ///
    /// Fields, in order: `lp(profile)`, `lp(endpoint_host)`, the 32-byte
    /// nonce digest, `i64be(policy_sequence)`, `u32be(fee_cap)`, the optional
    /// `u32be(authorization_ttl)`, and the optional threshold table.
    ///
    /// The oracle host is not a field here. The document digest in the policy
    /// fact covers it.
    #[must_use]
    pub fn fact_digest(&self) -> [u8; 32] {
        let mut digest = FactDigest::new(FACT_LABEL_ENABLEMENT);
        digest
            .bytes(self.profile.as_bytes())
            .bytes(self.endpoint_host.as_bytes())
            .fixed(&self.nonce_digest)
            .i64(self.policy_sequence)
            .u32(self.fee_cap)
            .opt_u32(self.authorization_ttl)
            .thresholds(self.thresholds.as_ref());
        digest.finish()
    }
}

/// Reduces a URL to its lowercase host, with the port when it is not the
/// scheme's default.
///
/// The enablement binds a host only. Scheme, credentials, path, and query can
/// change without a new signature.
///
/// # Errors
///
/// Refuses text that is no URL or has no host.
pub fn normalize_endpoint_host(raw: &str) -> Result<String, crate::error::ValidationError> {
    let invalid = || crate::error::ValidationError::ProtectionsEnablementInvalid {
        binding: "endpoint_host",
    };
    let url = url::Url::parse(raw).map_err(|_| invalid())?;
    let host = url.host_str().ok_or_else(invalid)?.to_ascii_lowercase();
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Reads the enablement nonce at `coordinate` in the keyring.
///
/// The caller clears the returned text after use.
///
/// # Errors
///
/// Returns the binding error `nonce`, without the store's own text, when the
/// entry is absent or unreadable.
pub fn read_enablement_nonce(
    coordinate: &crate::profile::schema::KeyringEntryRef,
) -> Result<String, crate::error::ValidationError> {
    keyring_core::Entry::new(&coordinate.service, &coordinate.account)
        .and_then(|entry| entry.get_password())
        .map_err(
            |_| crate::error::ValidationError::ProtectionsEnablementInvalid { binding: "nonce" },
        )
}

/// Whether this installation was enabled, judged by its nonce alone.
///
/// An edited policy can break the enablement, but not the duty to keep the
/// policy pin. Checks of that duty therefore ask for the nonce, not for a valid
/// enablement.
///
/// # Errors
///
/// Refuses when the keyring entry cannot be read. Only a missing entry counts as
/// not enabled.
pub fn has_enablement_nonce(
    profile: &crate::profile::schema::Profile,
) -> Result<bool, crate::error::ValidationError> {
    let coordinate = crate::profile::schema::protections_enablement_entry_ref(
        &profile.policy_window_state_key_id,
    );
    let result = keyring_core::Entry::new(&coordinate.service, &coordinate.account)
        .and_then(|entry| entry.get_password());
    match result {
        Ok(nonce) => {
            let _nonce = zeroize::Zeroizing::new(nonce);
            Ok(true)
        }
        Err(keyring_core::Error::NoEntry) => Ok(false),
        Err(_) => {
            Err(crate::error::ValidationError::ProtectionsEnablementInvalid { binding: "nonce" })
        }
    }
}

/// Verifies the enablement of a profile that the operator named with
/// `--profile`.
///
/// A name from the environment or the default is refused, so the check does not
/// pass for a profile that was selected by accident. The other checks are those
/// of `verify_enablement_bindings`.
///
/// `keyring` is trusted. It must read this installation's keyring entry at the
/// coordinate it gets, as [`read_enablement_nonce`] does. Its error must hold no
/// text of the store, because it is returned unchanged.
///
/// # Errors
///
/// Returns [`ValidationError::ProtectionsEnablementInvalid`] naming the binding
/// that failed, and [`ValidationError::ProtectedOracleRequired`] when an oracle
/// record is missing.
///
/// [`ValidationError::ProtectionsEnablementInvalid`]: crate::error::ValidationError::ProtectionsEnablementInvalid
/// [`ValidationError::ProtectedOracleRequired`]: crate::error::ValidationError::ProtectedOracleRequired
pub fn verify_enablement(
    policy: &super::verified_policy::VerifiedPolicy,
    profile_name: &str,
    name_source: crate::profile::name::ProfileNameSource,
    profile: &crate::profile::schema::Profile,
    profile_dir: &std::path::Path,
    keyring: &impl Fn(
        &crate::profile::schema::KeyringEntryRef,
    ) -> Result<String, crate::error::ValidationError>,
) -> Result<EnablementRecord, crate::error::ValidationError> {
    use crate::error::ValidationError;
    let invalid = |binding| ValidationError::ProtectionsEnablementInvalid { binding };
    let body = policy
        .protections()
        .ok_or_else(|| invalid("mainnet_table"))?;
    if body.profile != profile_name {
        return Err(invalid("profile"));
    }
    if name_source != crate::profile::name::ProfileNameSource::Flag {
        return Err(invalid("source"));
    }
    verify_enablement_bindings(policy, profile_name, profile, profile_dir, keyring)
}

/// Verifies the enablement of `profile_name` without a claim about how the name
/// was selected.
///
/// `profile` is the profile as loaded, with overlays. Host, oracle, and
/// requirements are checked on it and on the stored file, so neither an overlay
/// nor an edit of the file moves the profile to an endpoint the owner did not
/// sign. The policy must have been verified under the same requirements.
///
/// The profile `default` is refused, because it is selected without being named.
///
/// # Errors
///
/// The errors of [`verify_enablement`], except the one for the selection.
pub(crate) fn verify_enablement_bindings(
    policy: &super::verified_policy::VerifiedPolicy,
    profile_name: &str,
    profile: &crate::profile::schema::Profile,
    profile_dir: &std::path::Path,
    keyring: &impl Fn(
        &crate::profile::schema::KeyringEntryRef,
    ) -> Result<String, crate::error::ValidationError>,
) -> Result<EnablementRecord, crate::error::ValidationError> {
    use crate::error::ValidationError;
    use sha2::Digest as _;
    let invalid = |binding| ValidationError::ProtectionsEnablementInvalid { binding };
    let body = policy
        .protections()
        .ok_or_else(|| invalid("mainnet_table"))?;
    if body.profile != profile_name {
        return Err(invalid("profile"));
    }
    if profile_name == "default" {
        return Err(invalid("default"));
    }
    let disk = crate::profile::loader::read_enablement_view_on_disk(profile_name, profile_dir)
        .map_err(|_| invalid("on_disk"))?;
    let requirements = profile.protection_requirements();
    let stored = crate::profile::loader::read_protections_on_disk(profile_name, profile_dir)
        .map_err(|_| invalid("chain_id"))?;
    if !requirements.is_protected()
        || stored != requirements
        || disk.chain_id != requirements.chain()
        || policy.checked_requirements() != Some(requirements)
    {
        return Err(invalid("chain_id"));
    }
    if normalize_endpoint_host(&disk.rpc_url)? != body.endpoint_host {
        return Err(invalid("on_disk_host"));
    }
    if normalize_endpoint_host(&profile.rpc_url)? != body.endpoint_host {
        return Err(invalid("merged_host"));
    }
    // An absent URL and one without a host match no signed host.
    let oracle_matches = |raw: Option<&str>| {
        raw.and_then(|raw| normalize_endpoint_host(raw).ok())
            .is_some_and(|host| host == body.oracle_host)
    };
    if !oracle_matches(disk.oracle_provider_url.as_deref()) {
        return Err(invalid("on_disk_oracle_host"));
    }
    if !oracle_matches(profile.oracle_provider_url.as_ref().map(url::Url::as_str)) {
        return Err(invalid("merged_oracle_host"));
    }
    super::oracle::verify_enablement_oracle(profile_name, profile, profile_dir)?;
    let coordinate = crate::profile::schema::protections_enablement_entry_ref(
        &profile.policy_window_state_key_id,
    );
    let nonce = zeroize::Zeroizing::new(keyring(&coordinate)?);
    let digest: [u8; 32] = sha2::Sha256::digest(nonce.as_bytes()).into();
    if digest != body.installation_nonce_sha256 {
        return Err(invalid("nonce_digest"));
    }
    Ok(EnablementRecord::from_verified(
        body.profile.clone(),
        body.endpoint_host.clone(),
        body.oracle_host.clone(),
        digest,
        policy.sequence(),
        body.classic_max_fee_per_op_stroops,
        body.authorization_ttl_seconds,
        body.cross_check_thresholds.clone(),
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test fixtures fail loudly")]
    use super::*;

    /// The getters return what the verifier recorded and the fact digest
    /// follows the documented layout and a frozen vector.
    #[test]
    fn getters_and_fact_digest_follow_the_contract() {
        let record = EnablementRecord::from_verified(
            "main".to_owned(),
            "rpc.example.org".to_owned(),
            "oracle.example.org".to_owned(),
            [4; 32],
            7,
            500,
            None,
            None,
        );
        assert_eq!(record.profile(), "main");
        assert_eq!(record.endpoint_host(), "rpc.example.org");
        assert_eq!(record.oracle_host(), "oracle.example.org");
        assert_eq!(record.nonce_digest(), &[4; 32]);
        assert_eq!(record.policy_sequence(), 7);
        assert_eq!(record.fee_cap(), 500);
        assert_eq!(record.authorization_ttl(), None);
        assert_eq!(record.thresholds(), None);

        let mut expected = FACT_LABEL_ENABLEMENT.to_vec();
        expected.extend(4_u32.to_be_bytes());
        expected.extend(b"main");
        expected.extend(15_u32.to_be_bytes());
        expected.extend(b"rpc.example.org");
        expected.extend([4; 32]);
        expected.extend(7_i64.to_be_bytes());
        expected.extend(500_u32.to_be_bytes());
        expected.push(0);
        expected.push(0);
        let independent: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&expected).into();
        assert_eq!(record.fact_digest(), independent);
        assert_eq!(
            crate::hex::encode(&record.fact_digest()),
            "3226f264738bd07f190eb81e3ccaf67f64630304a831675fcd3858c340e01800"
        );
    }

    #[test]
    fn the_fact_digest_covers_present_ttl_and_thresholds() {
        let thresholds = BTreeMap::from([("b".to_owned(), 2), ("a".to_owned(), 1)]);
        let record = EnablementRecord::from_verified(
            "main".to_owned(),
            "rpc.example.org".to_owned(),
            "oracle.example.org".to_owned(),
            [4; 32],
            7,
            500,
            Some(60),
            Some(thresholds),
        );
        assert_eq!(
            crate::hex::encode(&record.fact_digest()),
            "9b345afa62260aae121d165979de774d333b022df227e8e043bec5871484cf46"
        );
    }

    /// Only an absent entry reads as no enablement; a read failure refuses.
    #[test]
    #[serial_test::serial]
    fn the_nonce_presence_probe_fails_closed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = crate::profile::schema::Profile::builder_mainnet_named(
            "operator",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .build();
        let coordinate = crate::profile::schema::protections_enablement_entry_ref(
            &profile.policy_window_state_key_id,
        );
        assert!(!has_enablement_nonce(&profile).unwrap());
        stellar_agent_test_support::keyring_mock::inject_error(
            &coordinate.service,
            &coordinate.account,
            keyring_core::Error::BadStoreFormat("injected read failure".into()),
        )
        .unwrap();
        assert_eq!(
            has_enablement_nonce(&profile).unwrap_err().code(),
            "profile.protections_enablement_invalid"
        );
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password("installation-nonce")
            .unwrap();
        assert!(has_enablement_nonce(&profile).unwrap());
    }
}
