//! The signed policy of a profile after the loader accepted it.
//!
//! In a build without `cfg(test)` and `feature = "test-helpers"`, only the
//! policy loader creates a [`VerifiedPolicy`]. Holding one then means that the
//! owner's signature covers the document. The snippets below are tests that
//! code outside this crate cannot make one:
//!
//! ```compile_fail,E0451
//! use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
//! fn forge(p: VerifiedPolicy) -> VerifiedPolicy { VerifiedPolicy { ..p } }
//! ```
//!
//! The import alone resolves, so the snippet above fails on field privacy and
//! not on the path:
//!
//! ```
//! use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
//! fn need(_: Option<VerifiedPolicy>) {}
//! need(None);
//! ```
//!
//! It implements none of `Serialize`, `Deserialize`, or `Default`:
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
//! fn need<T: serde::Serialize>() {}
//! need::<VerifiedPolicy>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<VerifiedPolicy>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
//! fn need<T: Default>() {}
//! need::<VerifiedPolicy>();
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;

use super::fact::{FACT_LABEL_POLICY, FactDigest};
use crate::approval::presence::PresenceApprovalCredential;
use crate::policy::v1::PolicyEngineV1;
use crate::policy::v1::approval_origin::ApprovalOrigin;

/// The protections section of a signed policy, which a protected profile needs.
///
/// The values are the signed ones only in the body that
/// [`VerifiedPolicy::protections`] lends. A clone has public fields that its
/// holder can change, so it proves nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProtectionsBody {
    /// The name of the one profile the policy enables.
    pub profile: String,
    /// The primary endpoint host the owner signed. It must equal the result of
    /// [`normalize_endpoint_host`](crate::protected::enablement::normalize_endpoint_host)
    /// for the profile's URL.
    pub endpoint_host: String,
    /// The oracle host the owner signed, compared in the same way. A witness
    /// from another host is refused.
    pub oracle_host: String,
    /// SHA-256 of the enablement nonce in the installation's keyring.
    pub installation_nonce_sha256: [u8; 32],
    /// The highest fee per classic operation, in stroops.
    pub classic_max_fee_per_op_stroops: u32,
    /// The lifetime of an authorization in seconds, when the document sets one.
    pub authorization_ttl_seconds: Option<u32>,
    /// Cross-check thresholds in base units, when the document sets them.
    pub cross_check_thresholds: Option<BTreeMap<String, i128>>,
    /// The credentials that can approve a protected write: 1 to 16, with unique
    /// IDs, in ascending order of their raw IDs.
    pub approval_credentials: Vec<PresenceApprovalCredential>,
    /// The canonical HTTPS approval origin, when the document sets one.
    pub approval_origin: Option<ApprovalOrigin>,
    /// The SHA-256 of the served leaf certificate's SPKI DER, when the
    /// document sets one.
    pub approval_cert_spki_sha256: Option<[u8; 32]>,
}

/// A signed policy that the loader accepted, with its engine.
///
/// No field is accessible outside this crate, so a caller cannot change one:
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
/// fn inspect(p: &VerifiedPolicy) { let _ = &p.sequence; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
/// fn inspect(p: &VerifiedPolicy) { let _ = &p.digest; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
/// fn inspect(p: &VerifiedPolicy) { let _ = &p.owner; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
/// fn inspect(p: &VerifiedPolicy) { let _ = &p.engine; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
/// fn inspect(p: &VerifiedPolicy) { let _ = &p.protections; }
/// ```
#[derive(Clone)]
pub struct VerifiedPolicy {
    sequence: i64,
    digest: [u8; 32],
    owner: [u8; 32],
    engine: Arc<PolicyEngineV1>,
    protections: Option<ProtectionsBody>,
    checked_requirements: Option<crate::profile::protections::ProtectionRequirements>,
    contract_transfer_max_fee_stroops: Option<u32>,
}

impl std::fmt::Debug for VerifiedPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedPolicy")
            .field("sequence", &self.sequence)
            .field(
                "digest",
                &crate::hex::redact_hex_first8_last8(&crate::hex::encode(&self.digest)),
            )
            .field("mainnet", &self.protections.is_some())
            .finish_non_exhaustive()
    }
}

/// The BLAKE3 digest that identifies a signed policy.
///
/// The pin stores it and each `total_budget` allocation uses it as its epoch.
/// All of them call this function, so they cannot disagree.
pub(crate) fn policy_digest(canonical_bytes: &[u8]) -> [u8; 32] {
    crate::policy::v1::signature::digest(canonical_bytes)
}

impl VerifiedPolicy {
    /// Creates the proof. Only the policy loader calls it, after every check of
    /// the document has passed.
    pub(crate) fn from_verified(
        sequence: i64,
        canonical_bytes: &[u8],
        owner: [u8; 32],
        engine: Arc<PolicyEngineV1>,
        protections: Option<ProtectionsBody>,
        contract_transfer_max_fee_stroops: Option<u32>,
        checked_requirements: Option<crate::profile::protections::ProtectionRequirements>,
    ) -> Self {
        Self {
            sequence,
            digest: policy_digest(canonical_bytes),
            owner,
            engine,
            protections,
            contract_transfer_max_fee_stroops,
            checked_requirements,
        }
    }

    /// A fixture policy of `engine` whose digest is `digest`, with sequence
    /// 1, an all-zero owner, no mainnet section, and no contract fee consent.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn for_test(digest: [u8; 32], engine: Arc<PolicyEngineV1>) -> Self {
        Self {
            sequence: 1,
            digest,
            owner: [0; 32],
            engine,
            protections: None,
            contract_transfer_max_fee_stroops: None,
            checked_requirements: None,
        }
    }

    /// [`Self::for_test`] without rules, for a check that reads no policy fact.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn empty_for_test() -> Self {
        use crate::policy::v1::{PolicyDocument, ScopeId};
        let document = PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            rules: Vec::new(),
            signature: None,
        };
        Self::for_test(
            [0; 32],
            Arc::new(PolicyEngineV1::new(document, "empty".to_owned())),
        )
    }

    /// This policy's provenance and mainnet section over `engine`, for
    /// fixtures whose rules the mainnet validator does not admit.
    #[cfg(any(test, feature = "test-helpers"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_engine_for_test(&self, engine: Arc<PolicyEngineV1>) -> Self {
        Self {
            engine,
            ..self.clone()
        }
    }

    /// The signed sequence, or `0` for a version 1 document, which has none.
    #[must_use]
    pub fn sequence(&self) -> i64 {
        self.sequence
    }

    /// The BLAKE3 digest of the policy's canonical bytes.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The public key that signed the policy.
    #[must_use]
    pub fn owner(&self) -> [u8; 32] {
        self.owner
    }

    /// The engine that evaluates the document.
    #[must_use]
    pub fn engine(&self) -> Arc<PolicyEngineV1> {
        Arc::clone(&self.engine)
    }

    /// The document's protections section, when it has one.
    #[must_use]
    pub fn protections(&self) -> Option<&ProtectionsBody> {
        self.protections.as_ref()
    }

    /// The chain and the protections of the profile the policy was loaded for.
    ///
    /// A consumer compares them with its own profile. `None` occurs only in test
    /// fixtures and matches no profile.
    #[must_use]
    pub fn checked_requirements(
        &self,
    ) -> Option<crate::profile::protections::ProtectionRequirements> {
        self.checked_requirements
    }

    /// The highest total fee of a contract transfer in stroops, when the
    /// document sets one.
    #[must_use]
    pub fn contract_transfer_max_fee_stroops(&self) -> Option<u32> {
        self.contract_transfer_max_fee_stroops
    }

    /// The fact digest under `stellar-agent-authz-fact:policy:v1`.
    ///
    /// Fields, in order: `i64be(sequence)`, the 32-byte digest, the 32-byte
    /// owner key, then the optional protections section: `lp(profile)`,
    /// `lp(endpoint_host)`, the 32-byte nonce digest,
    /// `u32be(classic_max_fee_per_op_stroops)`, the optional
    /// `u32be(authorization_ttl_seconds)`, the optional threshold table, and
    /// the approval credentials: `u32be(count)`, then per credential in
    /// ascending ID order `lp(raw_id)` and the 65-byte SEC1 key.
    ///
    /// The oracle host, the approval origin, the certificate pin, and the
    /// contract transfer fee are no fields here. The document digest covers
    /// them. It also names the document the engine was built from.
    #[must_use]
    pub fn fact_digest(&self) -> [u8; 32] {
        let mut digest = FactDigest::new(FACT_LABEL_POLICY);
        digest
            .i64(self.sequence)
            .fixed(&self.digest)
            .fixed(&self.owner)
            .present(self.protections.is_some());
        if let Some(body) = &self.protections {
            digest
                .bytes(body.profile.as_bytes())
                .bytes(body.endpoint_host.as_bytes())
                .fixed(&body.installation_nonce_sha256)
                .u32(body.classic_max_fee_per_op_stroops)
                .opt_u32(body.authorization_ttl_seconds)
                .thresholds(body.cross_check_thresholds.as_ref())
                .u32(u32::try_from(body.approval_credentials.len()).unwrap_or(u32::MAX));
            for credential in &body.approval_credentials {
                digest
                    .bytes(credential.credential_id())
                    .fixed(credential.public_key_sec1());
            }
        }
        digest.finish()
    }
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
    use crate::policy::v1::{PolicyDocument, ScopeId};

    fn engine() -> Arc<PolicyEngineV1> {
        Arc::new(PolicyEngineV1::new(
            PolicyDocument {
                version: 1,
                scope: ScopeId::AllProfiles,
                rules: Vec::new(),
                signature: None,
            },
            "main".to_owned(),
        ))
    }

    fn credential() -> PresenceApprovalCredential {
        let authenticator = stellar_agent_test_support::webauthn::TestAuthenticator::from_seed(
            [0x21; 32],
            vec![0x5a; 16],
        );
        PresenceApprovalCredential::from_raw(
            authenticator.credential_id(),
            &authenticator.public_key_sec1(),
        )
        .expect("fixture credential")
    }

    fn body() -> ProtectionsBody {
        let mut thresholds = BTreeMap::new();
        thresholds.insert("USDC:GA".to_owned(), 5_i128);
        ProtectionsBody {
            profile: "main".to_owned(),
            endpoint_host: "rpc.example.org".to_owned(),
            oracle_host: "oracle.example.org".to_owned(),
            installation_nonce_sha256: [3; 32],
            classic_max_fee_per_op_stroops: 1_000,
            authorization_ttl_seconds: Some(60),
            cross_check_thresholds: Some(thresholds),
            approval_credentials: vec![credential()],
            approval_origin: None,
            approval_cert_spki_sha256: None,
        }
    }

    /// The getters return what the loader recorded, the digest is BLAKE3 of
    /// the canonical bytes, and the fact digest follows the documented layout
    /// and a frozen vector.
    #[test]
    fn getters_and_fact_digest_follow_the_contract() {
        let policy =
            VerifiedPolicy::from_verified(4, b"", [9; 32], engine(), Some(body()), Some(0), None);
        assert_eq!(policy.contract_transfer_max_fee_stroops(), Some(0));
        assert_eq!(policy.sequence(), 4);
        assert_eq!(
            crate::hex::encode(&policy.digest()),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            "the BLAKE3 digest of the empty input"
        );
        assert_eq!(policy.owner(), [9; 32]);
        assert_eq!(policy.protections(), Some(&body()));
        assert!(Arc::ptr_eq(&policy.engine(), &policy.engine));

        let mut expected = FACT_LABEL_POLICY.to_vec();
        expected.extend(4_i64.to_be_bytes());
        expected.extend(policy.digest());
        expected.extend([9; 32]);
        expected.push(1);
        expected.extend(4_u32.to_be_bytes());
        expected.extend(b"main");
        expected.extend(15_u32.to_be_bytes());
        expected.extend(b"rpc.example.org");
        expected.extend([3; 32]);
        expected.extend(1_000_u32.to_be_bytes());
        expected.push(1);
        expected.extend(60_u32.to_be_bytes());
        expected.push(1);
        expected.extend(1_u32.to_be_bytes());
        expected.extend(7_u32.to_be_bytes());
        expected.extend(b"USDC:GA");
        expected.extend(5_i128.to_be_bytes());
        expected.extend(1_u32.to_be_bytes());
        expected.extend(16_u32.to_be_bytes());
        expected.extend([0x5a; 16]);
        expected.extend(credential().public_key_sec1());
        let independent: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&expected).into();
        assert_eq!(policy.fact_digest(), independent);
        assert_eq!(
            crate::hex::encode(&policy.fact_digest()),
            "1de9d5c8d749b4077eecbd02f0bc63f5be21b41852809b2ccf184b322ad93900"
        );

        let bare =
            VerifiedPolicy::from_verified(0, b"canonical", [9; 32], engine(), None, None, None);
        assert_eq!(bare.contract_transfer_max_fee_stroops(), None);
        assert_eq!(bare.sequence(), 0);
        assert_eq!(bare.digest(), *blake3::hash(b"canonical").as_bytes());
        assert_ne!(bare.digest(), policy.digest());
        assert!(bare.protections().is_none());
        assert_ne!(bare.fact_digest(), policy.fact_digest());

        // Each credential field is a fact: a changed ID, a changed key, or an
        // absent credential changes the digest.
        let other_key = stellar_agent_test_support::webauthn::TestAuthenticator::from_seed(
            [0x22; 32],
            vec![0x5a; 16],
        )
        .public_key_sec1();
        for credentials in [
            vec![
                PresenceApprovalCredential::from_raw(&[0x5b; 16], credential().public_key_sec1())
                    .expect("fixture"),
            ],
            vec![PresenceApprovalCredential::from_raw(&[0x5a; 16], &other_key).expect("fixture")],
            Vec::new(),
        ] {
            let mut changed = body();
            changed.approval_credentials = credentials;
            let changed =
                VerifiedPolicy::from_verified(4, b"", [9; 32], engine(), Some(changed), None, None);
            assert_ne!(changed.fact_digest(), policy.fact_digest());
        }
    }
}
