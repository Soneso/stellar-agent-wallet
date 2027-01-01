//! What a payment made under a toolset grant takes from that grant.

use crate::asset_id::{AssetIdError, CanonicalAsset};
use crate::protected::fact::FactDigest;

/// Label of the toolset restriction's fact digest.
pub const FACT_LABEL_TOOLSET_RESTRICTION: &[u8] =
    b"stellar-agent-authz-fact:toolset-restriction:v1";

/// The facts of one checked grant and of the invocation it was checked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolsetGrantFacts<'a> {
    /// The stored grant identifier.
    pub grant_id: &'a str,
    /// The grant's expiry in Unix milliseconds. Nothing extends it, and the
    /// consumer compares it with the clock.
    pub expires_at_unix_ms: u64,
    /// The authenticated installation identifier.
    pub install_id: &'a str,
    /// The installed package version.
    pub package_version: &'a str,
    /// The installed package SHA-256, as lowercase hex.
    pub package_shasum: &'a str,
    /// The profile whose grant store holds the grant.
    pub profile_name: &'a str,
    /// The CAIP-2 chain the grant is attested for.
    pub chain_id: &'a str,
    /// The toolset name as the invocation spells it.
    pub toolset_name: &'a str,
    /// The action name as the invocation spells it.
    pub action: &'a str,
    /// The invocation's exact destination, including any muxed ID. The stored
    /// grant can name the base account instead.
    pub destination: &'a str,
    /// The asset as the invocation spells it.
    pub asset: &'a str,
    /// The invocation's amount in stroops.
    pub amount_stroops: i64,
}

impl ToolsetGrantFacts<'_> {
    /// The invocation's asset. `XLM` and `native` are one asset.
    ///
    /// # Errors
    ///
    /// Returns the asset parser's error for an unrecognized spelling.
    pub fn canonical_asset(&self) -> Result<CanonicalAsset, AssetIdError> {
        CanonicalAsset::parse_payment_asset(self.asset)
    }

    /// The fact digest under [`FACT_LABEL_TOOLSET_RESTRICTION`].
    ///
    /// The caller passes the result of [`Self::canonical_asset`]; the digest
    /// does not compare `asset` with the invocation. Equivalent spellings of an
    /// asset then give one digest.
    ///
    /// Fields, in order: `lp` of the grant ID, `u64be` of the expiry, `lp` of
    /// the install ID, version, shasum, profile, chain, toolset, action,
    /// destination, and the asset's display form, and `i64be` of the amount.
    #[must_use]
    pub fn fact_digest(&self, asset: &CanonicalAsset) -> [u8; 32] {
        let mut digest = FactDigest::new(FACT_LABEL_TOOLSET_RESTRICTION);
        digest
            .bytes(self.grant_id.as_bytes())
            .u64(self.expires_at_unix_ms)
            .bytes(self.install_id.as_bytes())
            .bytes(self.package_version.as_bytes())
            .bytes(self.package_shasum.as_bytes())
            .bytes(self.profile_name.as_bytes())
            .bytes(self.chain_id.as_bytes())
            .bytes(self.toolset_name.as_bytes())
            .bytes(self.action.as_bytes())
            .bytes(self.destination.as_bytes())
            .bytes(asset.to_string().as_bytes())
            .i64(self.amount_stroops);
        digest.finish()
    }
}

/// Evidence of a live, checked toolset grant.
///
/// The authorization trusts an implementation. It holds the locks that keep the
/// grant and the installation unchanged while it lives, and it takes no fact
/// and no requirement from handler arguments. The grant lease of the toolsets
/// runtime meets both.
///
/// The locks do not stop the clock. A consumer checks the expiry, and compares
/// the facts and the requirements with its own checked context, before it
/// relies on the grant.
pub trait ToolsetGrantEvidence: Send + Sync {
    /// The facts the grant was checked for.
    fn facts(&self) -> ToolsetGrantFacts<'_>;

    /// The protection requirements of the profile the grant was checked under.
    ///
    /// The attested grant does not store them and
    /// [`ToolsetGrantFacts::fact_digest`] does not cover them, so the consumer
    /// compares them itself.
    fn requirements(&self) -> crate::profile::ProtectionRequirements;
}
