//! Material each attempt generates for itself: the approval origin's TLS chain
//! and pin, and the owner and signer identities. No stored TLS, owner or signer
//! secret is read; a process slot that would carry one refuses.

use super::providers::{Environment, Refusal};
use stellar_agent_approval_remote::test_helpers::{
    MAX_BOUNDED_LIFETIME, PinnedLeaf, bounded_pinned_leaf,
};
use zeroize::{Zeroize as _, Zeroizing};

/// The provider record's `remote.tls.reference` of TLS generated per attempt.
pub(crate) const TLS_MODE: &str = "generated-per-run-v1";
/// Internal slot that hands the parent's generated pin to its session and workers.
pub(crate) const PIN_SLOT: &str = "ACCEPTANCE_APPROVAL_PIN";
/// The ceremony command slot of the generated owner seed.
pub(crate) const OWNER_SEED: &str = "STELLAR_AGENT_ACCEPTANCE_OWNER_SEED";
/// The ceremony command slot of the generated signer seed.
pub(crate) const SIGNER_SEED: &str = "STELLAR_AGENT_ACCEPTANCE_SIGNER_SEED";
/// Entry processes refuse stored-material slots; ceremony children receive only
/// freshly generated seed values.
pub(crate) const RETIRED_SLOTS: [&str; 6] = [
    "STELLAR_AGENT_ACCEPTANCE_OWNER_SECRET_REF",
    OWNER_SEED,
    "STELLAR_AGENT_ACCEPTANCE_SIGNER_SECRET_REF",
    SIGNER_SEED,
    "STELLAR_AGENT_ACCEPTANCE_TLS_SECRET_REF",
    "STELLAR_AGENT_ACCEPTANCE_TLS_BUNDLE",
];

pub(crate) fn refused(field: &'static str, category: &'static str) -> Refusal {
    Refusal::new("material", field, category)
}

/// Refuses an entry process that holds any retired stored-material slot.
pub(crate) fn refuse_retired_slots(env: &(impl Environment + ?Sized)) -> Result<(), Refusal> {
    if RETIRED_SLOTS.iter().any(|slot| env.present(slot)) {
        return Err(refused("retired_slot", "present"));
    }
    Ok(())
}

/// Refuses a parent that already holds the internal pin slot: only the
/// parent's own generation supplies the pin.
pub(crate) fn refuse_handed_pin(env: &(impl Environment + ?Sized)) -> Result<(), Refusal> {
    if env.present(PIN_SLOT) {
        return Err(refused("approval_pin", "internal_slot_present"));
    }
    Ok(())
}

/// Reads the pin a parent handed to this worker: 64 lowercase hex characters.
pub(crate) fn handed_pin(env: &(impl Environment + ?Sized)) -> Result<Option<[u8; 32]>, Refusal> {
    if !env.present(PIN_SLOT) {
        return Ok(None);
    }
    let value = env
        .get(PIN_SLOT)
        .map_err(|_| refused("approval_pin", "invalid"))?;
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(refused("approval_pin", "invalid"));
    }
    let mut pin = [0; 32];
    hex::decode_to_slice(value, &mut pin).map_err(|_| refused("approval_pin", "invalid"))?;
    Ok(Some(pin))
}

/// The host of an approval origin, the name a generated leaf carries.
pub(crate) fn origin_host(origin: &str) -> Result<String, Refusal> {
    url::Url::parse(origin)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .ok_or_else(|| refused("origin", "invalid"))
}

/// A certificate authority, the leaf it signed for the approval origin's host,
/// the leaf key and the leaf's SubjectPublicKeyInfo pin, all generated in memory.
pub(crate) struct GeneratedTls {
    leaf: PinnedLeaf,
}

impl Drop for GeneratedTls {
    fn drop(&mut self) {
        self.leaf.key_pem.zeroize();
    }
}

impl GeneratedTls {
    /// Generates fresh keys valid for at most [`MAX_BOUNDED_LIFETIME`].
    pub(crate) fn generate(host: &str) -> Result<Self, Refusal> {
        let leaf = bounded_pinned_leaf(host, MAX_BOUNDED_LIFETIME)
            .map_err(|_| refused("tls", "generation_failed"))?
            .leaf;
        Ok(Self { leaf })
    }

    pub(crate) fn leaf(&self) -> &PinnedLeaf {
        &self.leaf
    }

    pub(crate) fn pin(&self) -> [u8; 32] {
        self.leaf.pin
    }
}

/// The owner and signer Stellar secret keys of one attempt, from the OS
/// random source. They live in memory and reach only their ceremony commands.
pub(crate) struct Identities {
    pub(crate) owner: Zeroizing<String>,
    pub(crate) signer: Zeroizing<String>,
}

impl Identities {
    pub(crate) fn generate() -> Result<Self, Refusal> {
        let seed = || {
            let mut bytes = Zeroizing::new([0u8; 32]);
            rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut *bytes)
                .map_err(|_| refused("identities", "random_unavailable"))?;
            Ok::<_, Refusal>(Self::secret_key(*bytes))
        };
        Ok(Self {
            owner: seed()?,
            signer: seed()?,
        })
    }

    /// Encodes the given key bytes; offline tests inject fixed identities.
    pub(crate) fn from_bytes(owner: [u8; 32], signer: [u8; 32]) -> Self {
        Self {
            owner: Self::secret_key(owner),
            signer: Self::secret_key(signer),
        }
    }

    fn secret_key(bytes: [u8; 32]) -> Zeroizing<String> {
        let mut key = stellar_strkey::ed25519::PrivateKey(bytes);
        let encoded = Zeroizing::new(key.as_unredacted().to_string().as_str().to_owned());
        key.0.zeroize();
        encoded
    }
}
