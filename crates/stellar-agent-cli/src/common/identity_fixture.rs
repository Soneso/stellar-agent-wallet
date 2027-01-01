//! The identity record an enrollment stores beside a signer seed.
//!
//! Every signing path refuses a seed whose record is absent, so a test that
//! signs with a stored seed stores the record too.

#![allow(
    clippy::expect_used,
    reason = "test-only fixture; a refused write fails the test"
)]

use stellar_agent_core::profile::{
    schema::{Profile, signer_identity_entry_ref},
    signer_identity::SignerIdentityRecord,
};

/// Stores the owner-free agent record of `public_key` for the profile's
/// signer coordinate, bound to profile `name` and to the profile's chain.
///
/// # Panics
///
/// Panics if the mock keyring refuses the write.
pub(crate) fn store_signer_identity(name: &str, profile: &Profile, public_key: [u8; 32]) {
    let record = SignerIdentityRecord::agent(public_key, name, profile.chain_id);
    stellar_agent_network::keyring::write_keyring_string(
        &signer_identity_entry_ref(&profile.mcp_signer_default),
        &record.render().expect("an agent record renders"),
    )
    .expect("the identity record is written");
}

/// [`store_signer_identity`] for the public key of `seed`.
///
/// # Panics
///
/// Panics if the mock keyring refuses the write.
pub(crate) fn store_signer_identity_of_seed(name: &str, profile: &Profile, seed: [u8; 32]) {
    store_signer_identity(
        name,
        profile,
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes(),
    );
}

/// Makes the account of `seed` the signer of `profile` and stores the seed with its
/// identity record.
///
/// # Panics
///
/// Panics if the mock keyring refuses a write.
pub(crate) fn enroll_signer_seed(name: &str, profile: &mut Profile, seed: [u8; 32]) {
    profile.mcp_signer_default.account =
        stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
    stellar_agent_network::keyring::write_keyring_string(
        &profile.mcp_signer_default,
        &stellar_strkey::ed25519::PrivateKey(seed)
            .as_unredacted()
            .to_string(),
    )
    .expect("the seed is written");
    store_signer_identity_of_seed(name, profile, seed);
}

/// [`store_signer_identity`] for the profile's signer account, for a test
/// that stores no seed and stops before the signer loads.
///
/// # Panics
///
/// Panics if the signer account is not a G-strkey or the mock keyring
/// refuses the write.
pub(crate) fn store_signer_identity_of_account(name: &str, profile: &Profile) {
    let key = stellar_strkey::ed25519::PublicKey::from_string(&profile.mcp_signer_default.account)
        .expect("the signer account is a G-strkey");
    store_signer_identity(name, profile, key.0);
}
