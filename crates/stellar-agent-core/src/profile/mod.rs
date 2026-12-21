//! Per-profile wallet configuration.
//!
//! This module provides the schema, loader, and migration machinery for
//! per-profile TOML configuration files.
//!
//! # Schema versions 2 and 3
//!
//! Schema version 2 is the standard format for testnet and mainnet profiles.
//! Schema version 3 identifies a protected testnet profile
//! (`protections = "mainnet-equivalent"`), so a binary that knows only version
//! 2 refuses to load it rather than treating it as standard.
//!
//! Both versions use the [`crate::profile::schema::Profile`] schema, which
//! defines every required and optional field and its defaults. See
//! [`crate::profile::migrate`] for how version 1 profiles migrate to version 2.
//!
//! # Secret-material discipline
//!
//! No field in [`crate::profile::schema::Profile`] holds a key. Signer seeds,
//! nonce keys, and signing or HMAC keys live in the platform keyring, and
//! [`crate::profile::schema::KeyringEntryRef`] names an entry without holding
//! its secret. Endpoint URLs can still embed credentials, such as userinfo on
//! standard testnet profiles without a provider credential. A profile TOML
//! file is safe to include in backups only when no endpoint URL embeds a
//! credential, with the keyring backend providing the defense for key material.

pub mod caip2;
pub mod halt;
pub mod key_scope;
pub mod loader;
pub mod migrate;
pub mod name;
pub mod owner_key;
pub mod ownership;
pub mod protections;
pub mod receipt;
pub mod schema;
pub mod signer_identity;
pub use signer_identity::{check_enrolled_signer, enrolled_signer_pin};

pub use caip2::{ChainIdValidationError, validate_chain_id_matches_profile};
pub use name::{
    PROFILE_ENV_VAR, ProfileNameSource, ResolvedProfileName, check_explicit_selection,
    resolve_profile_name, validate_path_component_ascii_safe,
};
pub use protections::{ProtectionRequirements, ProtectionSetting};
pub use receipt::{
    BeginOutcome, ReceiptStatus, ReceiptStore, ReceiptStoreError, SubmissionReceipt,
};
pub use schema::{
    KeyringEntryRef, PolicyConfig, PolicyEngineKind, PoolChannelRecord, PoolConfig, Profile,
    check_rpc_credential_endpoint, check_rpc_credential_placement,
};

/// Position-only TOML error diagnostics.
pub mod toml_diagnostic;
