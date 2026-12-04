//! Per-profile wallet configuration.
//!
//! This module provides the schema, loader, and migration machinery for
//! per-profile TOML configuration files.
//!
//! # Modules
//!
//! - `caip2` — CAIP-2 chain-ID enum (`stellar:testnet`, `stellar:mainnet`)
//!   and network-passphrase / RPC-URL resolution helpers.
//! - `protections`: profile protection setting, derived requirements, and the
//!   runtime write latch for protected testnet profiles.
//! - `schema` — [`crate::profile::schema::Profile`] struct (schema versions 2
//!   and 3) and supporting types including
//!   [`crate::profile::schema::PolicyEngineKind`] and
//!   [`crate::profile::schema::PolicyConfig`].
//! - `loader` — figment-backed loader (TOML + env-var + CLI overlay).
//! - `migrate` — version-dispatched migration command (`v1 → v2`).
//! - `halt`: the per-profile emergency stop, the halt marker beside the
//!   profile file, and the check every agent surface runs before it acts
//!   (including the protected-testnet write latch).
//! - `name` — profile-name resolution ([`crate::profile::name::resolve_profile_name`],
//!   which reports the name's provenance) and the path-component safety rule
//!   ([`crate::profile::name::validate_path_component_ascii_safe`]) both
//!   binaries share.
//!
//! # Schema versions 2 and 3
//!
//! Schema version 2 is the standard format for testnet and mainnet profiles.
//! Schema version 3 identifies a protected testnet profile
//! (`protections = "mainnet-equivalent"`), so a binary that knows only version
//! 2 refuses to load it rather than treating it as standard.
//!
//! Schema version 2 adds six fields to [`crate::profile::schema::Profile`]
//! beyond the v1 baseline:
//!
//! 1. `audit_log_hash_chain_key_id` — hash-chain audit-log root-signature key.
//! 2. `policy_owner_key_id` — policy-file owner ed25519 key.
//! 3. `attestation_key_id` — approval-spine HMAC key.
//! 4. `counterparty_cache_key_id` — `stellar.toml` cache-integrity HMAC key.
//! 5. `oracle_provider_url` — optional independent RPC URL for high-value
//!    cross-check.
//! 6. `policy.engine` — active [`crate::profile::schema::PolicyEngineKind`]
//!    (`Noop` or `V1`).
//!
//! # Loader dependency choice
//!
//! `figment` is used instead of the `config` crate because its source-merging
//! API is more idiomatic for the three-layer model (TOML file → env-var overlay
//! → CLI overlay) used here.  `figment` integrates natively with `serde` and
//! supports `Env` + ad-hoc overlay sources without additional glue.
//!
//! # Secret-material discipline
//!
//! No field in [`crate::profile::schema::Profile`] holds a secret.  The nonce
//! key and signer seed live in the platform keyring;
//! [`crate::profile::schema::KeyringEntryRef`] names the keyring entry without
//! holding the secret itself.  Profile TOML files are safe to include in
//! backups (with the understanding that the keyring backend provides the actual
//! secret-material defence).

pub mod caip2;
pub mod halt;
pub mod key_scope;
pub mod loader;
pub mod migrate;
pub mod name;
pub mod owner_key;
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
