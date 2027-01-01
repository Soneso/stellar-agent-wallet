//! Per-profile wallet configuration: schema, loader, migration, and state files.
//!
//! # Schema versions
//!
//! Version 2 is the format of standard testnet and mainnet profiles. Version 3
//! is the format of protected testnet profiles, so a binary that knows only
//! version 2 refuses such a file instead of reading it as standard.
//! [`crate::profile::migrate`] converts version 1 files to version 2. The loader
//! refuses every other version.
//!
//! # Secret material
//!
//! No field of [`crate::profile::schema::Profile`] holds a key. Seeds and HMAC
//! keys live in the platform keyring, and
//! [`crate::profile::schema::KeyringEntryRef`] only names an entry. An endpoint
//! URL can still embed a credential: in its path or query on every profile, and
//! in its userinfo on a standard testnet profile without a provider credential.
//! A profile file is safe to back up only when no endpoint URL embeds one.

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

pub mod toml_diagnostic;
