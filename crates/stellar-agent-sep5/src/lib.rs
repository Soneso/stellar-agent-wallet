//! SEP-5 key derivation: Stellar ed25519 keypairs at `m/44'/148'/index'`.
//!
//! [`Sep5Wallet`] starts from a 64-byte BIP-39 seed. The caller turns a mnemonic
//! and its passphrase into that seed.
//!
//! Derivation is deterministic and local: it uses no network, file or random number.

pub mod account;
mod error;
mod slip10;
pub mod wallet;

pub use account::DerivedAccount;
pub use error::DeriveError;
pub use wallet::Sep5Wallet;
