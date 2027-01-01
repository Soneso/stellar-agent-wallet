//! The unlock window: bounded-time access to one signing seed in memory.
//!
//! [`Wallet::unlock`] copies a borrowed seed into its own page, which is locked
//! in RAM as the [`MlockRequired`] posture demands. [`Wallet`] refuses new access
//! to the seed and the signing key while the window is expired. [`LockedSeed`]
//! owns the page. It clears the seed and the key before the unlock, and wipes
//! the whole allocation afterward.
//!
//! The CLI uses the window for seeds from the environment: signing on standard
//! testnet, signer enrollment, and the owner ceremonies. A protected profile
//! refuses such a seed for runtime signing, because the environment keeps the
//! exported seed for the life of the process. Keyring signers do not use this
//! module.
//!
//! # What the window does not cover
//!
//! Expiry clears nothing. The page lives until the wallet is disposed or
//! dropped, or until the signer that took the seed is dropped.
//!
//! A locked page is not written to swap, but a hibernation image still holds
//! it. Copies that the strkey parser, the signing library, and the compiler
//! make are not locked.

pub mod config;
pub mod error;
pub mod lifecycle;
pub mod mlock;

pub use config::MlockRequired;
pub use error::WalletLifecycleError;
pub use lifecycle::{DEFAULT_TTL_SECONDS, MAX_TTL_SECONDS, Wallet};
pub use mlock::{LockedSeed, MlockDegradation};
