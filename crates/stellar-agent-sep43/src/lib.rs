//! SEP-43: the wallet methods that report an address and network, and that sign.
//!
//! [`StellarAgentModule`] answers the five `ModuleInterface` methods for one
//! profile and one signing key. Its signing methods hand the signature to the
//! caller, so no check at submission applies to it. They therefore refuse a
//! mainnet or protected profile before they ask the signer for anything.
//!
//! This crate evaluates no policy. The caller has to do so before it asks for a
//! signature.
//!
//! # Checked authorizations
//!
//! [`signing::sign_soroban_auth_entry_authorized`] signs for Testnet and Mainnet
//! under a checked authorization. Without the feature `mainnet-write`, no Mainnet
//! authorization can be constructed.
//!
//! A relinquished signing authority cannot be passed for another signature:
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::CheckedConsumer;
//! use stellar_agent_network::checked::authorization::{Authorization, SignedSorobanIntent};
//! use stellar_agent_network::signing::Signer;
//! use stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized;
//!
//! async fn signed_use(
//!     signer: &(dyn Signer + Send + Sync),
//!     key: &stellar_strkey::ed25519::PublicKey,
//!     authorization: Authorization<Testnet, SignedSorobanIntent>,
//! ) {
//!     let _ = sign_soroban_auth_entry_authorized(
//!         "",
//!         signer,
//!         key,
//!         "Test SDF Network ; September 2015",
//!         None,
//!         CheckedConsumer::X402Create,
//!         authorization,
//!     )
//!     .await;
//! }
//! ```
//!
//! One authorization cannot be moved into a second signing call:
//!
//! ```compile_fail,E0382
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::CheckedConsumer;
//! use stellar_agent_network::checked::authorization::{Authorization, SorobanIntent};
//! use stellar_agent_network::signing::Signer;
//! use stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized;
//!
//! async fn second_use(
//!     signer: &(dyn Signer + Send + Sync),
//!     key: &stellar_strkey::ed25519::PublicKey,
//!     authorization: Authorization<Testnet, SorobanIntent>,
//! ) {
//!     let _ = sign_soroban_auth_entry_authorized(
//!         "",
//!         signer,
//!         key,
//!         "Test SDF Network ; September 2015",
//!         None,
//!         CheckedConsumer::X402Create,
//!         authorization,
//!     )
//!     .await;
//!     let _ = sign_soroban_auth_entry_authorized(
//!         "",
//!         signer,
//!         key,
//!         "Test SDF Network ; September 2015",
//!         None,
//!         CheckedConsumer::X402Create,
//!         authorization,
//!     )
//!     .await;
//! }
//! ```
//!
//! A Testnet signing result cannot satisfy a Mainnet signed intent type:
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::CheckedConsumer;
//! use stellar_agent_network::checked::authorization::{
//!     Authorization, MainnetSignedSorobanIntent, SorobanIntent,
//! };
//! use stellar_agent_network::signing::Signer;
//! use stellar_agent_sep43::Sep43Error;
//! use stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized;
//!
//! async fn wrong_chain_result(
//!     signer: &(dyn Signer + Send + Sync),
//!     key: &stellar_strkey::ed25519::PublicKey,
//!     authorization: Authorization<Testnet, SorobanIntent>,
//! ) -> Result<(String, MainnetSignedSorobanIntent), Sep43Error> {
//!     sign_soroban_auth_entry_authorized(
//!         "",
//!         signer,
//!         key,
//!         "Test SDF Network ; September 2015",
//!         None,
//!         CheckedConsumer::X402Create,
//!         authorization,
//!     )
//!     .await
//! }
//! ```
//!
//! Checked Testnet and Mainnet authorizations return the signed authorization
//! of their own chain:
//!
//! ```
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::CheckedConsumer;
//! use stellar_agent_network::checked::authorization::{
//!     Authorization, MainnetSignedSorobanIntent, MainnetSorobanIntentAuthorization,
//!     SignedSorobanIntent, SorobanIntent,
//! };
//! use stellar_agent_network::signing::Signer;
//! use stellar_agent_sep43::Sep43Error;
//! use stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized;
//!
//! async fn _sign_both(
//!     signer: &(dyn Signer + Send + Sync),
//!     key: &stellar_strkey::ed25519::PublicKey,
//!     testnet: Authorization<Testnet, SorobanIntent>,
//!     mainnet: MainnetSorobanIntentAuthorization,
//! ) {
//!     let _: Result<(String, Authorization<Testnet, SignedSorobanIntent>), Sep43Error> =
//!         sign_soroban_auth_entry_authorized(
//!             "",
//!             signer,
//!             key,
//!             "Test SDF Network ; September 2015",
//!             None,
//!             CheckedConsumer::X402Create,
//!             testnet,
//!         )
//!         .await;
//!     let _: Result<(String, MainnetSignedSorobanIntent), Sep43Error> =
//!         sign_soroban_auth_entry_authorized(
//!             "",
//!             signer,
//!             key,
//!             "Public Global Stellar Network ; September 2015",
//!             None,
//!             CheckedConsumer::X402Create,
//!             mainnet,
//!         )
//!         .await;
//! }
//! ```
#![deny(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::missing_errors_doc)]
#![deny(clippy::missing_panics_doc)]
#![deny(clippy::needless_pass_by_value)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]

pub mod address;
pub mod error;
pub mod module;
pub mod signing;

pub use address::{ActiveAddressType, resolve_active_address, validate_strkey};
pub use error::Sep43Error;
pub use module::{ModuleAdapter, StellarAgentModule};
