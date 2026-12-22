//! SEP-43 v1.2.1 Wallet Protocol — 5-method `ModuleInterface` dispatch
//! substrate for the Stellar agent wallet.
//!
//! # What this crate does
//!
//! Implements the agent-side SEP-43 `ModuleInterface` per
//! [SEP-43 v1.2.1](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0043.md)
//! (method shape and error codes).
//!
//! Provides the dispatch substrate:
//!
//! - [`Sep43Error`] — typed error enum covering all SEP-43 error code groups
//!   (-1 internal, -2 external, -3 client-invalid, -4 user-rejected) per
//!   SEP-43 v1.2.1. Each variant carries a stable
//!   [`Sep43Error::wire_code`] string for audit-log emission and a
//!   [`Sep43Error::to_sep43_response`] JSON serialiser for the spec-compliant
//!   `{ code, message, ext? }` wire shape.
//! - [`ActiveAddressType`] — discriminated union of the three active-address
//!   kinds (`ClassicG`, `SmartAccountC`, `MuxedM`).
//! - [`resolve_active_address`] — resolves the active wallet address from the
//!   profile (the strkey from `mcp_signer_default.account`; G, C, or M).
//! - [`validate_strkey`] — validates an input strkey and returns its kind.
//! - [`ModuleAdapter`] — async trait declaring the 5 SEP-43 method signatures
//!   (`get_address`, `sign_transaction`, `sign_auth_entry`, `sign_message`,
//!   `get_network`).
//! - [`StellarAgentModule`] — concrete implementation of [`ModuleAdapter`] that
//!   dispatches each method through the per-method module files under `module/`.
//!
//! # Primary consumers
//!
//! - `stellar-agent-mcp`: 5 MCP tools. `stellar_sep43_sign_transaction`,
//!   `stellar_sep43_sign_auth_entry` and `stellar_sep43_sign_message` dispatch
//!   to the corresponding [`StellarAgentModule`] method;
//!   `stellar_sep43_get_address` and `stellar_sep43_get_network` read the
//!   profile through [`module::get_address::dispatch`] and
//!   [`module::get_network::dispatch`].
//!
//! # What this crate does NOT do
//!
//! - Does NOT implement the optional `submit`/`submitUrl` opts of
//!   `signTransaction` (transactions are returned signed, not submitted).
//! - Does NOT implement multi-signer quorum; the `sign_auth_entry` path signs
//!   the base64 `HashIdPreimage` of a single-signer authorization entry with
//!   one ed25519 G-key and returns the raw 64-byte signature over the SHA-256
//!   of the received bytes (the requester assembles the credentials). Envelope
//!   type 9 (`SorobanAuthorization`) and type 10
//!   (`SorobanAuthorizationWithAddress`, CAP-71) preimages are signed, and
//!   every other preimage case is refused. The preimage does not carry the
//!   credential arm: a type 10 preimage is signed only when it is bound to the
//!   signing key's `ScAddress::Account`, whichever credential type the entry
//!   uses, and a preimage bound to any other address is refused with
//!   `InvalidAddress`.
//! - Does NOT open any HTTP/HTTPS connections (interop is stdio-based via MCP).
//!
//! # Module overview
//!
//! | Module | Contents |
//! |---|---|
//! | [`error`] | [`Sep43Error`] typed error enum + `wire_code()` + `to_sep43_response()` |
//! | [`address`] | [`ActiveAddressType`], [`resolve_active_address`], [`validate_strkey`] |
//! | [`signing`] | Low-level signing dispatch shared by the method modules |
//! | [`module`] | [`ModuleAdapter`] trait + [`StellarAgentModule`] dispatch impl |
//!
//! # Shared SEP-43 error vocabulary
//!
//! `Sep43Error` variants `WalletUnlockFailed`, `XdrSerializationFailed`, and
//! `RpcError` are part of the shared SEP-43 error vocabulary and are actively
//! constructed by the MCP consumer layer when the underlying wallet operation
//! fails.  `KeyringError` and `HorizonError` are defined here so that all
//! SEP-43 error codes originate from a single typed enum; they are reserved for
//! completeness and are not currently constructed by any consumer.  All five
//! variants are intentionally present in this crate and are not dead code.
//!
//! # Reference
//!
//! - SEP-43 v1.2.1 — `ModuleInterface` method shapes and error codes.
//! - Stellar-Wallets-Kit `types/mod.ts` — canonical `ModuleInterface` TypeScript definition.
//! - stellar-xdr `HashIdPreimageSorobanAuthorization` — preimage layout for
//!   `signAuthEntry` payload computation (see `signing.rs`).
//!
//! # Feature `mainnet-write`
//!
//! The `mainnet-write` feature forwards to `stellar-agent-core` and
//! `stellar-agent-network`. `signing::sign_soroban_auth_entry_authorized` and
//! `signing::sign_soroban_auth_entry_authorized_admitted` compile in both
//! builds for any checked chain (`Testnet` or `Mainnet`); without
//! `mainnet-write`, no `Mainnet` authorization can be constructed.
//!
//! A relinquished signing authority cannot be passed for another signature:
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::mainnet::MainnetConsumer;
//! use stellar_agent_network::mainnet::authorization::{Authorization, SignedSorobanIntent};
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
//!         MainnetConsumer::X402Create,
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
//! use stellar_agent_network::mainnet::MainnetConsumer;
//! use stellar_agent_network::mainnet::authorization::{Authorization, SorobanIntent};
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
//!         MainnetConsumer::X402Create,
//!         authorization,
//!     )
//!     .await;
//!     let _ = sign_soroban_auth_entry_authorized(
//!         "",
//!         signer,
//!         key,
//!         "Test SDF Network ; September 2015",
//!         None,
//!         MainnetConsumer::X402Create,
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
//! use stellar_agent_network::mainnet::MainnetConsumer;
//! use stellar_agent_network::mainnet::authorization::{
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
//!         MainnetConsumer::X402Create,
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
//! use stellar_agent_network::mainnet::MainnetConsumer;
//! use stellar_agent_network::mainnet::authorization::{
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
//!             MainnetConsumer::X402Create,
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
//!             MainnetConsumer::X402Create,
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
