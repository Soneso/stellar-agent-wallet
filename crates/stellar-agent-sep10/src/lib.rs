//! SEP-10 login client: proves control of a Stellar account to a web service.
//!
//! The client implements
//! [SEP-10](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0010.md)
//! version 3.4.1. The login flows sign with a one-shot key whose account needs
//! no ledger entry, so no key of the wallet takes part.
//!
//! [`ephemeral::auth_with_ephemeral_key`] runs the whole login on any network
//! except mainnet. [`Challenge`] and [`Sep10Session`] hold the validated
//! challenge and the token.
//!
//! # Checked authentication
//!
//! [`ephemeral::prepare_ephemeral_auth`] and
//! [`ephemeral::complete_ephemeral_auth_authorized`] split the login around an
//! authorization. They are the only way to sign on mainnet. A mainnet receipt
//! exists only with the `mainnet-write` feature.
//!
//! ```
//! use stellar_agent_network::{CheckedChain, checked::{CheckedConsumer, message::MessageUseReceipt}};
//! use stellar_agent_sep10::{PreparedEphemeralAuth, Sep10Client, Sep10Error, Sep10Session};
//! use stellar_agent_sep10::ephemeral::complete_ephemeral_auth_authorized;
//!
//! async fn complete<C: CheckedChain>(
//!     client: &Sep10Client, prepared: PreparedEphemeralAuth,
//!     consumer: CheckedConsumer, receipt: &MessageUseReceipt<C>,
//! ) -> Result<Sep10Session, Sep10Error> {
//!     complete_ephemeral_auth_authorized(client, prepared, consumer, receipt).await
//! }
//! ```
//!
//! The key of a preparation signs at most once.
//!
//! ```compile_fail,E0382
//! # use stellar_agent_network::checked::{CheckedConsumer, message::MessageUseReceipt};
//! # use stellar_agent_sep10::{PreparedEphemeralAuth, Sep10Client, ephemeral::complete_ephemeral_auth_authorized};
//! # async fn twice(client: &Sep10Client, prepared: PreparedEphemeralAuth, consumer: CheckedConsumer, receipt: &MessageUseReceipt) {
//! let _ = complete_ephemeral_auth_authorized(client, prepared, consumer, receipt).await;
//! let _ = complete_ephemeral_auth_authorized(client, prepared, consumer, receipt).await;
//! # }
//! ```
//!
//! An authorization that is not consumed gives no receipt.
//!
//! ```compile_fail,E0308
//! # use stellar_agent_network::checked::{CheckedConsumer, authorization::MainnetMessageSignAuthorization};
//! # use stellar_agent_sep10::{PreparedEphemeralAuth, Sep10Client, ephemeral::complete_ephemeral_auth_authorized};
//! # async fn unconsumed(client: &Sep10Client, prepared: PreparedEphemeralAuth, consumer: CheckedConsumer, auth: &MainnetMessageSignAuthorization) {
//! let _ = complete_ephemeral_auth_authorized(client, prepared, consumer, auth).await;
//! # }
//! ```
//!
//! A mainnet receipt cannot authorize a testnet completion.
//!
//! ```compile_fail,E0308
//! # use stellar_agent_network::{Mainnet, Testnet, checked::{CheckedConsumer, message::MessageUseReceipt}};
//! # use stellar_agent_sep10::{PreparedEphemeralAuth, Sep10Client, ephemeral::complete_ephemeral_auth_authorized};
//! # async fn wrong_chain(client: &Sep10Client, prepared: PreparedEphemeralAuth, consumer: CheckedConsumer, receipt: &MessageUseReceipt<Mainnet>) {
//! let _ = complete_ephemeral_auth_authorized::<Testnet>(client, prepared, consumer, receipt).await;
//! # }
//! ```

pub mod challenge;
pub mod client;
pub mod ephemeral;
pub mod error;
pub mod session;

pub use challenge::Challenge;
pub use client::{ChallengeRequest, Sep10Client};
pub use ephemeral::PreparedEphemeralAuth;
pub use error::Sep10Error;
pub use session::Sep10Session;
