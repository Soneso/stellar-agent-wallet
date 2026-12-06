//! Sealed chain and use authorization, with compatible mainnet aliases.
//!
//! A mainnet authorization is the signing authority one action receives once
//! every proof it needs holds: the endpoint identity, the enrolled signer,
//! the verified policy and the enablement record, the cross-check witness
//! when one is required, the window reservation when the action holds
//! entries, the approval witness, and the audit readiness. The facts of each
//! proof, and the aggregate digest over their fact digests, are bound into
//! one header together with the record the authorization ledger minted.
//!
//! | Type | Domain |
//! |---|---|
//! | [`MainnetTxSignAuthorization`] | signing a classic transaction |
//! | [`MainnetSorobanIntentAuthorization`] | signing a Soroban authorization for an x402 intent |
//! | [`MainnetSubmitAuthorization`] | releasing a signed x402 payload |
//! | [`MainnetFeeBumpAuthorization`] | a fee-bump phase: [`Inner`], [`Outer`], [`Submit`] |
//! | [`MainnetMessageSignAuthorization`] | signing a message |
//!
//! # The sealing boundary
//!
//! The window store's transitions are public and yield ledger results and
//! reservation proofs, never signing authority. This crate's mainnet
//! resolvers assemble the private headers and use payloads of its public
//! authorizations. One `Authorization<C, U>` holds a typed private header
//! and the sealed use's payload. No public constructor or trait builds or
//! copies authority.
//!
//! All uses except signed Soroban expose identity, expiry, signer, and
//! endpoint. Shared operational checks compare one candidate fact a
//! consumer holds with the bound one and return `Ok(())` or
//! [`MainnetAuthorizationError::Refused`] naming the precondition.
//! `consume_expect` combines the bound facts with the consumer's recomputed
//! ones into the expectation the ledger compares at consumption. The retained
//! fields remain private. Constructing or cloning an expectation grants no authority.
//! Claims delegate to the durable single-winner ledger transition. Approval expiry
//! rereads the retained profile's evidence floor after checking the governing end
//! and issue-inclusive, end-exclusive wall interval.
//!
//! # One signature per Soroban intent
//!
//! A [`MainnetSorobanIntentAuthorization`] binds the entry's nonce and
//! signature expiration ledger beside the intent digest, and it signs one
//! preimage: the authorized signing takes it by value and returns a
//! [`MainnetSignedSorobanIntent`] in its place. The signed intent carries the
//! same bound facts, exposes its identity, and has no signing method; the
//! intent's consumption takes it. A second signature needs a second
//! authorization. `into_signed` makes the same one-way ownership transition
//! without signing, so holding a signed intent does not prove that a
//! signature was produced.
//!
//! # Without mainnet writes
//!
//! The mandatory stored Mainnet marker is uninhabited without `mainnet-write`.
//! Testnet storage, observations, binding checks, expiry, claim adapters and
//! consumption expectations work in both builds, and so do the library's
//! classic capability resolution and its Soroban intent resolution, use and
//! release; the public protected Testnet workflows stay latched. Chain checks require the stored chain
//! and candidate to match the sealed identity. A mismatch on Testnet returns `ChainMismatch`; a non-Mainnet
//! candidate on Mainnet retains `ChainNotMainnet`.
//!
//! # Compile-time contract
//!
//! No authorization can be constructed outside the crate:
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::MainnetTxSignAuthorization as A;
//! fn forge(a: A) -> A { A { ..a } }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::MainnetSorobanIntentAuthorization as A;
//! fn forge(a: A) -> A { A { ..a } }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::MainnetSubmitAuthorization as A;
//! fn forge(a: A) -> A { A { ..a } }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Inner};
//! fn forge(a: MainnetFeeBumpAuthorization<Inner>) -> MainnetFeeBumpAuthorization<Inner> {
//!     MainnetFeeBumpAuthorization { ..a }
//! }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Outer};
//! fn forge(a: MainnetFeeBumpAuthorization<Outer>) -> MainnetFeeBumpAuthorization<Outer> {
//!     MainnetFeeBumpAuthorization { ..a }
//! }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Submit};
//! fn forge(a: MainnetFeeBumpAuthorization<Submit>) -> MainnetFeeBumpAuthorization<Submit> {
//!     MainnetFeeBumpAuthorization { ..a }
//! }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::MainnetMessageSignAuthorization as A;
//! fn forge(a: A) -> A { A { ..a } }
//! ```
//!
//! Associated payload types have private construction fields in both builds:
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::TxSignInner;
//! fn forge(a: TxSignInner) -> TxSignInner { TxSignInner { ..a } }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::SorobanIntentInner;
//! fn forge(a: SorobanIntentInner) -> SorobanIntentInner { SorobanIntentInner { ..a } }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::SubmitInner;
//! fn forge(a: SubmitInner) -> SubmitInner { SubmitInner { ..a } }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::{FeeBumpInner, Inner};
//! fn forge(a: FeeBumpInner<Inner>) -> FeeBumpInner<Inner> { FeeBumpInner { ..a } }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::MessageSignInner;
//! fn forge(a: MessageSignInner) -> MessageSignInner { MessageSignInner { ..a } }
//! ```
//!
//! The public names resolve, so each snippet above fails on the barrier it
//! names and not on the path:
//!
//! ```
//! use stellar_agent_network::mainnet::authorization::{TxSignInner, SorobanIntentInner, SubmitInner, FeeBumpInner, MessageSignInner};
//! fn payloads(_: Option<TxSignInner>, _: Option<SorobanIntentInner>, _: Option<SubmitInner>, _: Option<FeeBumpInner<stellar_agent_network::mainnet::authorization::Inner>>, _: Option<MessageSignInner>) {}
//! use stellar_agent_network::mainnet::AuthorizationId;
//! use stellar_agent_network::mainnet::authorization::{
//!     FeeBumpRole, Inner, MainnetFeeBumpAuthorization, MainnetMessageSignAuthorization,
//!     MainnetSignedSorobanIntent, MainnetSorobanIntentAuthorization,
//!     MainnetSubmitAuthorization, MainnetTxSignAuthorization, Outer, Submit,
//! };
//! fn ids(
//!     a: &MainnetTxSignAuthorization,
//!     b: &MainnetSorobanIntentAuthorization,
//!     c: &MainnetSubmitAuthorization,
//!     d: &MainnetFeeBumpAuthorization<Inner>,
//!     e: &MainnetFeeBumpAuthorization<Outer>,
//!     f: &MainnetFeeBumpAuthorization<Submit>,
//!     g: &MainnetMessageSignAuthorization,
//!     h: &MainnetSignedSorobanIntent,
//! ) -> [AuthorizationId; 8] {
//!     [a.id(), b.id(), c.id(), d.id(), e.id(), f.id(), g.id(), h.id()]
//! }
//! fn role<R: FeeBumpRole>() {}
//! role::<Inner>();
//! let _ = ids;
//! ```
//!
//! The generic authorization type accepts every sealed use on both chains:
//! ```
//! use stellar_agent_network::{CheckedChain, Mainnet, Testnet};
//! use stellar_agent_network::mainnet::authorization::{
//!     Authorization, AuthorizationUse, Transaction, SorobanIntent, SignedSorobanIntent,
//!     X402Submit, MessageSign, FeeBump, Inner, Outer, Submit,
//! };
//! fn accepts<C: CheckedChain, U: AuthorizationUse>(_: &Authorization<C, U>) {}
//! fn types<C: CheckedChain>() {
//!     let _ = accepts::<C, Transaction>;
//!     let _ = accepts::<C, SorobanIntent>;
//!     let _ = accepts::<C, SignedSorobanIntent>;
//!     let _ = accepts::<C, X402Submit>;
//!     let _ = accepts::<C, MessageSign>;
//!     let _ = accepts::<C, FeeBump<Inner>>;
//!     let _ = accepts::<C, FeeBump<Outer>>;
//!     let _ = accepts::<C, FeeBump<Submit>>;
//! }
//! fn into_signed<C: CheckedChain>(a: Authorization<C, SorobanIntent>)
//!     -> Authorization<C, SignedSorobanIntent> { a.into_signed() }
//! types::<Testnet>();
//! types::<Mainnet>();
//! let _ = (into_signed::<Testnet>, into_signed::<Mainnet>);
//! ```
//!
//! No authorization implements `Serialize`, `Deserialize`, `Default`,
//! `Clone`, or `Copy`:
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetTxSignAuthorization;
//! fn need<T: serde::Serialize>() {}
//! need::<MainnetTxSignAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetTxSignAuthorization;
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<MainnetTxSignAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetTxSignAuthorization;
//! fn need<T: Default>() {}
//! need::<MainnetTxSignAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetTxSignAuthorization;
//! fn need<T: Clone>() {}
//! need::<MainnetTxSignAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetTxSignAuthorization;
//! fn need<T: Copy>() {}
//! need::<MainnetTxSignAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSorobanIntentAuthorization;
//! fn need<T: serde::Serialize>() {}
//! need::<MainnetSorobanIntentAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSorobanIntentAuthorization;
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<MainnetSorobanIntentAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSorobanIntentAuthorization;
//! fn need<T: Default>() {}
//! need::<MainnetSorobanIntentAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSorobanIntentAuthorization;
//! fn need<T: Clone>() {}
//! need::<MainnetSorobanIntentAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSorobanIntentAuthorization;
//! fn need<T: Copy>() {}
//! need::<MainnetSorobanIntentAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSubmitAuthorization;
//! fn need<T: serde::Serialize>() {}
//! need::<MainnetSubmitAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSubmitAuthorization;
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<MainnetSubmitAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSubmitAuthorization;
//! fn need<T: Default>() {}
//! need::<MainnetSubmitAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSubmitAuthorization;
//! fn need<T: Clone>() {}
//! need::<MainnetSubmitAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSubmitAuthorization;
//! fn need<T: Copy>() {}
//! need::<MainnetSubmitAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Inner};
//! fn need<T: serde::Serialize>() {}
//! need::<MainnetFeeBumpAuthorization<Inner>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Inner};
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<MainnetFeeBumpAuthorization<Inner>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Inner};
//! fn need<T: Default>() {}
//! need::<MainnetFeeBumpAuthorization<Inner>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Inner};
//! fn need<T: Clone>() {}
//! need::<MainnetFeeBumpAuthorization<Inner>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Inner};
//! fn need<T: Copy>() {}
//! need::<MainnetFeeBumpAuthorization<Inner>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Outer};
//! fn need<T: serde::Serialize>() {}
//! need::<MainnetFeeBumpAuthorization<Outer>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Outer};
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<MainnetFeeBumpAuthorization<Outer>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Outer};
//! fn need<T: Default>() {}
//! need::<MainnetFeeBumpAuthorization<Outer>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Outer};
//! fn need<T: Clone>() {}
//! need::<MainnetFeeBumpAuthorization<Outer>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Outer};
//! fn need<T: Copy>() {}
//! need::<MainnetFeeBumpAuthorization<Outer>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Submit};
//! fn need<T: serde::Serialize>() {}
//! need::<MainnetFeeBumpAuthorization<Submit>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Submit};
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<MainnetFeeBumpAuthorization<Submit>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Submit};
//! fn need<T: Default>() {}
//! need::<MainnetFeeBumpAuthorization<Submit>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Submit};
//! fn need<T: Clone>() {}
//! need::<MainnetFeeBumpAuthorization<Submit>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::{MainnetFeeBumpAuthorization, Submit};
//! fn need<T: Copy>() {}
//! need::<MainnetFeeBumpAuthorization<Submit>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetMessageSignAuthorization;
//! fn need<T: serde::Serialize>() {}
//! need::<MainnetMessageSignAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetMessageSignAuthorization;
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<MainnetMessageSignAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetMessageSignAuthorization;
//! fn need<T: Default>() {}
//! need::<MainnetMessageSignAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetMessageSignAuthorization;
//! fn need<T: Clone>() {}
//! need::<MainnetMessageSignAuthorization>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetMessageSignAuthorization;
//! fn need<T: Copy>() {}
//! need::<MainnetMessageSignAuthorization>();
//! ```
//!
//! The shared typed header is private in both builds:
//! ```compile_fail,E0603
//! use stellar_agent_network::mainnet::authorization::Header;
//! ```
//!
//! Generic construction is private for every chain and use
//! (`authorization_no_public_mint`):
//! ```compile_fail,E0451
//! use stellar_agent_network::{CheckedChain, mainnet::authorization::{Authorization, AuthorizationUse}};
//! fn forge<C: CheckedChain, U: AuthorizationUse>(a: Authorization<C, U>) -> Authorization<C, U> {
//!     Authorization { ..a }
//! }
//! ```
//!
//! External uses cannot implement the sealed trait
//! (`authorization_chain_and_use_sealed`):
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::AuthorizationUse;
//! struct Foreign;
//! impl AuthorizationUse for Foreign { type Payload = (); }
//! ```
//!
//! Signed state has independent construction and trait barriers:
//! ```compile_fail,E0451
//! use stellar_agent_network::mainnet::authorization::MainnetSignedSorobanIntent as A;
//! fn forge(a: A) -> A { A { ..a } }
//! ```
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSignedSorobanIntent as A;
//! fn need<T: Default>() {} need::<A>();
//! ```
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSignedSorobanIntent as A;
//! fn need<T: Clone>() {} need::<A>();
//! ```
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSignedSorobanIntent as A;
//! fn need<T: Copy>() {} need::<A>();
//! ```
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSignedSorobanIntent as A;
//! fn need<T: serde::Serialize>() {} need::<A>();
//! ```
//! ```compile_fail,E0277
//! use stellar_agent_network::mainnet::authorization::MainnetSignedSorobanIntent as A;
//! fn need<T: serde::de::DeserializeOwned>() {} need::<A>();
//! ```
//!
//! Signed state supplies no signing observations
//! (`signed_authorization_has_no_signing_accessors`):
//! ```compile_fail,E0599
//! use stellar_agent_network::{CheckedChain, mainnet::authorization::{Authorization, SignedSorobanIntent}};
//! fn inspect<C: CheckedChain>(a: &Authorization<C, SignedSorobanIntent>) { a.expires_at_ms(); }
//! ```
//! ```compile_fail,E0599
//! use stellar_agent_network::{CheckedChain, mainnet::authorization::{Authorization, SignedSorobanIntent}};
//! fn inspect<C: CheckedChain>(a: &Authorization<C, SignedSorobanIntent>) { a.signer_public_key(); }
//! ```
//! ```compile_fail,E0599
//! use stellar_agent_network::{CheckedChain, mainnet::authorization::{Authorization, SignedSorobanIntent}};
//! fn inspect<C: CheckedChain>(a: &Authorization<C, SignedSorobanIntent>) { a.signer_role(); }
//! ```
//! ```compile_fail,E0599
//! use stellar_agent_network::{CheckedChain, mainnet::authorization::{Authorization, SignedSorobanIntent}};
//! fn inspect<C: CheckedChain>(a: &Authorization<C, SignedSorobanIntent>) { a.endpoint(); }
//! ```
//!
//! The consuming transition neither reverses nor reuses its input:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedChain, mainnet::authorization::{Authorization, SorobanIntent, SignedSorobanIntent}};
//! fn reverse<C: CheckedChain>(a: Authorization<C, SignedSorobanIntent>) -> Authorization<C, SorobanIntent> { a }
//! ```
//! ```compile_fail,E0382
//! use stellar_agent_network::{CheckedChain, mainnet::authorization::{Authorization, SorobanIntent}};
//! fn reuse<C: CheckedChain>(a: Authorization<C, SorobanIntent>) { let _ = a.into_signed(); a.into_signed(); }
//! ```
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedChain, mainnet::authorization::{Authorization, SorobanIntent, SignedSorobanIntent}};
//! fn sign<C: CheckedChain>(_: Authorization<C, SorobanIntent>) {}
//! fn resign<C: CheckedChain>(a: Authorization<C, SignedSorobanIntent>) { sign(a); }
//! ```
//!
//! Raw profile data and Testnet authority cannot mint Mainnet authority:
//! ```compile_fail,E0277
//! use stellar_agent_core::profile::schema::Profile;
//! use stellar_agent_network::{CheckedChain, mainnet::authorization::{Authorization, AuthorizationUse}};
//! fn raw<C: CheckedChain, U: AuthorizationUse>(p: Profile) -> Authorization<C, U> { p.into() }
//! ```
//! ```compile_fail,E0277
//! use stellar_agent_network::{Mainnet, Testnet, mainnet::authorization::{Authorization, AuthorizationUse}};
//! fn promote<U: AuthorizationUse>(a: Authorization<Testnet, U>) -> Authorization<Mainnet, U> { a.into() }
//! ```
//!
//! Generic unsigned checks remain available while signed authority exposes only ID.
//!
//! ```
//! use stellar_agent_network::{CheckedChain, Mainnet, Testnet, mainnet::{RecomputedFacts, authorization::*}};
//! macro_rules! inspect {
//!     ($name:ident, $use:ty) => {
//!         fn $name<C: CheckedChain>(a: &Authorization<C, $use>, facts: &RecomputedFacts) {
//!             let _ = a.check_chain(C::CHAIN);
//!             let _ = a.consume_expect(facts);
//!         }
//!         let _ = ($name::<Testnet>, $name::<Mainnet>);
//!     };
//! }
//! inspect!(transaction, Transaction);
//! inspect!(soroban, SorobanIntent);
//! inspect!(submission, X402Submit);
//! inspect!(inner, FeeBump<Inner>);
//! inspect!(outer, FeeBump<Outer>);
//! inspect!(submit, FeeBump<Submit>);
//! inspect!(message, MessageSign);
//! fn signed<C: CheckedChain>(a: &Authorization<C, SignedSorobanIntent>) { let _ = a.id(); }
//! let _ = (signed::<Testnet>, signed::<Mainnet>);
//! ```
//!
//! ```compile_fail,E0599
//! use stellar_agent_network::{Testnet, mainnet::{authorization::{Authorization, SignedSorobanIntent}}};
//! fn forbidden(a: &Authorization<Testnet, SignedSorobanIntent>) { a.check_chain(stellar_agent_core::profile::caip2::Caip2::Testnet); }
//! ```
//!
//! ```compile_fail,E0599
//! use stellar_agent_network::{Testnet, mainnet::{authorization::{Authorization, SignedSorobanIntent}}};
//! fn forbidden(a: &Authorization<Testnet, SignedSorobanIntent>) { a.claim(); }
//! ```
//!
//! ```compile_fail,E0599
//! use stellar_agent_network::{Testnet, mainnet::{RecomputedFacts, authorization::{Authorization, SignedSorobanIntent}}};
//! fn forbidden(a: &Authorization<Testnet, SignedSorobanIntent>, facts: &RecomputedFacts) { a.consume_expect(facts); }
//! ```
//!
//! ```compile_fail,E0599
//! use stellar_agent_network::{Mainnet, mainnet::{authorization::{Authorization, SignedSorobanIntent}}};
//! fn forbidden(a: &Authorization<Mainnet, SignedSorobanIntent>) { a.check_chain(stellar_agent_core::profile::caip2::Caip2::Testnet); }
//! ```
//!
//! ```compile_fail,E0599
//! use stellar_agent_network::{Mainnet, mainnet::{authorization::{Authorization, SignedSorobanIntent}}};
//! fn forbidden(a: &Authorization<Mainnet, SignedSorobanIntent>) { a.claim(); }
//! ```
//!
//! ```compile_fail,E0599
//! use stellar_agent_network::{Mainnet, mainnet::{RecomputedFacts, authorization::{Authorization, SignedSorobanIntent}}};
//! fn forbidden(a: &Authorization<Mainnet, SignedSorobanIntent>, facts: &RecomputedFacts) { a.consume_expect(facts); }
//! ```
//!

use std::marker::PhantomData;

use crate::{CheckedChain, CheckedWriteContext};
use stellar_agent_core::profile::caip2::Caip2;

use super::refusal::{MainnetAuthorizationError, MainnetPrecondition as P, require};
use super::types::{
    AuthorizationDomain, AuthorizationId, MainnetConsumer, MessageDomain, RecomputedFacts,
    SignerRole,
};
use crate::policy_state::ConsumeExpect;
use crate::policy_state::DomainBinding;
use crate::policy_state::WindowReservation;

use super::audit_readiness::AuditReadiness;
use super::types::AuditFacts;

mod sealed {
    /// Keeps the fee-bump roles to the three this module defines.
    pub trait Sealed {}
}

/// A fee-bump phase: [`Inner`], [`Outer`], or [`Submit`].
///
/// Sealed: no other role exists.
pub trait FeeBumpRole: sealed::Sealed {
    /// The ledger domain of an authorization of this phase.
    const DOMAIN: AuthorizationDomain;
}

/// The inner-transaction phase of a fee bump, signed by the agent signer.
#[derive(Debug)]
pub struct Inner;

/// The outer fee-bump phase, signed by the fee payer.
#[derive(Debug)]
pub struct Outer;

/// The submission phase of a signed fee bump.
#[derive(Debug)]
pub struct Submit;

impl sealed::Sealed for Inner {}
impl sealed::Sealed for Outer {}
impl sealed::Sealed for Submit {}

impl FeeBumpRole for Inner {
    const DOMAIN: AuthorizationDomain = AuthorizationDomain::FeeBumpInner;
}

impl FeeBumpRole for Outer {
    const DOMAIN: AuthorizationDomain = AuthorizationDomain::FeeBumpOuter;
}

impl FeeBumpRole for Submit {
    const DOMAIN: AuthorizationDomain = AuthorizationDomain::FeeBumpSubmit;
}

// ─────────────────────────────────────────────────────────────────────────────
// The header
// ─────────────────────────────────────────────────────────────────────────────

/// The endpoint an authorization binds: the authority and the client its
/// identity was established through.
pub(crate) struct EndpointBinding {
    pub(crate) authority: String,
    pub(crate) client_id: u64,
}

/// The signer an authorization binds.
pub(crate) struct SignerBinding {
    pub(crate) public_key: [u8; 32],
    pub(crate) role: SignerRole,
}

/// The verified policy an authorization binds.
pub(crate) struct PolicyBinding {
    pub(crate) sequence: i64,
    pub(crate) digest: [u8; 32],
}

/// The approval an authorization binds, with its effective expiry in Unix
/// milliseconds.
pub(crate) struct ApprovalBinding {
    pub(crate) nonce: String,
    pub(crate) expires_at_ms: u64,
}

/// The authority an authorization binds: an operator approval, or a policy
/// authority with its governing end.
pub(crate) enum AuthorityBinding {
    Approval(ApprovalBinding),
    Policy(crate::policy_state::PolicyAuthorityBinding),
}

impl AuthorityBinding {
    /// The binding a mint records for `authority`.
    pub(crate) fn of(authority: &crate::policy_state::MintAuthority) -> Self {
        match authority {
            crate::policy_state::MintAuthority::Approval {
                nonce,
                expires_at_ms,
            } => Self::Approval(ApprovalBinding {
                nonce: nonce.clone(),
                expires_at_ms: *expires_at_ms,
            }),
            crate::policy_state::MintAuthority::Policy(binding) => Self::Policy(binding.clone()),
        }
    }

    /// The authority the ledger compares at claim and consumption.
    pub(crate) fn mint_authority(&self) -> crate::policy_state::MintAuthority {
        match self {
            Self::Approval(approval) => crate::policy_state::MintAuthority::Approval {
                nonce: approval.nonce.clone(),
                expires_at_ms: approval.expires_at_ms,
            },
            Self::Policy(binding) => crate::policy_state::MintAuthority::Policy(binding.clone()),
        }
    }

    /// The end of the authority in Unix milliseconds: the approval's expiry
    /// or the policy authority's governing end.
    pub(crate) fn expires_at_ms(&self) -> u64 {
        match self {
            Self::Approval(approval) => approval.expires_at_ms,
            Self::Policy(binding) => binding.governing_until_ms,
        }
    }
}

/// The store and profile whose ledger grants this signing authority.
pub(crate) struct ClaimTarget {
    pub(crate) store: crate::policy_state::PersistedWindowStore,
    pub(crate) profile: stellar_agent_core::profile::schema::Profile,
}

/// Shared facts bound to a checked chain, stored beside its sealed use payload.
///
/// Assembly retains the checked profile and supplied fields without new effects.
/// A checked context alone grants no signing authority. For resolver-issued records,
/// `expires_at_ms` is no later
/// than the issue time plus the authorization lifetime and the end of the
/// authority, the approval's expiry or the policy authority's governing end;
/// `bindings_digest` is
/// [`crate::mainnet::digest::bindings_digest`] over the proofs' fact
/// digests. The audit proof keeps the audit writer alive while the
/// authorization lives.
pub(crate) struct Header<C: CheckedChain> {
    #[allow(
        dead_code,
        reason = "the stored marker makes feature-disabled Mainnet headers uninhabited"
    )]
    pub(crate) chain_marker: C,
    pub(crate) claim: ClaimTarget,
    pub(crate) id: AuthorizationId,
    pub(crate) profile: String,
    pub(crate) chain: Caip2,
    pub(crate) domain: AuthorizationDomain,
    pub(crate) consumer: MainnetConsumer,
    pub(crate) endpoint: Option<EndpointBinding>,
    pub(crate) signer: SignerBinding,
    pub(crate) policy: PolicyBinding,
    pub(crate) enablement_nonce_digest: [u8; 32],
    pub(crate) authority: AuthorityBinding,
    pub(crate) reservation: Option<WindowReservation>,
    pub(crate) witness_subject: Option<[u8; 32]>,
    pub(crate) submission_anchor: Option<crate::policy_state::SubmissionAnchor>,
    /// The oracle a transaction submission may consult about a negative
    /// answer; `None` outside a minted transaction authorization.
    pub(crate) oracle_scope: Option<OracleScope>,
    pub(crate) audit: AuditReadiness,
    pub(crate) issued_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) bindings_digest: [u8; 32],
    pub(crate) operation: Option<crate::policy_state::OperationLink>,
    pub(crate) intent_digest: Option<[u8; 32]>,
    pub(crate) predecessor: Option<AuthorizationId>,
}

/// The oracle evidence scope of a transaction authorization: the checked
/// profile's actual chain under its protected requirements, and the
/// owner-signed oracle host of the verified enablement in the form
/// [`normalize_endpoint_host`](stellar_agent_core::mainnet::enablement::normalize_endpoint_host)
/// returns, with a nondefault port.
///
/// The mint copies it from the resolver-verified enablement and the checked
/// context. The submit path reads it before the consumption takes the grant,
/// and only a supplied oracle client inside this scope can confirm a negative
/// answer. The scope authorizes no signing or send, and no stored format
/// carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OracleScope {
    requirements: stellar_agent_core::profile::ProtectionRequirements,
    host: String,
}

impl OracleScope {
    /// The scope of an oracle at the signed `host` under `requirements`.
    pub(crate) fn new(
        requirements: stellar_agent_core::profile::ProtectionRequirements,
        host: String,
    ) -> Self {
        Self { requirements, host }
    }

    /// The actual chain and protection the oracle's identity must satisfy.
    pub(crate) fn requirements(&self) -> stellar_agent_core::profile::ProtectionRequirements {
        self.requirements
    }

    /// The signed oracle host, normalized.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }
}

impl<C: CheckedChain> Header<C> {
    /// Transfers supplied proof and record fields with the checked snapshot's identity.
    /// The context supplies identity only; the resolver supplies admission evidence.
    #[allow(
        clippy::too_many_arguments,
        reason = "the header binds every independently checked proof"
    )]
    pub(crate) fn assemble(
        context: &CheckedWriteContext<C>,
        store: &crate::policy_state::PersistedWindowStore,
        request: &crate::policy_state::MintRequest,
        minted: crate::policy_state::MintedRecord,
        endpoint: Option<EndpointBinding>,
        signer: SignerBinding,
        enablement_nonce_digest: [u8; 32],
        witness_subject: Option<[u8; 32]>,
        audit: AuditReadiness,
    ) -> Result<Self, MainnetAuthorizationError> {
        require(request.chain == context.chain(), P::ChainMismatch)?;
        Ok(Self {
            chain_marker: context.chain_marker(),
            claim: ClaimTarget {
                store: store.clone(),
                profile: context.profile().clone(),
            },
            id: minted.id,
            profile: context.profile_name().to_owned(),
            chain: context.chain(),
            domain: request.binding.domain(),
            consumer: request.consumer,
            endpoint,
            signer,
            policy: PolicyBinding {
                sequence: request.policy_sequence,
                digest: request.policy_digest,
            },
            enablement_nonce_digest,
            authority: AuthorityBinding::of(&request.authority),
            reservation: minted.reservation,
            witness_subject,
            submission_anchor: None,
            oracle_scope: None,
            audit,
            issued_at_ms: minted.issued_at_ms,
            expires_at_ms: minted.expires_at_ms,
            bindings_digest: minted.bindings_digest,
            operation: request.operation,
            intent_digest: request.intent_digest,
            predecessor: request.predecessor,
        })
    }

    fn debug(&self, f: &mut std::fmt::Formatter<'_>, name: &str) -> std::fmt::Result {
        f.debug_struct(name)
            .field("domain", &self.domain)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }

    pub(crate) fn claim(&self) -> Result<(), MainnetAuthorizationError> {
        self.claim
            .store
            .claim_authorization(
                &self.claim.profile,
                self.id,
                &crate::policy_state::ClaimExpect {
                    domain: self.domain,
                    consumer: self.consumer,
                    bindings_digest: self.bindings_digest,
                    policy_sequence: self.policy.sequence,
                    policy_digest: self.policy.digest,
                    authority: self.authority.mint_authority(),
                    operation: self.operation,
                    intent_digest: self.intent_digest,
                    predecessor: self.predecessor,
                },
            )
            .map(|_| ())
            .map_err(crate::mainnet::refusal::store_error)
    }

    pub(crate) fn check_profile(&self, profile: &str) -> Result<(), MainnetAuthorizationError> {
        require(self.profile == profile, P::ProfileMismatch)
    }

    /// Requires `store` to be the claim store, the store whose ledger minted
    /// the record (`StoreMismatch`). Both handles open the profile's resolved
    /// store path. An unequal store path refuses without I/O or canonicalization.
    pub(crate) fn check_store(
        &self,
        store: &crate::policy_state::PersistedWindowStore,
    ) -> Result<(), MainnetAuthorizationError> {
        require(self.claim.store.path() == store.path(), P::StoreMismatch)
    }

    pub(crate) fn check_chain(&self, chain: Caip2) -> Result<(), MainnetAuthorizationError> {
        require(
            !C::CHAIN.is_mainnet() || (chain.is_mainnet() && self.chain.is_mainnet()),
            P::ChainNotMainnet,
        )?;
        require(
            self.chain == C::CHAIN && chain == self.chain,
            P::ChainMismatch,
        )
    }

    pub(crate) fn check_consumer(
        &self,
        consumer: MainnetConsumer,
    ) -> Result<(), MainnetAuthorizationError> {
        require(consumer == self.consumer, P::ConsumerMismatch)?;
        require(
            self.domain != AuthorizationDomain::Soroban
                || matches!(
                    consumer,
                    MainnetConsumer::X402Create | MainnetConsumer::X402Authenticated
                ),
            P::ConsumerMismatch,
        )
    }

    fn check_signer(
        &self,
        public_key: &[u8; 32],
        role: SignerRole,
    ) -> Result<(), MainnetAuthorizationError> {
        require(*public_key == self.signer.public_key, P::SignerKeyMismatch)?;
        require(role == self.signer.role, P::SignerRoleMismatch)
    }

    fn check_endpoint(
        &self,
        candidate: Option<(&str, u64)>,
    ) -> Result<(), MainnetAuthorizationError> {
        match (&self.endpoint, candidate) {
            (None, None) => Ok(()),
            (Some(bound), Some((authority, client_id))) => {
                require(bound.authority == authority, P::EndpointAuthority)?;
                require(bound.client_id == client_id, P::EndpointClient)
            }
            _ => Err(MainnetAuthorizationError::Refused(P::EndpointPresence)),
        }
    }

    fn check_policy(
        &self,
        sequence: i64,
        digest: &[u8; 32],
    ) -> Result<(), MainnetAuthorizationError> {
        require(sequence == self.policy.sequence, P::PolicySequence)?;
        require(*digest == self.policy.digest, P::PolicyDigest)
    }

    fn check_enablement(&self, nonce_digest: &[u8; 32]) -> Result<(), MainnetAuthorizationError> {
        require(
            *nonce_digest == self.enablement_nonce_digest,
            P::EnablementMismatch,
        )
    }

    fn check_approval(&self, nonce: &str) -> Result<(), MainnetAuthorizationError> {
        match &self.authority {
            AuthorityBinding::Approval(approval) => {
                require(nonce == approval.nonce, P::ApprovalNonce)
            }
            AuthorityBinding::Policy(_) => {
                Err(MainnetAuthorizationError::Refused(P::ApprovalNonce))
            }
        }
    }

    fn check_reservation(
        &self,
        candidate: Option<AuthorizationId>,
    ) -> Result<(), MainnetAuthorizationError> {
        require(
            candidate == self.reservation.as_ref().map(WindowReservation::id),
            P::ReservationMismatch,
        )
    }

    fn check_witness_subject(
        &self,
        candidate: Option<[u8; 32]>,
    ) -> Result<(), MainnetAuthorizationError> {
        require(candidate == self.witness_subject, P::WitnessSubject)
    }

    fn check_audit(
        &self,
        log_path_digest: &[u8; 32],
        anchored_count: u64,
        segment: &[u8; 32],
    ) -> Result<(), MainnetAuthorizationError> {
        require(
            *log_path_digest == self.audit.log_path_digest(),
            P::AuditLogPath,
        )?;
        require(*segment == self.audit.segment(), P::AuditSegment)?;
        require(anchored_count >= self.audit.anchored_count(), P::AuditCount)
    }

    /// Checks the lifetime at `now_ms`. An approval authority checks its
    /// expiry at the time its retained store and profile decide with, so a
    /// fresh evidence floor bounds it whatever time the caller sampled.
    pub(crate) fn check_not_expired(&self, now_ms: u64) -> Result<(), MainnetAuthorizationError> {
        require(
            self.expires_at_ms <= self.authority.expires_at_ms(),
            P::LifetimeInvalid,
        )?;
        check_validity(self.issued_at_ms, self.expires_at_ms, now_ms)?;
        if let AuthorityBinding::Approval(approval) = &self.authority {
            let at = self
                .claim
                .store
                .approval_decision_time(&self.claim.profile, &approval.nonce, now_ms)
                .map_err(crate::mainnet::refusal::store_error)?;
            require(at < self.expires_at_ms, P::Expired)?;
        }
        Ok(())
    }

    pub(crate) fn consume_expect(
        &self,
        binding: DomainBinding,
        recomputed: &RecomputedFacts,
    ) -> ConsumeExpect {
        ConsumeExpect::new(
            self.profile.clone(),
            self.chain,
            self.consumer,
            binding,
            self.policy.sequence,
            self.policy.digest,
            self.authority.mint_authority(),
            self.reservation.as_ref().map(WindowReservation::id),
            self.bindings_digest,
            AuditFacts {
                segment: self.audit.segment(),
                log_path_digest: self.audit.log_path_digest(),
                anchored_count: self.audit.anchored_count(),
            },
            recomputed,
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Inner types
// ─────────────────────────────────────────────────────────────────────────────

/// Transaction facts and the toolset
/// restriction it was resolved under. It owns the restriction until the
/// submit workflow detaches it, which holds it and its locks until the
/// awaited outcome report returns.
#[doc(hidden)]
pub struct TxSignInner {
    pub(crate) entries: Vec<stellar_agent_core::policy::v1::criteria::state_store::WindowEntry>,
    pub(crate) binding: DomainBinding,
    pub(crate) _restriction: Option<crate::mainnet::restriction::ToolsetRestriction>,
}

/// Soroban intent facts and the entry
/// fields the signed preimage must carry.
///
/// The nonce and the signature expiration ledger stay in memory: the ledger
/// record binds the intent digest, the signing check compares the preimage's
/// entry fields with these, and the intent consumption keeps them in its
/// receipt, so the submission derivation compares the final entry's
/// credentials with the same values.
#[doc(hidden)]
pub struct SorobanIntentInner {
    pub(crate) entries: Vec<stellar_agent_core::policy::v1::criteria::state_store::WindowEntry>,
    pub(crate) facts: crate::mainnet::digest::BindingFacts,
    pub(crate) authorization_ttl_ms: u64,
    pub(crate) binding: DomainBinding,
    pub(crate) nonce: i64,
    pub(crate) signature_expiration_ledger: u32,
}

impl SorobanIntentInner {
    pub(crate) fn check_intent_digest(
        &self,
        digest: &[u8; 32],
    ) -> Result<(), MainnetAuthorizationError> {
        match &self.binding {
            DomainBinding::Soroban { intent_digest } => {
                require(digest == intent_digest, P::IntentDigest)
            }
            _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
        }
    }
}

/// Submission facts and the used
/// intent it continues.
#[doc(hidden)]
pub struct SubmitInner {
    pub(crate) binding: DomainBinding,
    pub(crate) intent_record: AuthorizationId,
}

/// The facts of one fee-bump phase.
#[doc(hidden)]
pub struct FeeBumpInner<R: FeeBumpRole> {
    pub(crate) binding: DomainBinding,
    pub(crate) role: PhantomData<R>,
}

/// The bound message facts.
#[doc(hidden)]
pub struct MessageSignInner {
    pub(crate) binding: DomainBinding,
}

/// Requires `issued_at_ms <= now_ms < expires_at_ms`: an authorization is
/// valid from its issue time, and its expiry itself is expired.
pub(crate) fn check_validity(
    issued_at_ms: u64,
    expires_at_ms: u64,
    now_ms: u64,
) -> Result<(), MainnetAuthorizationError> {
    require(issued_at_ms <= now_ms, P::NotYetValid)?;
    require(now_ms < expires_at_ms, P::Expired)
}

// ─────────────────────────────────────────────────────────────────────────────
// The authorization types
// ─────────────────────────────────────────────────────────────────────────────

/// A capability bound to one checked chain and one sealed use.
pub struct Authorization<C: CheckedChain, U: AuthorizationUse> {
    pub(crate) header: Header<C>,
    pub(crate) payload: U::Payload,
}

/// A sealed use of signing or submission authority.
pub trait AuthorizationUse: use_sealed::Use {
    /// The private-field facts carried by this use.
    type Payload;
}

mod use_sealed {
    pub trait Use {
        const MAINNET_NAME: &'static str;
        const TESTNET_NAME: &'static str;
    }
    pub trait Observable: super::AuthorizationUse {
        fn binding(payload: &Self::Payload) -> &super::DomainBinding;
    }
}

macro_rules! authorization_use {
    ($marker:ident, $payload:ty, $name:literal) => {
        #[doc = concat!("The ", stringify!($marker), " authorization use.")]
        pub struct $marker;
        impl use_sealed::Use for $marker {
            const MAINNET_NAME: &'static str = concat!("Mainnet", $name);
            const TESTNET_NAME: &'static str = concat!("Testnet", $name);
        }
        impl AuthorizationUse for $marker {
            type Payload = $payload;
        }
    };
}

authorization_use!(Transaction, TxSignInner, "TxSignAuthorization");
authorization_use!(
    SorobanIntent,
    SorobanIntentInner,
    "SorobanIntentAuthorization"
);
authorization_use!(
    SignedSorobanIntent,
    SorobanIntentInner,
    "SignedSorobanIntent"
);
authorization_use!(X402Submit, SubmitInner, "SubmitAuthorization");
authorization_use!(MessageSign, MessageSignInner, "MessageSignAuthorization");

/// A fee-bump authorization use for the sealed phase R.
pub struct FeeBump<R: FeeBumpRole>(PhantomData<R>);
impl<R: FeeBumpRole> use_sealed::Use for FeeBump<R> {
    const MAINNET_NAME: &'static str = "MainnetFeeBumpAuthorization";
    const TESTNET_NAME: &'static str = "TestnetFeeBumpAuthorization";
}
impl<R: FeeBumpRole> AuthorizationUse for FeeBump<R> {
    type Payload = FeeBumpInner<R>;
}

impl use_sealed::Observable for Transaction {
    fn binding(payload: &Self::Payload) -> &DomainBinding {
        &payload.binding
    }
}
impl use_sealed::Observable for SorobanIntent {
    fn binding(payload: &Self::Payload) -> &DomainBinding {
        &payload.binding
    }
}
impl use_sealed::Observable for X402Submit {
    fn binding(payload: &Self::Payload) -> &DomainBinding {
        &payload.binding
    }
}
impl use_sealed::Observable for MessageSign {
    fn binding(payload: &Self::Payload) -> &DomainBinding {
        &payload.binding
    }
}
impl<R: FeeBumpRole> use_sealed::Observable for FeeBump<R> {
    fn binding(payload: &Self::Payload) -> &DomainBinding {
        &payload.binding
    }
}

impl<C: CheckedChain, U: AuthorizationUse> Authorization<C, U> {
    /// The authorization's ledger identity.
    #[must_use]
    pub fn id(&self) -> AuthorizationId {
        self.header.id
    }
}

impl<C: CheckedChain, U: AuthorizationUse + use_sealed::Observable> Authorization<C, U> {
    /// The expiry in Unix milliseconds.
    #[must_use]
    pub fn expires_at_ms(&self) -> u64 {
        self.header.expires_at_ms
    }

    /// The bound signer's public key.
    #[must_use]
    pub fn signer_public_key(&self) -> [u8; 32] {
        self.header.signer.public_key
    }

    /// The bound signer's role.
    #[must_use]
    pub fn signer_role(&self) -> SignerRole {
        self.header.signer.role
    }

    /// The bound endpoint authority and client, or its absence.
    #[must_use]
    pub fn endpoint(&self) -> Option<(&str, u64)> {
        self.header
            .endpoint
            .as_ref()
            .map(|endpoint| (endpoint.authority.as_str(), endpoint.client_id))
    }

    /// Requires `profile` to be the bound profile.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_profile(&self, profile: &str) -> Result<(), MainnetAuthorizationError> {
        self.header.check_profile(profile)
    }

    /// Requires the stored chain and `chain` to equal the checked chain. A Mainnet specialization
    /// first refuses a non-Mainnet candidate with `ChainNotMainnet`.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_chain(
        &self,
        chain: stellar_agent_core::profile::caip2::Caip2,
    ) -> Result<(), MainnetAuthorizationError> {
        self.header.check_chain(chain)
    }

    /// Requires `consumer` to be the bound consuming verb.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_consumer(
        &self,
        consumer: MainnetConsumer,
    ) -> Result<(), MainnetAuthorizationError> {
        self.header.check_consumer(consumer)
    }

    /// Requires `public_key` and `role` to be the bound signer's, each
    /// on its own.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_signer(
        &self,
        public_key: &[u8; 32],
        role: SignerRole,
    ) -> Result<(), MainnetAuthorizationError> {
        self.header.check_signer(public_key, role)
    }

    /// Requires the candidate endpoint to equal the bound one:
    /// presence, authority, and client, each on its own. `None` is
    /// compared, never skipped.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_endpoint(
        &self,
        candidate: Option<(&str, u64)>,
    ) -> Result<(), MainnetAuthorizationError> {
        self.header.check_endpoint(candidate)
    }

    /// Requires `sequence` and `digest` to be the bound policy's, each
    /// on its own.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_policy(
        &self,
        sequence: i64,
        digest: &[u8; 32],
    ) -> Result<(), MainnetAuthorizationError> {
        self.header.check_policy(sequence, digest)
    }

    /// Requires `nonce_digest` to be the bound enablement nonce digest.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_enablement(
        &self,
        nonce_digest: &[u8; 32],
    ) -> Result<(), MainnetAuthorizationError> {
        self.header.check_enablement(nonce_digest)
    }

    /// Requires `nonce` to be the bound approval's. Freshness is the
    /// authorization's own expiry. An authorization under policy
    /// authority binds no approval and refuses every nonce.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_approval(&self, nonce: &str) -> Result<(), MainnetAuthorizationError> {
        self.header.check_approval(nonce)
    }

    /// Requires the candidate reservation identity to equal the bound
    /// reservation's, absence included.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_reservation(
        &self,
        candidate: Option<AuthorizationId>,
    ) -> Result<(), MainnetAuthorizationError> {
        self.header.check_reservation(candidate)
    }

    /// Requires the candidate witness subject to equal the bound one,
    /// absence included.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_witness_subject(
        &self,
        candidate: Option<[u8; 32]>,
    ) -> Result<(), MainnetAuthorizationError> {
        self.header.check_witness_subject(candidate)
    }

    /// Requires the fresh audit facts a consumer read at use time to
    /// name the bound log path exactly and to hold at least the bound
    /// anchored count. Other tasks append to the shared writer, so a
    /// larger count passes; a rotation changes the count's file and the
    /// authorization is minted again.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_audit(
        &self,
        log_path_digest: &[u8; 32],
        anchored_count: u64,
        segment: &[u8; 32],
    ) -> Result<(), MainnetAuthorizationError> {
        self.header
            .check_audit(log_path_digest, anchored_count, segment)
    }

    /// Requires `issued_at <= now_ms < expires_at`; the expiry itself
    /// is expired. An expiry beyond the end of the authority, the
    /// approval's expiry or the policy authority's governing end,
    /// refuses as inconsistent. Approval authority then rereads the retained
    /// profile's evidence floor and requires its decision time below expiry.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the condition.
    pub fn check_not_expired(&self, now_ms: u64) -> Result<(), MainnetAuthorizationError> {
        self.header.check_not_expired(now_ms)
    }

    /// The expectation the ledger compares at consumption: the bound
    /// facts with the consumer's recomputed digests and fresh audit
    /// facts. This inert value grants no authority and performs no storage transition.
    #[must_use]
    pub fn consume_expect(&self, recomputed: &RecomputedFacts) -> ConsumeExpect {
        self.header
            .consume_expect(U::binding(&self.payload).clone(), recomputed)
    }
}

impl<C: CheckedChain, U: AuthorizationUse> std::fmt::Debug for Authorization<C, U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = if C::CHAIN.is_mainnet() {
            U::MAINNET_NAME
        } else {
            U::TESTNET_NAME
        };
        self.header.debug(f, name)
    }
}

/// Authority to sign one classic transaction on mainnet.
pub type MainnetTxSignAuthorization = Authorization<crate::Mainnet, Transaction>;

/// Authority to sign one Soroban authorization for an x402 payment intent on
/// mainnet.
///
/// It covers one preimage: the bound invocation under the bound nonce and
/// signature expiration ledger. The authorized signing takes it by value and
/// returns a [`MainnetSignedSorobanIntent`], so one authorization signs once.
pub type MainnetSorobanIntentAuthorization = Authorization<crate::Mainnet, SorobanIntent>;

/// A Soroban intent whose signing authority has been relinquished.
///
/// It carries the authorization's bound facts, including the entry's nonce
/// and signature expiration ledger, for the intent's consumption and has no
/// signing method. Relinquishing the authority does not itself produce a
/// signature.
pub type MainnetSignedSorobanIntent = Authorization<crate::Mainnet, SignedSorobanIntent>;

/// Authority to release one signed x402 payment payload on mainnet.
pub type MainnetSubmitAuthorization = Authorization<crate::Mainnet, X402Submit>;

/// Authority for one phase `R` of a fee bump on mainnet.
pub type MainnetFeeBumpAuthorization<R> = Authorization<crate::Mainnet, FeeBump<R>>;

/// Authority to sign one message for a mainnet action.
pub type MainnetMessageSignAuthorization = Authorization<crate::Mainnet, MessageSign>;

impl MainnetTxSignAuthorization {
    /// An authorization over directly assembled facts, for this crate's tests
    /// of the paths that consume one and for its test fixtures.
    #[cfg(all(feature = "mainnet-write", any(test, feature = "test-helpers")))]
    pub(crate) fn for_crate_tests(header: Header<crate::Mainnet>, payload: TxSignInner) -> Self {
        Self { header, payload }
    }
}

impl MainnetSorobanIntentAuthorization {
    /// An authorization over directly assembled facts, for this crate's tests
    /// of the paths that consume one and for its test fixtures.
    #[cfg(all(feature = "mainnet-write", any(test, feature = "test-helpers")))]
    pub(crate) fn for_crate_tests(
        header: Header<crate::Mainnet>,
        payload: SorobanIntentInner,
    ) -> Self {
        Self { header, payload }
    }
}

impl<C: CheckedChain> Authorization<C, Transaction> {
    pub(crate) fn entries(
        &self,
    ) -> &[stellar_agent_core::policy::v1::criteria::state_store::WindowEntry] {
        &self.payload.entries
    }

    /// The issue time in Unix milliseconds.
    pub(crate) fn issued_at_ms(&self) -> u64 {
        self.header.issued_at_ms
    }

    pub(crate) fn claim(&self) -> Result<(), MainnetAuthorizationError> {
        self.header.claim()
    }

    /// Requires `sha256` to be the bound unsigned envelope digest.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_unsigned_envelope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<(), MainnetAuthorizationError> {
        match &self.payload.binding {
            DomainBinding::Transaction {
                unsigned_envelope_sha256,
                ..
            } => require(sha256 == unsigned_envelope_sha256, P::UnsignedEnvelope),
            _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
        }
    }

    /// Requires `hash` to be the bound network transaction hash.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_tx_hash(&self, hash: &[u8; 32]) -> Result<(), MainnetAuthorizationError> {
        match &self.payload.binding {
            DomainBinding::Transaction { tx_hash, .. } => require(hash == tx_hash, P::TxHash),
            _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
        }
    }

    /// Requires `source` and `sequence` to be the bound ones, each on its
    /// own.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_source_sequence(
        &self,
        source: &str,
        sequence: i64,
    ) -> Result<(), MainnetAuthorizationError> {
        match &self.payload.binding {
            DomainBinding::Transaction {
                source: bound_source,
                sequence: bound_sequence,
                ..
            } => {
                require(source == bound_source, P::SourceAccount)?;
                require(sequence == *bound_sequence, P::Sequence)
            }
            _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
        }
    }
}

impl<C: CheckedChain> Authorization<C, SorobanIntent> {
    #[allow(
        dead_code,
        reason = "Soroban signing entry consumers require mainnet-write"
    )]
    pub(crate) fn entries(
        &self,
    ) -> &[stellar_agent_core::policy::v1::criteria::state_store::WindowEntry] {
        &self.payload.entries
    }

    /// Relinquishes signing authority while retaining the same bound facts.
    /// This one-way ownership transition produces no signature and proves
    /// none.
    #[must_use]
    pub fn into_signed(self) -> Authorization<C, SignedSorobanIntent> {
        Authorization {
            header: self.header,
            payload: self.payload,
        }
    }

    pub(crate) fn claim(&self) -> Result<(), MainnetAuthorizationError> {
        self.header.claim()
    }

    /// Requires `digest` to be the bound Soroban intent digest.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_intent_digest(&self, digest: &[u8; 32]) -> Result<(), MainnetAuthorizationError> {
        self.payload.check_intent_digest(digest)
    }

    /// Requires `nonce` and `signature_expiration_ledger` to be the bound
    /// entry's, each on its own.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_entry(
        &self,
        nonce: i64,
        signature_expiration_ledger: u32,
    ) -> Result<(), MainnetAuthorizationError> {
        require(nonce == self.payload.nonce, P::EntryNonce)?;
        require(
            signature_expiration_ledger == self.payload.signature_expiration_ledger,
            P::EntryExpiration,
        )
    }
}

impl<C: CheckedChain> Authorization<C, X402Submit> {
    /// Requires `id` to be the used intent the release continues.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_intent_record(
        &self,
        id: AuthorizationId,
    ) -> Result<(), MainnetAuthorizationError> {
        require(id == self.payload.intent_record, P::IntentRecordMismatch)
    }

    /// Requires `sha256` to be the bound final envelope identity.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_final_envelope(&self, sha256: &[u8; 32]) -> Result<(), MainnetAuthorizationError> {
        self.final_envelope(sha256).map(|_| ())
    }

    /// The bound final envelope identity and root invocation digest, once
    /// `sha256` is that identity: a binding of another domain refuses
    /// `BindingMismatch`, another identity `FinalEnvelope`.
    pub(crate) fn final_envelope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<([u8; 32], [u8; 32]), MainnetAuthorizationError> {
        match &self.payload.binding {
            DomainBinding::X402Submit {
                final_envelope_sha256,
                root_invocation_digest,
            } => {
                require(sha256 == final_envelope_sha256, P::FinalEnvelope)?;
                Ok((*final_envelope_sha256, *root_invocation_digest))
            }
            _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
        }
    }

    /// Requires `digest` to be the bound root invocation digest.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_root_invocation(
        &self,
        digest: &[u8; 32],
    ) -> Result<(), MainnetAuthorizationError> {
        match &self.payload.binding {
            DomainBinding::X402Submit {
                root_invocation_digest,
                ..
            } => require(digest == root_invocation_digest, P::RootInvocation),
            _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
        }
    }
}

impl<C: CheckedChain, R: FeeBumpRole> Authorization<C, FeeBump<R>> {
    /// Requires `hash` to be the bound inner transaction hash.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_inner_tx_hash(&self, hash: &[u8; 32]) -> Result<(), MainnetAuthorizationError> {
        match &self.payload.binding {
            DomainBinding::FeeBumpInner { inner_tx_hash, .. }
            | DomainBinding::FeeBumpOuter { inner_tx_hash, .. }
            | DomainBinding::FeeBumpSubmit { inner_tx_hash, .. } => {
                require(hash == inner_tx_hash, P::InnerTxHash)
            }
            _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
        }
    }

    /// Requires `hash` to be the bound outer transaction hash. The inner
    /// phase binds none, and checking it refuses.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch or the
    /// absent outer hash.
    pub fn check_outer_tx_hash(&self, hash: &[u8; 32]) -> Result<(), MainnetAuthorizationError> {
        match &self.payload.binding {
            DomainBinding::FeeBumpOuter { outer_tx_hash, .. }
            | DomainBinding::FeeBumpSubmit { outer_tx_hash, .. } => {
                require(hash == outer_tx_hash, P::OuterTxHash)
            }
            DomainBinding::FeeBumpInner { .. } => {
                Err(MainnetAuthorizationError::Refused(P::OuterTxHashAbsent))
            }
            _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
        }
    }

    /// Requires `source` and `max_fee` to be the bound fee source and fee,
    /// each on its own.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_fee(&self, source: &str, max_fee: i64) -> Result<(), MainnetAuthorizationError> {
        match &self.payload.binding {
            DomainBinding::FeeBumpInner {
                fee_source,
                max_fee: bound,
                ..
            }
            | DomainBinding::FeeBumpOuter {
                fee_source,
                max_fee: bound,
                ..
            }
            | DomainBinding::FeeBumpSubmit {
                fee_source,
                max_fee: bound,
                ..
            } => {
                require(source == fee_source, P::FeeSource)?;
                require(max_fee == *bound, P::MaxFee)
            }
            _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
        }
    }
}

impl<C: CheckedChain> Authorization<C, MessageSign> {
    /// Requires every component of `domain` and the content digest to be
    /// the bound ones, each on its own.
    ///
    /// # Errors
    ///
    /// [`MainnetAuthorizationError::Refused`] naming the mismatch.
    pub fn check_message(
        &self,
        domain: &MessageDomain,
        content_digest: &[u8; 32],
    ) -> Result<(), MainnetAuthorizationError> {
        check_message_binding(&self.payload.binding, domain, content_digest)
    }
}

/// Requires every component of `domain` and the content digest to be the ones
/// `binding` holds, each on its own; a binding of another domain refuses.
pub(crate) fn check_message_binding(
    binding: &DomainBinding,
    domain: &MessageDomain,
    content_digest: &[u8; 32],
) -> Result<(), MainnetAuthorizationError> {
    match binding {
        DomainBinding::Message {
            domain: bound,
            content_digest: bound_content,
            ..
        } => check_message_domain(bound, bound_content, domain, content_digest),
        _ => Err(MainnetAuthorizationError::Refused(P::BindingMismatch)),
    }
}

/// Requires every component of `domain` and `content_digest` to be the bound
/// ones, each on its own: the home domain, the web authentication domain, the
/// server key, then the content.
///
/// The one definition of the message comparisons, which the authorization's
/// check and the SEP-10 challenge check share.
pub(crate) fn check_message_domain(
    bound: &MessageDomain,
    bound_content: &[u8; 32],
    domain: &MessageDomain,
    content_digest: &[u8; 32],
) -> Result<(), MainnetAuthorizationError> {
    require(
        domain.home_domain == bound.home_domain,
        P::MessageHomeDomain,
    )?;
    require(
        domain.web_auth_domain == bound.web_auth_domain,
        P::MessageWebAuthDomain,
    )?;
    require(domain.server_key == bound.server_key, P::MessageServerKey)?;
    require(content_digest == bound_content, P::MessageContent)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(super) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[cfg(not(feature = "mainnet-write"))]
    #[test]
    fn mainnet_marker_remains_empty() {
        #[allow(
            clippy::needless_pass_by_value,
            reason = "the proof must inspect an owned Header's stored chain marker"
        )]
        fn authorization_header_mainnet_not_constructible_off(h: Header<crate::Mainnet>) -> ! {
            match h.chain_marker {}
        }
        let _: fn(Header<crate::Mainnet>) -> ! = authorization_header_mainnet_not_constructible_off;
        #[allow(
            clippy::needless_pass_by_value,
            reason = "the proof must inspect an owned authorization's stored chain marker"
        )]
        fn authorization_mainnet_not_constructible_off<U: AuthorizationUse>(
            a: Authorization<crate::Mainnet, U>,
        ) -> ! {
            match a.header.chain_marker {}
        }
        let _: fn(Authorization<crate::Mainnet, Transaction>) -> ! =
            authorization_mainnet_not_constructible_off;
        let _: fn(Authorization<crate::Mainnet, MessageSign>) -> ! =
            authorization_mainnet_not_constructible_off;
        fn message_receipt_mainnet_not_constructible_off(
            receipt: super::super::message::MessageUseReceipt,
        ) -> ! {
            match receipt.into_chain_marker() {}
        }
        let _: fn(super::super::message::MessageUseReceipt) -> ! =
            message_receipt_mainnet_not_constructible_off;
        fn payload_mainnet_not_constructible_off(p: crate::MainnetSorobanAuthPayload) -> ! {
            authorization_mainnet_not_constructible_off(p.into_authorization_for_test())
        }
        let _: fn(crate::MainnetSorobanAuthPayload) -> ! = payload_mainnet_not_constructible_off;
    }

    pub(in crate::mainnet) mod typed_header {
        use super::*;
        use crate::policy_state::{MintAuthority, MintRequest, MintedRecord, PersistedWindowStore};
        use std::sync::Arc;
        use stellar_agent_core::profile::{ProtectionSetting, schema::Profile};

        macro_rules! each_authorization {
            ($check:ident, $($argument:tt)*) => {
                $check!(Authorization<crate::Testnet, Transaction>, $($argument)*);
                $check!(Authorization<crate::Testnet, SorobanIntent>, $($argument)*);
                $check!(Authorization<crate::Testnet, SignedSorobanIntent>, $($argument)*);
                $check!(Authorization<crate::Testnet, X402Submit>, $($argument)*);
                $check!(Authorization<crate::Testnet, MessageSign>, $($argument)*);
                $check!(Authorization<crate::Testnet, FeeBump<Inner>>, $($argument)*);
                $check!(Authorization<crate::Testnet, FeeBump<Outer>>, $($argument)*);
                $check!(Authorization<crate::Testnet, FeeBump<Submit>>, $($argument)*);
                $check!(Authorization<crate::Mainnet, Transaction>, $($argument)*);
                $check!(Authorization<crate::Mainnet, SorobanIntent>, $($argument)*);
                $check!(Authorization<crate::Mainnet, SignedSorobanIntent>, $($argument)*);
                $check!(Authorization<crate::Mainnet, X402Submit>, $($argument)*);
                $check!(Authorization<crate::Mainnet, MessageSign>, $($argument)*);
                $check!(Authorization<crate::Mainnet, FeeBump<Inner>>, $($argument)*);
                $check!(Authorization<crate::Mainnet, FeeBump<Outer>>, $($argument)*);
                $check!(Authorization<crate::Mainnet, FeeBump<Submit>>, $($argument)*);
            };
        }

        macro_rules! lacks_use {
            ($target:ty, $bound:path) => {{
                trait Ambiguous<T> {
                    fn check() {}
                }
                impl<T: ?Sized> Ambiguous<()> for T {}
                struct Present;
                impl<T: ?Sized + $bound> Ambiguous<Present> for T {}
                let _ = <$target as Ambiguous<_>>::check;
            }};
        }

        #[test]
        fn authorization_generic_types_are_sealed() {
            macro_rules! name {
                ($target:ty,) => {
                    let _: Option<&$target> = None;
                };
            }
            each_authorization!(name,);
        }

        #[test]
        fn authorization_no_default() {
            each_authorization!(lacks_use, Default);
        }

        #[test]
        fn authorization_no_clone_copy() {
            each_authorization!(lacks_use, Clone);
            each_authorization!(lacks_use, Copy);
        }

        #[test]
        fn authorization_no_serde() {
            each_authorization!(lacks_use, serde::Serialize);
            each_authorization!(lacks_use, serde::de::DeserializeOwned);
        }

        #[test]
        fn authorization_no_raw_conversion() {
            macro_rules! source {
                ($source:ty) => {
                    each_authorization!(lacks_use, From<$source>);
                    each_authorization!(lacks_use, TryFrom<$source>);
                };
            }
            source!(Profile);
            source!(crate::NetworkContext);
            source!(CheckedWriteContext<crate::Testnet>);
            source!(CheckedWriteContext<crate::Mainnet>);
            source!(MintedRecord);
            source!(WindowReservation);
            source!(ConsumeExpect);
            source!(stellar_agent_core::approval::store::PendingApproval);
            source!(stellar_agent_core::approval::store::PaymentRecoveryContext<'static>);
        }

        #[test]
        fn authorization_no_cross_chain_conversion() {
            macro_rules! target {
                ($source:ty, $target:ty) => {
                    lacks_use!(Authorization<crate::Mainnet, $target>, From<Authorization<crate::Testnet, $source>>);
                    lacks_use!(Authorization<crate::Mainnet, $target>, TryFrom<Authorization<crate::Testnet, $source>>);
                    lacks_use!(Authorization<crate::Testnet, $source>, From<Authorization<crate::Mainnet, $target>>);
                    lacks_use!(Authorization<crate::Testnet, $source>, TryFrom<Authorization<crate::Mainnet, $target>>);
                };
            }
            macro_rules! pair {
                ($use:ty) => {
                    target!($use, Transaction);
                    target!($use, SorobanIntent);
                    target!($use, SignedSorobanIntent);
                    target!($use, X402Submit);
                    target!($use, MessageSign);
                    target!($use, FeeBump<Inner>);
                    target!($use, FeeBump<Outer>);
                    target!($use, FeeBump<Submit>);
                };
            }
            pair!(Transaction);
            pair!(SorobanIntent);
            pair!(SignedSorobanIntent);
            pair!(X402Submit);
            pair!(MessageSign);
            pair!(FeeBump<Inner>);
            pair!(FeeBump<Outer>);
            pair!(FeeBump<Submit>);
        }

        #[test]
        fn authorization_mainnet_aliases_are_specializations() {
            macro_rules! alias {
                ($old:ty, $use:ty) => {{
                    fn forward(value: $old) -> Authorization<crate::Mainnet, $use> {
                        value
                    }
                    fn reverse(value: Authorization<crate::Mainnet, $use>) -> $old {
                        value
                    }
                    let _ = (forward, reverse);
                }};
            }
            alias!(MainnetTxSignAuthorization, Transaction);
            alias!(MainnetSorobanIntentAuthorization, SorobanIntent);
            alias!(MainnetSignedSorobanIntent, SignedSorobanIntent);
            alias!(MainnetSubmitAuthorization, X402Submit);
            alias!(MainnetMessageSignAuthorization, MessageSign);
            alias!(MainnetFeeBumpAuthorization<Inner>, FeeBump<Inner>);
            alias!(MainnetFeeBumpAuthorization<Outer>, FeeBump<Outer>);
            alias!(MainnetFeeBumpAuthorization<Submit>, FeeBump<Submit>);
        }

        #[test]
        fn authorization_uses_are_not_interchangeable() {
            macro_rules! pairs {
                ($chain:ty; $left:ty; $($right:ty),+) => { $( {
                    trait Ambiguous<T> { fn check() {} }
                    impl<T: ?Sized> Ambiguous<()> for T {}
                    struct Present;
                    impl Ambiguous<Present> for Authorization<$chain, $left> {}
                    let _ = <Authorization<$chain, $right> as Ambiguous<_>>::check;
                    lacks_use!(Authorization<$chain, $left>, From<Authorization<$chain, $right>>);
                    lacks_use!(Authorization<$chain, $right>, From<Authorization<$chain, $left>>);
                    lacks_use!(Authorization<$chain, $left>, TryFrom<Authorization<$chain, $right>>);
                    lacks_use!(Authorization<$chain, $right>, TryFrom<Authorization<$chain, $left>>);
                } )+ };
            }
            macro_rules! chain {
                ($chain:ty) => {
                    pairs!($chain; Transaction; SorobanIntent, SignedSorobanIntent, X402Submit, MessageSign, FeeBump<Inner>, FeeBump<Outer>, FeeBump<Submit>);
                    pairs!($chain; SorobanIntent; SignedSorobanIntent, X402Submit, MessageSign, FeeBump<Inner>, FeeBump<Outer>, FeeBump<Submit>);
                    pairs!($chain; SignedSorobanIntent; X402Submit, MessageSign, FeeBump<Inner>, FeeBump<Outer>, FeeBump<Submit>);
                    pairs!($chain; X402Submit; MessageSign, FeeBump<Inner>, FeeBump<Outer>, FeeBump<Submit>);
                    pairs!($chain; MessageSign; FeeBump<Inner>, FeeBump<Outer>, FeeBump<Submit>);
                    pairs!($chain; FeeBump<Inner>; FeeBump<Outer>, FeeBump<Submit>);
                    pairs!($chain; FeeBump<Outer>; FeeBump<Submit>);
                };
            }
            chain!(crate::Testnet);
            chain!(crate::Mainnet);
        }

        fn soroban_payload(request: &MintRequest) -> SorobanIntentInner {
            SorobanIntentInner {
                entries: request.holds.clone(),
                facts: request.bindings,
                authorization_ttl_ms: request.authorization_ttl_ms,
                binding: request.binding.clone(),
                nonce: -73,
                signature_expiration_ledger: 79,
            }
        }

        pub(super) fn observe_without_effects(
            profile: &Profile,
            store: &PersistedWindowStore,
            observe: impl FnOnce(),
        ) {
            use std::sync::atomic::{AtomicUsize, Ordering};
            let audit_path = &profile.audit_log_path;
            let audit_bytes = std::fs::read(audit_path).unwrap();
            std::fs::write(store.path(), b"unchanged observation image").unwrap();
            let reads = Arc::new(AtomicUsize::new(0));
            let key = &profile.audit_log_hash_chain_key_id;
            let _keys = stellar_agent_test_support::keyring_mock::count_entry_constructions(
                &key.service,
                &key.account,
                Arc::clone(&reads),
            );
            let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
            let _clock = crate::clock::set_clock_error_for_test();
            let clock_reads = crate::clock::test_reads::count();
            #[cfg(feature = "test-hooks")]
            let clients = crate::client::constructions_on_this_thread();
            observe();
            assert_eq!(
                std::fs::read(store.path()).unwrap(),
                b"unchanged observation image"
            );
            assert_eq!(std::fs::read(audit_path).unwrap(), audit_bytes);
            assert_eq!(reads.load(Ordering::SeqCst), 0);
            assert!(mutations.mutations().is_empty());
            assert_eq!(crate::clock::test_reads::count(), clock_reads);
            #[cfg(feature = "test-hooks")]
            assert_eq!(crate::client::constructions_on_this_thread(), clients);
        }

        fn observe(field: &str) {
            macro_rules! check {
                ($use:ty, $payload:expr, $name:literal) => {
                    inputs(|context, store, request, minted, audit, present| {
                        if (field == "endpoint_absent" && present)
                            || (field == "endpoint_present" && !present)
                        {
                            return;
                        }
                        let mut header =
                            assemble(context, store, request, minted, audit, present).unwrap();
                        let role = if present {
                            SignerRole::AgentSigner
                        } else {
                            SignerRole::Sep10Ephemeral
                        };
                        header.signer.role = role;
                        let payload: fn(&MintRequest) -> <$use as AuthorizationUse>::Payload =
                            $payload;
                        let auth = Authorization::<crate::Testnet, $use> {
                            header,
                            payload: payload(request),
                        };
                        observe_without_effects(context.profile(), store, || match field {
                            "id" => assert_eq!(auth.id(), AuthorizationId::from_bytes([51; 32])),
                            "expiry" => assert_eq!(auth.expires_at_ms(), 553),
                            "key" => assert_eq!(auth.signer_public_key(), [62; 32]),
                            "role" => assert_eq!(auth.signer_role(), role),
                            "endpoint" | "endpoint_absent" | "endpoint_present" => assert_eq!(
                                auth.endpoint(),
                                present.then_some(("endpoint-secret", 61))
                            ),
                            "debug" => assert_eq!(
                                format!("{auth:?}"),
                                concat!(
                                    $name,
                                    " { domain: Soroban, id: AuthorizationId(33333333…), .. }"
                                )
                            ),
                            _ => panic!("unknown observation"),
                        });
                    });
                };
            }
            check!(
                Transaction,
                |r| TxSignInner {
                    entries: r.holds.clone(),
                    binding: r.binding.clone(),
                    _restriction: None
                },
                "TestnetTxSignAuthorization"
            );
            check!(
                SorobanIntent,
                soroban_payload,
                "TestnetSorobanIntentAuthorization"
            );
            check!(
                X402Submit,
                |r| SubmitInner {
                    binding: r.binding.clone(),
                    intent_record: AuthorizationId::from_bytes([81; 32])
                },
                "TestnetSubmitAuthorization"
            );
            check!(
                MessageSign,
                |r| MessageSignInner {
                    binding: r.binding.clone()
                },
                "TestnetMessageSignAuthorization"
            );
            check!(
                FeeBump<Inner>,
                |r| FeeBumpInner {
                    binding: r.binding.clone(),
                    role: PhantomData
                },
                "TestnetFeeBumpAuthorization"
            );
            check!(
                FeeBump<Outer>,
                |r| FeeBumpInner {
                    binding: r.binding.clone(),
                    role: PhantomData
                },
                "TestnetFeeBumpAuthorization"
            );
            check!(
                FeeBump<Submit>,
                |r| FeeBumpInner {
                    binding: r.binding.clone(),
                    role: PhantomData
                },
                "TestnetFeeBumpAuthorization"
            );
        }

        fn observe_signed() {
            inputs(|context, store, request, minted, audit, present| {
                let auth = Authorization::<crate::Testnet, SorobanIntent> {
                    header: assemble(context, store, request, minted, audit, present).unwrap(),
                    payload: soroban_payload(request),
                }
                .into_signed();
                observe_without_effects(context.profile(), store, || {
                    assert_eq!(auth.id(), AuthorizationId::from_bytes([51; 32]));
                    assert_eq!(
                        format!("{auth:?}"),
                        "TestnetSignedSorobanIntent { domain: Soroban, id: AuthorizationId(33333333…), .. }"
                    );
                });
            });
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn authorization_testnet_accessors_share_header() {
            for field in ["id", "expiry", "key", "role", "endpoint"] {
                observe(field);
            }
            observe_signed();
            authorization_transaction_private_observations_body();
            authorization_issue_time_body();
            authorization_soroban_entries_body();
        }

        macro_rules! observation_test {
            ($name:ident, $field:literal) => {
                #[test]
                #[serial_test::serial(mainnet_clock)]
                #[serial_test::serial]
                fn $name() {
                    observe($field);
                }
            };
        }
        observation_test!(authorization_endpoint_absent, "endpoint_absent");
        observation_test!(authorization_endpoint_present, "endpoint_present");
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn authorization_debug_retains_redaction() {
            observe("debug");
            observe_signed();
        }

        #[test]
        #[serial_test::serial]
        fn authorization_use_transition_moves_once() {
            transition("all");
        }

        #[test]
        #[serial_test::serial]
        fn authorization_transition_header() {
            transition("header");
        }

        #[test]
        #[serial_test::serial]
        fn authorization_transition_payload() {
            transition("payload");
        }

        fn transition(part: &str) {
            inputs(|c, s, r, m, a, p| transition_for_chain(part, c, s, r, m, a, p));
        }

        #[allow(clippy::too_many_arguments, reason = "test fixture facts")]
        pub(super) fn transition_for_chain<C: CheckedChain>(
            part: &str,
            context: &CheckedWriteContext<C>,
            store: &PersistedWindowStore,
            request: &MintRequest,
            minted: MintedRecord,
            audit: AuditReadiness,
            present: bool,
        ) {
            let writer = Arc::downgrade(audit.writer());
            let count = writer.strong_count();
            let header = assemble(context, store, request, minted, audit, present).unwrap();
            let auth = Authorization::<C, SorobanIntent> {
                header,
                payload: soroban_payload(request),
            };
            assert_eq!(auth.entries(), request.holds);
            let signed = auth.into_signed();
            if part != "payload" {
                assert_eq!(signed.id(), AuthorizationId::from_bytes([51; 32]));
                assert_eq!(signed.header.chain, C::CHAIN);
                assert_eq!(signed.header.expires_at_ms, 553);
            }
            if part != "header" {
                assert_eq!(signed.payload.nonce, -73);
                assert_eq!(signed.payload.signature_expiration_ledger, 79);
                assert_eq!(signed.payload.entries, request.holds);
                assert_eq!(signed.payload.facts, request.bindings);
                assert_eq!(
                    signed.payload.authorization_ttl_ms,
                    request.authorization_ttl_ms
                );
                assert_eq!(signed.payload.binding, request.binding);
            }
            assert_eq!(writer.strong_count(), count);
            assert_eq!(
                format!("{signed:?}"),
                if C::CHAIN.is_mainnet() {
                    "MainnetSignedSorobanIntent { domain: Soroban, id: AuthorizationId(33333333…), .. }"
                } else {
                    "TestnetSignedSorobanIntent { domain: Soroban, id: AuthorizationId(33333333…), .. }"
                }
            );
            drop(signed);
            assert_eq!(writer.strong_count(), count - 1);
        }

        #[test]
        #[serial_test::serial]
        fn authorization_transaction_private_observations() {
            authorization_transaction_private_observations_body();
        }

        fn authorization_transaction_private_observations_body() {
            inputs(|context, store, request, minted, audit, present| {
                let header = assemble(context, store, request, minted, audit, present).unwrap();
                let auth = Authorization::<crate::Testnet, Transaction> {
                    header,
                    payload: TxSignInner {
                        entries: request.holds.clone(),
                        binding: request.binding.clone(),
                        _restriction: None,
                    },
                };
                assert_eq!(auth.entries(), request.holds);
            });
        }

        #[test]
        #[serial_test::serial]
        fn authorization_issue_time() {
            authorization_issue_time_body();
        }

        fn authorization_issue_time_body() {
            inputs(|context, store, request, minted, audit, present| {
                let auth = Authorization::<crate::Testnet, Transaction> {
                    header: assemble(context, store, request, minted, audit, present).unwrap(),
                    payload: TxSignInner {
                        entries: request.holds.clone(),
                        binding: request.binding.clone(),
                        _restriction: None,
                    },
                };
                assert_eq!(auth.issued_at_ms(), 52);
            });
        }

        #[test]
        #[serial_test::serial]
        fn authorization_soroban_entries() {
            authorization_soroban_entries_body();
        }

        fn authorization_soroban_entries_body() {
            inputs(|context, store, request, minted, audit, present| {
                let auth = Authorization::<crate::Testnet, SorobanIntent> {
                    header: assemble(context, store, request, minted, audit, present).unwrap(),
                    payload: soroban_payload(request),
                };
                assert_eq!(auth.entries(), request.holds);
            });
        }

        pub(in crate::mainnet) fn inputs(
            test: impl FnMut(
                &CheckedWriteContext<crate::Testnet>,
                &PersistedWindowStore,
                &MintRequest,
                MintedRecord,
                AuditReadiness,
                bool,
            ),
        ) {
            inputs_for_chain(
                false,
                |profile, name, dir| {
                    crate::NetworkContext::testnet_write(
                        profile,
                        name,
                        dir,
                        crate::MainnetEndpointFlags::default(),
                    )
                    .unwrap()
                },
                test,
            );
        }

        pub(super) fn inputs_for_chain<C: CheckedChain>(
            mainnet: bool,
            checked: impl Fn(
                &Profile,
                &stellar_agent_core::profile::name::ResolvedProfileName,
                &std::path::Path,
            ) -> CheckedWriteContext<C>,
            mut test: impl FnMut(
                &CheckedWriteContext<C>,
                &PersistedWindowStore,
                &MintRequest,
                MintedRecord,
                AuditReadiness,
                bool,
            ),
        ) {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            stellar_agent_test_support::keyring_mock::install().unwrap();
            for present in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                static NEXT: std::sync::atomic::AtomicUsize =
                    std::sync::atomic::AtomicUsize::new(0);
                let name = &format!(
                    "header-{}",
                    NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                );
                let mut profile = if mainnet {
                    Profile::builder_mainnet_named(
                        name,
                        "https://rpc.example.invalid",
                        "s",
                        "a",
                        "n",
                        "a",
                    )
                    .build()
                } else {
                    Profile::builder_testnet_named(name, "s", "a", "n", "a")
                        .protections(ProtectionSetting::MainnetEquivalent)
                        .build()
                };
                profile.audit_log_path = dir.path().join("audit.jsonl");
                stellar_agent_core::profile::loader::save_to_dir(name, &profile, dir.path())
                    .unwrap();
                let context = checked(
                    &profile,
                    &stellar_agent_core::profile::name::ResolvedProfileName::from_flag(name),
                    dir.path(),
                );
                let key = &profile.audit_log_hash_chain_key_id;
                crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
                let audit =
                    super::super::super::audit_readiness::audit_readiness(&profile, name).unwrap();
                let store = PersistedWindowStore::at_path(dir.path().join("window"));
                let authority = if present {
                    MintAuthority::Policy(crate::policy_state::PolicyAuthorityBinding {
                        policy_digest: [31; 32],
                        policy_sequence: 32,
                        rule_index: 33,
                        evaluated_at_ms: 34,
                        governing_until_ms: 35_000,
                        scope: stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
                    })
                } else {
                    MintAuthority::Approval {
                        nonce: "approval-secret".into(),
                        expires_at_ms: 36_000,
                    }
                };
                let request = MintRequest {
                    pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                    chain: C::CHAIN,
                    binding: crate::policy_state::DomainBinding::Soroban {
                        intent_digest: [41; 32],
                    },
                    consumer: MainnetConsumer::X402Authenticated,
                    policy_sequence: 42,
                    policy_digest: [43; 32],
                    authority,
                    operation: present.then_some(crate::policy_state::OperationLink {
                        operation_id: crate::policy_state::OperationId::from_bytes([44; 16]),
                        attempt_index: 45,
                    }),
                    intent_digest: present.then_some([46; 32]),
                    predecessor: present.then_some(AuthorizationId::from_bytes([47; 32])),
                    approval_operation: None,
                    chain_deadline_ms: None,
                    restriction_end_ms: None,
                    authorization_ttl_ms: 500,
                    bindings: crate::mainnet::digest::BindingFacts {
                        endpoint: None,
                        signer: [1; 32],
                        policy: [2; 32],
                        enablement: [3; 32],
                        witness: None,
                        reservation: None,
                        authority: [4; 32],
                        audit: [5; 32],
                        restriction: None,
                    },
                    holds: if present {
                        use stellar_agent_core::policy::v1::criteria::state_store::{
                            StateKey, WindowEntry, WindowLimit,
                        };
                        vec![WindowEntry::new(
                            StateKey::new(name, 1, "native", 86_400),
                            52,
                            83,
                            WindowLimit::Amount {
                                asset: "native".to_owned(),
                                window: "1d".to_owned(),
                                max_stroops: 1_000,
                            },
                        )]
                    } else {
                        vec![]
                    },
                    parent: None,
                    floor: None,
                    native_reservation: None,
                };
                let minted = MintedRecord {
                    id: AuthorizationId::from_bytes([51; 32]),
                    issued_at_ms: 52,
                    expires_at_ms: 553,
                    bindings_digest: [54; 32],
                    reservation: present.then(|| {
                        WindowReservation::for_crate_tests(
                            AuthorizationId::from_bytes([51; 32]),
                            name,
                        )
                    }),
                };
                test(&context, &store, &request, minted, audit, present);
            }
        }

        pub(in crate::mainnet) fn assemble<C: CheckedChain>(
            context: &CheckedWriteContext<C>,
            store: &PersistedWindowStore,
            request: &MintRequest,
            minted: MintedRecord,
            audit: AuditReadiness,
            present: bool,
        ) -> Result<Header<C>, MainnetAuthorizationError> {
            Header::assemble(
                context,
                store,
                request,
                minted,
                present.then(|| EndpointBinding {
                    authority: "endpoint-secret".into(),
                    client_id: 61,
                }),
                SignerBinding {
                    public_key: [62; 32],
                    role: SignerRole::Sep10Ephemeral,
                },
                [63; 32],
                present.then_some([64; 32]),
                audit,
            )
        }

        struct Carrier<C: CheckedChain>(Header<C>);
        impl<C: CheckedChain> std::fmt::Debug for Carrier<C> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.debug(f, "Header")
            }
        }

        fn wrap_every_use<C: CheckedChain>(
            mut header: Header<C>,
            request: &MintRequest,
        ) -> Header<C> {
            macro_rules! wrap {
                ($use:ty, $payload:expr) => {
                    header = Authorization::<C, $use> {
                        header,
                        payload: $payload,
                    }
                    .header;
                };
            }
            wrap!(
                Transaction,
                TxSignInner {
                    entries: request.holds.clone(),
                    binding: request.binding.clone(),
                    _restriction: None
                }
            );
            header = Authorization::<C, SorobanIntent> {
                header,
                payload: soroban_payload(request),
            }
            .into_signed()
            .header;
            wrap!(SignedSorobanIntent, soroban_payload(request));
            wrap!(
                X402Submit,
                SubmitInner {
                    binding: request.binding.clone(),
                    intent_record: AuthorizationId::from_bytes([81; 32])
                }
            );
            wrap!(
                MessageSign,
                MessageSignInner {
                    binding: request.binding.clone()
                }
            );
            wrap!(
                FeeBump<Inner>,
                FeeBumpInner {
                    binding: request.binding.clone(),
                    role: PhantomData
                }
            );
            wrap!(
                FeeBump<Outer>,
                FeeBumpInner {
                    binding: request.binding.clone(),
                    role: PhantomData
                }
            );
            wrap!(
                FeeBump<Submit>,
                FeeBumpInner {
                    binding: request.binding.clone(),
                    role: PhantomData
                }
            );
            header
        }

        fn use_bindings() -> Vec<DomainBinding> {
            vec![
                DomainBinding::Transaction {
                    unsigned_envelope_sha256: [1; 32],
                    tx_hash: [2; 32],
                    source: "source".into(),
                    sequence: 3,
                    max_time: None,
                },
                DomainBinding::Soroban {
                    intent_digest: [41; 32],
                },
                DomainBinding::X402Submit {
                    final_envelope_sha256: [1; 32],
                    root_invocation_digest: [2; 32],
                },
                DomainBinding::FeeBumpInner {
                    inner_tx_hash: [1; 32],
                    inner_source: "source".into(),
                    inner_sequence: 3,
                    fee_source: "fee".into(),
                    max_fee: 7,
                },
                DomainBinding::FeeBumpOuter {
                    inner_tx_hash: [1; 32],
                    outer_tx_hash: [2; 32],
                    inner_source: "source".into(),
                    inner_sequence: 3,
                    fee_source: "fee".into(),
                    max_fee: 7,
                },
                DomainBinding::FeeBumpSubmit {
                    inner_tx_hash: [1; 32],
                    outer_tx_hash: [2; 32],
                    inner_source: "source".into(),
                    inner_sequence: 3,
                    fee_source: "fee".into(),
                    max_fee: 7,
                    final_envelope_sha256: [3; 32],
                },
                DomainBinding::Message {
                    domain: MessageDomain {
                        home_domain: "home".into(),
                        web_auth_domain: "web".into(),
                        server_key: [1; 32],
                    },
                    content_digest: [2; 32],
                    ephemeral_public_key: [3; 32],
                },
            ]
        }

        // Each arm builds only the payload belonging to its statically sealed use.
        macro_rules! with_authorization {
            ($header:expr, $request:expr, |$auth:ident| $body:block) => {{
                let header = $header;
                let request = $request;
                let binding = request.binding.clone();
                macro_rules! run {
                    ($use:ty, $payload:expr) => {{
                        let mut $auth = Authorization::<crate::Testnet, $use> {
                            header,
                            payload: $payload,
                        };
                        $body
                    }};
                }
                match &binding {
                    DomainBinding::Transaction { .. } => run!(
                        Transaction,
                        TxSignInner {
                            entries: request.holds.clone(),
                            binding,
                            _restriction: None
                        }
                    ),
                    DomainBinding::Soroban { .. } => run!(SorobanIntent, soroban_payload(request)),
                    DomainBinding::X402Submit { .. } => run!(
                        X402Submit,
                        SubmitInner {
                            binding,
                            intent_record: request
                                .parent
                                .unwrap_or(AuthorizationId::from_bytes([81; 32]))
                        }
                    ),
                    DomainBinding::FeeBumpInner { .. } => run!(
                        FeeBump<Inner>,
                        FeeBumpInner {
                            binding,
                            role: PhantomData
                        }
                    ),
                    DomainBinding::FeeBumpOuter { .. } => run!(
                        FeeBump<Outer>,
                        FeeBumpInner {
                            binding,
                            role: PhantomData
                        }
                    ),
                    DomainBinding::FeeBumpSubmit { .. } => run!(
                        FeeBump<Submit>,
                        FeeBumpInner {
                            binding,
                            role: PhantomData
                        }
                    ),
                    DomainBinding::Message { .. } => {
                        run!(MessageSign, MessageSignInner { binding })
                    }
                }
            }};
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn testnet_header_rejects_inconsistent_stored_chain() {
            inputs(|c, s, r, m, audit, present| {
                let mut header = assemble(c, s, r, m, audit, present).unwrap();
                header.chain = Caip2::Mainnet;
                assert_eq!(
                    header.check_chain(Caip2::Mainnet),
                    Err(MainnetAuthorizationError::Refused(P::ChainMismatch))
                );
                assert_eq!(
                    header.check_chain(Caip2::Testnet),
                    Err(MainnetAuthorizationError::Refused(P::ChainMismatch))
                );
            });
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn generic_authorization_compares_every_header_fact() {
            for binding in use_bindings() {
                inputs(|c, s, r, m, audit, present| {
                    let mut r = r.clone();
                    r.binding = binding.clone();
                    let h = assemble(c, s, &r, m, audit, present).unwrap();
                    with_authorization!(h, &r, |a| {
                        observe_without_effects(c.profile(), s, || {
                            let refused = |p| Err(MainnetAuthorizationError::Refused(p));
                            assert_eq!(a.check_profile(c.profile_name()), Ok(()));
                            assert_eq!(a.check_profile("foreign"), refused(P::ProfileMismatch));
                            assert_eq!(a.check_chain(Caip2::Testnet), Ok(()));
                            assert_eq!(a.check_chain(Caip2::Mainnet), refused(P::ChainMismatch));
                            assert_eq!(a.check_consumer(r.consumer), Ok(()));
                            assert_eq!(
                                a.check_consumer(MainnetConsumer::CliPay),
                                refused(P::ConsumerMismatch)
                            );
                            let consumer = a.header.consumer;
                            a.header.consumer = MainnetConsumer::CliPay;
                            assert_eq!(
                                a.check_consumer(MainnetConsumer::CliPay),
                                if a.header.domain == AuthorizationDomain::Soroban {
                                    refused(P::ConsumerMismatch)
                                } else {
                                    Ok(())
                                }
                            );
                            for allowed in [
                                MainnetConsumer::X402Create,
                                MainnetConsumer::X402Authenticated,
                            ] {
                                a.header.consumer = allowed;
                                assert_eq!(a.check_consumer(allowed), Ok(()));
                            }
                            a.header.consumer = consumer;
                            for role in [
                                SignerRole::AgentSigner,
                                SignerRole::FeePayer,
                                SignerRole::Sep10Ephemeral,
                            ] {
                                a.header.signer.role = role;
                                let other = if role == SignerRole::AgentSigner {
                                    SignerRole::FeePayer
                                } else {
                                    SignerRole::AgentSigner
                                };
                                assert_eq!(a.check_signer(&[62; 32], role), Ok(()));
                                assert_eq!(
                                    a.check_signer(&[0; 32], other),
                                    refused(P::SignerKeyMismatch)
                                );
                                assert_eq!(
                                    a.check_signer(&[62; 32], other),
                                    refused(P::SignerRoleMismatch)
                                );
                            }
                            assert_eq!(
                                a.check_endpoint(present.then_some(("endpoint-secret", 61))),
                                Ok(())
                            );
                            assert_eq!(
                                a.check_endpoint((!present).then_some(("endpoint-secret", 61))),
                                refused(P::EndpointPresence)
                            );
                            if present {
                                assert_eq!(
                                    a.check_endpoint(Some(("wrong", 0))),
                                    refused(P::EndpointAuthority)
                                );
                                assert_eq!(
                                    a.check_endpoint(Some(("endpoint-secret", 0))),
                                    refused(P::EndpointClient)
                                );
                            }
                            assert_eq!(a.check_policy(42, &[43; 32]), Ok(()));
                            assert_eq!(a.check_policy(0, &[0; 32]), refused(P::PolicySequence));
                            assert_eq!(a.check_policy(42, &[0; 32]), refused(P::PolicyDigest));
                            assert_eq!(a.check_enablement(&[63; 32]), Ok(()));
                            assert_eq!(
                                a.check_enablement(&[0; 32]),
                                refused(P::EnablementMismatch)
                            );
                            assert_eq!(
                                a.check_approval("approval-secret"),
                                if present {
                                    refused(P::ApprovalNonce)
                                } else {
                                    Ok(())
                                }
                            );
                            assert_eq!(a.check_approval("wrong"), refused(P::ApprovalNonce));
                            let reservation =
                                a.header.reservation.as_ref().map(WindowReservation::id);
                            assert_eq!(a.check_reservation(reservation), Ok(()));
                            assert_eq!(
                                a.check_reservation(if present { None } else { Some(a.id()) }),
                                refused(P::ReservationMismatch)
                            );
                            assert_eq!(
                                a.check_witness_subject(present.then_some([64; 32])),
                                Ok(())
                            );
                            assert_eq!(
                                a.check_witness_subject((!present).then_some([64; 32])),
                                refused(P::WitnessSubject)
                            );
                            if present {
                                assert_eq!(
                                    a.check_reservation(Some(AuthorizationId::from_bytes(
                                        [99; 32]
                                    ))),
                                    refused(P::ReservationMismatch)
                                );
                                assert_eq!(
                                    a.check_witness_subject(Some([99; 32])),
                                    refused(P::WitnessSubject)
                                );
                            }
                            let path = a.header.audit.log_path_digest();
                            let segment = a.header.audit.segment();
                            let count = a.header.audit.anchored_count();
                            assert_eq!(a.check_audit(&path, count, &segment), Ok(()));
                            assert_eq!(a.check_audit(&path, count + 1, &segment), Ok(()));
                            let wrong_path = path.map(|b| b ^ 1);
                            let wrong_segment = segment.map(|b| b ^ 1);
                            assert_eq!(
                                a.check_audit(&wrong_path, 0, &wrong_segment),
                                refused(P::AuditLogPath)
                            );
                            assert_eq!(
                                a.check_audit(&path, 0, &wrong_segment),
                                refused(P::AuditSegment)
                            );
                            assert!(count > 0);
                            assert_eq!(
                                a.check_audit(&path, count + 1, &wrong_segment),
                                refused(P::AuditSegment)
                            );
                            assert_eq!(
                                a.check_audit(&path, count - 1, &segment),
                                refused(P::AuditCount)
                            );
                        });
                    });
                });
            }
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn generic_authorization_checks_each_use_and_phase() {
            for binding in use_bindings() {
                inputs(|c, s, r, m, audit, present| {
                    let mut r = r.clone();
                    r.binding = binding.clone();
                    let h = assemble(c, s, &r, m, audit, present).unwrap();
                    let refused = |p| Err(MainnetAuthorizationError::Refused(p));
                    match &binding {
                        DomainBinding::Transaction { .. } => {
                            let a = Authorization::<crate::Testnet, Transaction> {
                                header: h,
                                payload: TxSignInner {
                                    entries: vec![],
                                    binding: binding.clone(),
                                    _restriction: None,
                                },
                            };
                            assert_eq!(a.check_unsigned_envelope(&[1; 32]), Ok(()));
                            assert_eq!(
                                a.check_unsigned_envelope(&[0; 32]),
                                refused(P::UnsignedEnvelope)
                            );
                            assert_eq!(a.check_tx_hash(&[2; 32]), Ok(()));
                            assert_eq!(a.check_tx_hash(&[0; 32]), refused(P::TxHash));
                            assert_eq!(
                                a.check_source_sequence("wrong", 0),
                                refused(P::SourceAccount)
                            );
                            assert_eq!(a.check_source_sequence("source", 0), refused(P::Sequence));
                            assert_eq!(a.check_source_sequence("source", 3), Ok(()));
                        }
                        DomainBinding::Soroban { .. } => {
                            let a = Authorization::<crate::Testnet, SorobanIntent> {
                                header: h,
                                payload: soroban_payload(&r),
                            };
                            assert_eq!(a.check_intent_digest(&[41; 32]), Ok(()));
                            assert_eq!(a.check_intent_digest(&[0; 32]), refused(P::IntentDigest));
                            assert_eq!(a.check_entry(0, 0), refused(P::EntryNonce));
                            assert_eq!(a.check_entry(-73, 0), refused(P::EntryExpiration));
                            assert_eq!(a.check_entry(-73, 79), Ok(()));
                            let id = a.id();
                            let facts = RecomputedFacts {
                                content_digest: [8; 32],
                                entries_digest: [9; 32],
                                audit: AuditFacts {
                                    log_path_digest: [10; 32],
                                    segment: [11; 32],
                                    anchored_count: 12,
                                },
                            };
                            let expect = a.consume_expect(&facts);
                            let signed = a.into_signed();
                            assert_eq!(signed.id(), id);
                            assert_eq!(signed.header.check_chain(Caip2::Testnet), Ok(()));
                            assert_eq!(signed.payload.check_intent_digest(&[41; 32]), Ok(()));
                            assert_eq!(
                                signed
                                    .header
                                    .consume_expect(signed.payload.binding.clone(), &facts),
                                expect
                            );
                        }
                        DomainBinding::X402Submit { .. } => {
                            let a = Authorization::<crate::Testnet, X402Submit> {
                                header: h,
                                payload: SubmitInner {
                                    binding: binding.clone(),
                                    intent_record: AuthorizationId::from_bytes([81; 32]),
                                },
                            };
                            assert_eq!(
                                a.check_intent_record(AuthorizationId::from_bytes([81; 32])),
                                Ok(())
                            );
                            assert_eq!(
                                a.check_intent_record(AuthorizationId::from_bytes([0; 32])),
                                refused(P::IntentRecordMismatch)
                            );
                            assert_eq!(a.check_final_envelope(&[1; 32]), Ok(()));
                            assert_eq!(a.check_final_envelope(&[0; 32]), refused(P::FinalEnvelope));
                            assert_eq!(a.check_root_invocation(&[2; 32]), Ok(()));
                            assert_eq!(
                                a.check_root_invocation(&[0; 32]),
                                refused(P::RootInvocation)
                            );
                        }
                        DomainBinding::Message { domain, .. } => {
                            let a = Authorization::<crate::Testnet, MessageSign> {
                                header: h,
                                payload: MessageSignInner {
                                    binding: binding.clone(),
                                },
                            };
                            let mut wrong = MessageDomain {
                                home_domain: "wrong".into(),
                                web_auth_domain: "wrong".into(),
                                server_key: [0; 32],
                            };
                            assert_eq!(
                                a.check_message(&wrong, &[0; 32]),
                                refused(P::MessageHomeDomain)
                            );
                            wrong.home_domain = domain.home_domain.clone();
                            assert_eq!(
                                a.check_message(&wrong, &[0; 32]),
                                refused(P::MessageWebAuthDomain)
                            );
                            wrong.web_auth_domain = domain.web_auth_domain.clone();
                            assert_eq!(
                                a.check_message(&wrong, &[0; 32]),
                                refused(P::MessageServerKey)
                            );
                            wrong.server_key = domain.server_key;
                            assert_eq!(
                                a.check_message(&wrong, &[0; 32]),
                                refused(P::MessageContent)
                            );
                            assert_eq!(a.check_message(domain, &[2; 32]), Ok(()));
                            assert_eq!(
                                check_message_binding(
                                    &DomainBinding::Soroban {
                                        intent_digest: [0; 32]
                                    },
                                    domain,
                                    &[2; 32]
                                ),
                                refused(P::BindingMismatch)
                            );
                        }
                        _ => {
                            macro_rules! fee {
                                ($role:ty, $outer:expr) => {{
                                    let a = Authorization::<crate::Testnet, FeeBump<$role>> {
                                        header: h,
                                        payload: FeeBumpInner {
                                            binding: binding.clone(),
                                            role: PhantomData,
                                        },
                                    };
                                    assert_eq!(a.check_inner_tx_hash(&[1; 32]), Ok(()));
                                    assert_eq!(
                                        a.check_inner_tx_hash(&[0; 32]),
                                        refused(P::InnerTxHash)
                                    );
                                    assert_eq!(a.check_outer_tx_hash(&[2; 32]), $outer);
                                    assert_eq!(
                                        a.check_outer_tx_hash(&[0; 32]),
                                        refused(
                                            if <$role>::DOMAIN == AuthorizationDomain::FeeBumpInner
                                            {
                                                P::OuterTxHashAbsent
                                            } else {
                                                P::OuterTxHash
                                            }
                                        )
                                    );
                                    assert_eq!(a.check_fee("wrong", 0), refused(P::FeeSource));
                                    assert_eq!(a.check_fee("fee", 0), refused(P::MaxFee));
                                    assert_eq!(a.check_fee("fee", 7), Ok(()));
                                }};
                            }
                            match binding {
                                DomainBinding::FeeBumpInner { .. } => {
                                    fee!(Inner, refused(P::OuterTxHashAbsent))
                                }
                                DomainBinding::FeeBumpOuter { .. } => fee!(Outer, Ok(())),
                                DomainBinding::FeeBumpSubmit { .. } => fee!(Submit, Ok(())),
                                _ => unreachable!(),
                            }
                        }
                    }
                });
            }
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn generic_authorization_expiry_obeys_authority_and_wall_order() {
            for binding in use_bindings() {
                inputs(|c, s, r, m, audit, present| {
                    let mut r = r.clone();
                    r.binding = binding.clone();
                    let h = assemble(c, s, &r, m, audit, present).unwrap();
                    with_authorization!(h, &r, |a| {
                        let refused = |p| Err(MainnetAuthorizationError::Refused(p));
                        for now in [51, 52, 552, 553, 554] {
                            assert_eq!(
                                a.check_not_expired(now),
                                if now < 52 {
                                    refused(P::NotYetValid)
                                } else if now >= 553 {
                                    refused(P::Expired)
                                } else {
                                    Ok(())
                                }
                            );
                        }
                        a.header.expires_at_ms = a.header.authority.expires_at_ms();
                        assert_eq!(a.check_not_expired(52), Ok(()));
                        a.header.expires_at_ms += 1;
                        assert_eq!(a.check_not_expired(0), refused(P::LifetimeInvalid));
                        assert_eq!(a.check_not_expired(u64::MAX), refused(P::LifetimeInvalid));
                    });
                });
            }
        }

        fn check_field(field: &str) {
            inputs(|c, s, r, m, a, p| check_bound_field(&[field], c, s, r, m, a, p, None));
        }

        #[allow(clippy::too_many_arguments, reason = "test fixture facts")]
        pub(super) fn check_bound_field<C: CheckedChain>(
            fields: &[&str],
            context: &CheckedWriteContext<C>,
            store: &PersistedWindowStore,
            request: &MintRequest,
            minted: MintedRecord,
            audit: AuditReadiness,
            present: bool,
            anchor: Option<&crate::policy_state::SubmissionAnchor>,
        ) {
            let writer = Arc::clone(audit.writer());
            let audit_facts = (
                audit.profile().to_owned(),
                audit.fact_digest(),
                audit.verified_at_ms(),
            );
            let result = assemble(context, store, request, minted, audit, present);
            assert!(result.is_ok(), "valid checked facts must assemble");
            let mut header = result.unwrap();
            assert!(header.submission_anchor.is_none());
            header.submission_anchor = anchor.cloned();
            let carrier = Carrier(wrap_every_use(header, request));
            let h = &carrier.0;
            for field in fields {
                match *field {
                    "claim_store" => assert_eq!(h.claim.store.path(), store.path()),
                    "claim_profile" => assert_eq!(
                        serde_json::to_value(&h.claim.profile).unwrap(),
                        serde_json::to_value(context.profile()).unwrap()
                    ),
                    "profile" => assert_eq!(h.profile, context.profile_name()),
                    "chain" => assert_eq!(h.chain, C::CHAIN),
                    "marker" => {
                        let _: &C = &h.chain_marker;
                        assert_eq!(h.chain, C::CHAIN);
                    }
                    "id" => assert_eq!(h.id, AuthorizationId::from_bytes([51; 32])),
                    "domain" => assert_eq!(h.domain, AuthorizationDomain::Soroban),
                    "consumer" => assert_eq!(h.consumer, MainnetConsumer::X402Authenticated),
                    "endpoint_authority" => assert_eq!(
                        h.endpoint.as_ref().map(|e| e.authority.as_str()),
                        present.then_some("endpoint-secret")
                    ),
                    "endpoint_client" => assert_eq!(
                        h.endpoint.as_ref().map(|e| e.client_id),
                        present.then_some(61)
                    ),
                    "signer_key" => assert_eq!(h.signer.public_key, [62; 32]),
                    "signer_role" => assert_eq!(h.signer.role, SignerRole::Sep10Ephemeral),
                    "policy_sequence" => assert_eq!(h.policy.sequence, 42),
                    "policy_digest" => assert_eq!(h.policy.digest, [43; 32]),
                    "enablement" => assert_eq!(h.enablement_nonce_digest, [63; 32]),
                    "authority" => assert_eq!(h.authority.mint_authority(), request.authority),
                    "authority_end" => assert_eq!(
                        h.authority.expires_at_ms(),
                        if present { 35_000 } else { 36_000 }
                    ),
                    "approval_nonce" if !present => {
                        let AuthorityBinding::Approval(a) = &h.authority else {
                            panic!("lost approval authority")
                        };
                        assert_eq!(a.nonce, "approval-secret");
                    }
                    "approval_expiry" if !present => {
                        let AuthorityBinding::Approval(a) = &h.authority else {
                            panic!("lost approval authority")
                        };
                        assert_eq!(a.expires_at_ms, 36_000);
                    }
                    "policy_authority" if present => {
                        let AuthorityBinding::Policy(a) = &h.authority else {
                            panic!("lost policy authority")
                        };
                        let MintAuthority::Policy(expected) = &request.authority else {
                            unreachable!()
                        };
                        assert_eq!(a, expected);
                    }
                    "approval_end" if !present => assert_eq!(h.authority.expires_at_ms(), 36_000),
                    "policy_end" if present => assert_eq!(h.authority.expires_at_ms(), 35_000),
                    "roundtrip_nonce" if !present => {
                        let MintAuthority::Approval { nonce, .. } = h.authority.mint_authority()
                        else {
                            panic!("lost approval")
                        };
                        assert_eq!(nonce, "approval-secret");
                    }
                    "roundtrip_expiry" if !present => {
                        let MintAuthority::Approval { expires_at_ms, .. } =
                            h.authority.mint_authority()
                        else {
                            panic!("lost approval")
                        };
                        assert_eq!(expires_at_ms, 36_000);
                    }
                    "roundtrip_policy" if present => {
                        assert_eq!(h.authority.mint_authority(), request.authority)
                    }
                    "roundtrip_nonce" | "roundtrip_expiry" | "roundtrip_policy" => {}
                    "approval_nonce" | "approval_expiry" | "policy_authority" | "approval_end"
                    | "policy_end" => {}
                    "reservation" => {
                        assert_eq!(
                            h.reservation.as_ref().map(WindowReservation::id),
                            present.then_some(h.id)
                        );
                        assert_eq!(
                            h.reservation.as_ref().map(WindowReservation::profile),
                            present.then_some(context.profile_name())
                        );
                    }
                    "witness" => assert_eq!(h.witness_subject, present.then_some([64; 32])),
                    "anchor" => assert_eq!(h.submission_anchor.as_ref(), anchor),
                    "audit" => {
                        assert!(Arc::ptr_eq(h.audit.writer(), &writer));
                        assert_eq!(
                            (
                                h.audit.profile().to_owned(),
                                h.audit.fact_digest(),
                                h.audit.verified_at_ms()
                            ),
                            audit_facts
                        );
                    }
                    "issued" => assert_eq!(h.issued_at_ms, 52),
                    "expires" => assert_eq!(h.expires_at_ms, 553),
                    "bindings" => assert_eq!(h.bindings_digest, [54; 32]),
                    "operation" => assert_eq!(h.operation, request.operation),
                    "intent" => assert_eq!(h.intent_digest, request.intent_digest),
                    "predecessor" => assert_eq!(h.predecessor, request.predecessor),
                    "debug" => assert_eq!(
                        format!("{carrier:?}"),
                        "Header { domain: Soroban, id: AuthorizationId(33333333…), .. }"
                    ),
                    "debug_name" => assert!(format!("{carrier:?}").starts_with("Header { ")),
                    "debug_domain" => assert!(format!("{carrier:?}").contains("domain: Soroban")),
                    "debug_id" => {
                        assert!(format!("{carrier:?}").contains("id: AuthorizationId(33333333…)"))
                    }
                    "debug_end" => assert!(format!("{carrier:?}").ends_with(", .. }")),
                    other => panic!("unknown field: {other}"),
                }
            }
        }

        #[test]
        #[serial_test::serial]
        fn authorization_header_debug_retains_redaction() {
            check_field("debug");
        }

        #[test]
        fn authorization_header_types_are_sealed() {
            fn types(_: Option<Header<crate::Testnet>>, _: Option<Header<crate::Mainnet>>) {}
            types(None, None);
            macro_rules! lacks {
                ($bound:path) => {{
                    trait Ambiguous<T> {
                        fn check() {}
                    }
                    impl<T: ?Sized> Ambiguous<()> for T {}
                    struct Present;
                    impl<T: ?Sized + $bound> Ambiguous<Present> for T {}
                    let _ = <Header<crate::Testnet> as Ambiguous<_>>::check;
                    let _ = <Header<crate::Mainnet> as Ambiguous<_>>::check;
                }};
            }
            lacks!(Default);
            lacks!(Clone);
            lacks!(Copy);
            lacks!(serde::Serialize);
            lacks!(serde::de::DeserializeOwned);
            macro_rules! no_conversion {
                ($source:ty) => {
                    lacks!(From<$source>);
                    lacks!(TryFrom<$source>);
                };
            }
            no_conversion!(Profile);
            no_conversion!(crate::NetworkContext);
            no_conversion!(CheckedWriteContext<crate::Testnet>);
            no_conversion!(CheckedWriteContext<crate::Mainnet>);
            no_conversion!(MintedRecord);
            no_conversion!(WindowReservation);
            no_conversion!(ConsumeExpect);
            no_conversion!(stellar_agent_core::approval::store::PendingApproval);
            no_conversion!(stellar_agent_core::approval::store::PaymentRecoveryContext<'static>);
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            struct Present;
            impl<T: From<Header<crate::Testnet>>> Ambiguous<Present> for T {}
            let _ = <Header<crate::Mainnet> as Ambiguous<_>>::check;
            trait AmbiguousTry<T> {
                fn check() {}
            }
            impl<T: ?Sized> AmbiguousTry<()> for T {}
            impl<T: TryFrom<Header<crate::Testnet>>> AmbiguousTry<Present> for T {}
            let _ = <Header<crate::Mainnet> as AmbiguousTry<_>>::check;
        }

        pub(super) const BOUND_FIELDS: &[&str] = &[
            "approval_nonce",
            "approval_expiry",
            "policy_authority",
            "approval_end",
            "policy_end",
            "roundtrip_nonce",
            "roundtrip_expiry",
            "roundtrip_policy",
            "debug_name",
            "debug_domain",
            "debug_id",
            "debug_end",
            "claim_store",
            "claim_profile",
            "profile",
            "chain",
            "marker",
            "id",
            "domain",
            "consumer",
            "endpoint_authority",
            "endpoint_client",
            "signer_key",
            "signer_role",
            "policy_sequence",
            "policy_digest",
            "enablement",
            "authority",
            "authority_end",
            "reservation",
            "witness",
            "anchor",
            "audit",
            "issued",
            "expires",
            "bindings",
            "operation",
            "intent",
            "predecessor",
            "debug",
        ];

        #[test]
        #[serial_test::serial]
        fn authorization_header_preserves_bound_facts() {
            inputs(|c, s, r, m, a, p| check_bound_field(BOUND_FIELDS, c, s, r, m, a, p, None));
        }

        #[test]
        #[serial_test::serial]
        fn authorization_header_requires_matching_chain() {
            inputs(|context, store, request, minted, audit, present| {
                let mut wrong = request.clone();
                wrong.chain = Caip2::Mainnet;
                assert!(matches!(
                    assemble(context, store, &wrong, minted, audit, present),
                    Err(MainnetAuthorizationError::Refused(P::ChainMismatch))
                ));
            });
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn authorization_header_transfer_has_no_effects() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use stellar_agent_core::mainnet::toolset_grant::{
                ToolsetGrantEvidence, ToolsetGrantFacts,
            };
            struct Evidence(
                Arc<AtomicUsize>,
                stellar_agent_core::profile::ProtectionRequirements,
            );
            impl Drop for Evidence {
                fn drop(&mut self) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }
            impl ToolsetGrantEvidence for Evidence {
                fn facts(&self) -> ToolsetGrantFacts<'_> {
                    panic!("a Header move must not inspect restriction facts")
                }
                fn requirements(&self) -> stellar_agent_core::profile::ProtectionRequirements {
                    self.1
                }
            }
            inputs(|context, store, request, minted, audit, present| {
                let drops = Arc::new(AtomicUsize::new(0));
                let restriction =
                    crate::mainnet::restriction::ToolsetRestriction::new(Box::new(Evidence(
                        Arc::clone(&drops),
                        context.profile().protection_requirements(),
                    )));
                let writer = Arc::downgrade(audit.writer());
                let count = Arc::strong_count(audit.writer());
                let log_path = context.profile().audit_log_path.clone();
                let audit_bytes = std::fs::read(&log_path).unwrap();
                std::fs::write(store.path(), b"unchanged window image").unwrap();
                let reads = Arc::new(AtomicUsize::new(0));
                let key = &context.profile().audit_log_hash_chain_key_id;
                let _keys = stellar_agent_test_support::keyring_mock::count_entry_constructions(
                    &key.service,
                    &key.account,
                    Arc::clone(&reads),
                );
                let mutations =
                    stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
                let _clock = crate::clock::set_clock_error_for_test();
                let clock_reads = crate::clock::test_reads::count();
                #[cfg(feature = "test-hooks")]
                let clients = crate::client::constructions_on_this_thread();
                let carrier = Authorization::<crate::Testnet, Transaction> {
                    header: assemble(context, store, request, minted, audit, present).unwrap(),
                    payload: TxSignInner {
                        entries: request.holds.clone(),
                        binding: request.binding.clone(),
                        _restriction: Some(restriction),
                    },
                };
                assert_eq!(writer.strong_count(), count);
                let moved = Box::new(carrier);
                assert_eq!(writer.strong_count(), count);
                assert_eq!(drops.load(Ordering::SeqCst), 0);
                assert!(!format!("{moved:?}").contains("approval-secret"));
                drop(moved);
                assert_eq!(drops.load(Ordering::SeqCst), 1);
                assert_eq!(writer.strong_count(), count - 1);
                assert_eq!(
                    std::fs::read(store.path()).unwrap(),
                    b"unchanged window image"
                );
                assert_eq!(std::fs::read(&log_path).unwrap(), audit_bytes);
                assert_eq!(reads.load(Ordering::SeqCst), 0);
                assert!(mutations.mutations().is_empty());
                assert_eq!(crate::clock::test_reads::count(), clock_reads);
                #[cfg(feature = "test-hooks")]
                assert_eq!(crate::client::constructions_on_this_thread(), clients);
            });
        }
    }

    #[test]
    fn each_fee_bump_role_names_its_domain() {
        assert_eq!(Inner::DOMAIN, AuthorizationDomain::FeeBumpInner);
        assert_eq!(Outer::DOMAIN, AuthorizationDomain::FeeBumpOuter);
        assert_eq!(Submit::DOMAIN, AuthorizationDomain::FeeBumpSubmit);
    }

    #[cfg(feature = "mainnet-write")]
    mod mainnet {
        use std::sync::{Arc, Mutex};

        use serial_test::serial;
        use stellar_agent_core::audit_log::AuditWriter;
        use stellar_agent_core::audit_log::writer::VerifiedTipFacts;
        use stellar_agent_core::policy::pin::{self, Pin, PinScope};
        use stellar_agent_core::policy::state_lock::WindowStoreLock;
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_core::profile::schema::Profile;
        use stellar_agent_test_support::keyring_mock;
        use tempfile::TempDir;

        use super::super::*;
        use crate::clock::set_now_ms_for_test;
        use crate::mainnet::MainnetPrecondition as P;
        use crate::mainnet::digest::entries_digest;
        use crate::policy_state::{ConsumptionBinding, MintRequest, PersistedWindowStore};

        use super::typed_header::{
            BOUND_FIELDS, check_bound_field, inputs_for_chain, transition_for_chain,
        };
        use crate::policy_state::MintedRecord;

        fn mainnet_inputs(
            test: impl FnMut(
                &CheckedWriteContext<crate::Mainnet>,
                &PersistedWindowStore,
                &MintRequest,
                MintedRecord,
                AuditReadiness,
                bool,
            ),
        ) {
            inputs_for_chain(
                true,
                |profile, name, dir| {
                    crate::NetworkContext::mainnet_write(
                        profile,
                        name,
                        dir,
                        crate::MainnetEndpointFlags::default(),
                    )
                    .unwrap()
                },
                test,
            );
        }

        fn submission_anchor(chain: Caip2) -> crate::policy_state::SubmissionAnchor {
            let witness = crate::cross_check::CrossCheckWitness::for_crate_tests(
                "https://oracle.example.invalid",
                97,
                [98; 32],
                vec![],
            )
            .bound_for_crate_tests([99; 32]);
            crate::policy_state::SubmissionAnchor::from_witness(
                crate::policy_state::ChainScope::for_chain(chain),
                &witness,
                [99; 32],
                52,
            )
            .unwrap()
        }

        fn mainnet_bound_field(field: &str) {
            mainnet_inputs(|c, s, r, m, a, present| {
                let anchor = present.then(|| submission_anchor(c.chain()));
                check_bound_field(&[field], c, s, r, m, a, present, anchor.as_ref());
            });
        }

        #[test]
        #[serial_test::serial]
        fn authorization_header_preserves_bound_facts() {
            mainnet_inputs(|c, s, r, m, a, present| {
                let anchor = present.then(|| submission_anchor(c.chain()));
                check_bound_field(BOUND_FIELDS, c, s, r, m, a, present, anchor.as_ref());
            });
        }

        #[test]
        #[serial_test::serial]
        fn authorization_header_anchor() {
            mainnet_bound_field("anchor");
        }

        #[test]
        #[serial_test::serial]
        fn authorization_testnet_header_anchor_present() {
            super::typed_header::inputs(|c, s, r, m, a, present| {
                let anchor = present.then(|| submission_anchor(c.chain()));
                check_bound_field(&["anchor"], c, s, r, m, a, present, anchor.as_ref());
            });
        }

        macro_rules! mainnet_transition_test {
            ($name:ident, $part:literal) => {
                #[test]
                #[serial_test::serial]
                fn $name() {
                    mainnet_inputs(|c, s, r, m, a, p| {
                        transition_for_chain($part, c, s, r, m, a, p)
                    });
                }
            };
        }
        mainnet_transition_test!(authorization_use_transition_moves_once, "all");
        mainnet_transition_test!(authorization_transition_header, "header");
        mainnet_transition_test!(authorization_transition_payload, "payload");

        const ID: [u8; 32] = [0xab; 32];
        const SOURCE: &str = "GAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPSABGM";
        const FEE_SOURCE: &str = "GAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPSABGN";

        fn refused(result: Result<(), MainnetAuthorizationError>) -> P {
            match result {
                Err(MainnetAuthorizationError::Refused(precondition)) => precondition,
                other => panic!("expected a refusal, got {other:?}"),
            }
        }

        struct Fixture {
            _dir: TempDir,
            writer: crate::submission_record::AuditWriterHandle,
        }

        impl Fixture {
            fn new() -> Self {
                let dir = TempDir::new().unwrap();
                let writer = Arc::new(Mutex::new(
                    AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
                ));
                Self { _dir: dir, writer }
            }

            fn header(
                &self,
                domain: AuthorizationDomain,
                endpoint: bool,
            ) -> Header<crate::Mainnet> {
                let id = AuthorizationId::from_bytes(ID);
                Header {
                    chain_marker: crate::mainnet::fixtures::mainnet_marker(),
                    operation: None,
                    intent_digest: None,
                    predecessor: None,
                    claim: ClaimTarget {
                        store: crate::policy_state::PersistedWindowStore::at_path(
                            self._dir.path().join("state.window"),
                        ),
                        profile:
                            stellar_agent_core::profile::schema::Profile::builder_mainnet_named(
                                "mainnet-profile",
                                "https://rpc.example",
                                "signer",
                                "account",
                                "nonce",
                                "nonce",
                            )
                            .build(),
                    },
                    id,
                    profile: "mainnet-profile".to_owned(),
                    chain: Caip2::Mainnet,
                    domain,
                    consumer: MainnetConsumer::CliPay,
                    endpoint: endpoint.then(|| EndpointBinding {
                        authority: "rpc.example:443".to_owned(),
                        client_id: 3,
                    }),
                    signer: SignerBinding {
                        public_key: [1; 32],
                        role: SignerRole::AgentSigner,
                    },
                    policy: PolicyBinding {
                        sequence: 7,
                        digest: [7; 32],
                    },
                    enablement_nonce_digest: [8; 32],
                    authority: AuthorityBinding::Approval(ApprovalBinding {
                        nonce: "nonce-secret-1".to_owned(),
                        expires_at_ms: 2_000,
                    }),
                    reservation: Some(WindowReservation::for_crate_tests(id, "mainnet-profile")),
                    witness_subject: Some([4; 32]),
                    submission_anchor: None,
                    oracle_scope: None,
                    audit: AuditReadiness::for_crate_tests(
                        "mainnet-profile",
                        VerifiedTipFacts {
                            segment_start_hash: [0; 32],
                            entry_count: 10,
                            tip_hash: [6; 32],
                            log_path_sha256: [5; 32],
                            anchor_covers_tip: true,
                            entry_tags_in_force: true,
                        },
                        900,
                        Arc::clone(&self.writer),
                    ),
                    issued_at_ms: 1_000,
                    expires_at_ms: 1_500,
                    bindings_digest: crate::mainnet::digest::bindings_digest(
                        &crate::mainnet::digest::BindingFacts {
                            endpoint: None,
                            signer: [2; 32],
                            policy: [3; 32],
                            enablement: [4; 32],
                            witness: None,
                            reservation: None,
                            authority: [7; 32],
                            audit: [8; 32],
                            restriction: None,
                        },
                    ),
                }
            }

            fn tx(&self) -> MainnetTxSignAuthorization {
                MainnetTxSignAuthorization {
                    header: self.header(AuthorizationDomain::Transaction, true),
                    payload: TxSignInner {
                        entries: vec![],

                        binding: DomainBinding::Transaction {
                            unsigned_envelope_sha256: [0x11; 32],
                            tx_hash: [0x22; 32],
                            source: SOURCE.to_owned(),
                            sequence: 42,
                            max_time: None,
                        },
                        _restriction: None,
                    },
                }
            }

            fn message(&self) -> MainnetMessageSignAuthorization {
                let mut header = self.header(AuthorizationDomain::Message, false);
                header.reservation = None;
                header.witness_subject = None;
                header.signer.role = SignerRole::Sep10Ephemeral;
                MainnetMessageSignAuthorization {
                    header,
                    payload: MessageSignInner {
                        binding: DomainBinding::Message {
                            domain: message_domain(),
                            content_digest: [0x33; 32],
                            ephemeral_public_key: [1; 32],
                        },
                    },
                }
            }

            fn fee_bump<R: FeeBumpRole>(
                &self,
                binding: DomainBinding,
            ) -> MainnetFeeBumpAuthorization<R> {
                MainnetFeeBumpAuthorization {
                    header: self.header(R::DOMAIN, true),
                    payload: FeeBumpInner {
                        binding,
                        role: PhantomData,
                    },
                }
            }
        }

        fn message_domain() -> MessageDomain {
            MessageDomain {
                home_domain: "example.com".to_owned(),
                web_auth_domain: "auth.example.com".to_owned(),
                server_key: [3; 32],
            }
        }

        macro_rules! delegation_test {
            ($name:ident, $method:ident($($arg:expr),*), $reason:ident) => {
                #[test]
                #[serial_test::serial]
                fn $name() {
                    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
                    keyring_mock::install().unwrap();
                    let f = Fixture::new();
                    assert_eq!(f.tx().$method($($arg),*), Err(MainnetAuthorizationError::Refused(P::$reason)));
                }
            };
        }
        delegation_test!(
            authorization_delegates_profile,
            check_profile("other"),
            ProfileMismatch
        );
        delegation_test!(
            authorization_delegates_chain,
            check_chain(Caip2::Testnet),
            ChainNotMainnet
        );
        delegation_test!(
            authorization_delegates_consumer,
            check_consumer(MainnetConsumer::McpPay),
            ConsumerMismatch
        );
        delegation_test!(
            authorization_delegates_signer,
            check_signer(&[2; 32], SignerRole::AgentSigner),
            SignerKeyMismatch
        );
        delegation_test!(
            authorization_delegates_endpoint,
            check_endpoint(None),
            EndpointPresence
        );
        delegation_test!(
            authorization_delegates_policy,
            check_policy(8, &[7; 32]),
            PolicySequence
        );
        delegation_test!(
            authorization_delegates_enablement,
            check_enablement(&[9; 32]),
            EnablementMismatch
        );
        delegation_test!(
            authorization_delegates_approval,
            check_approval("nonce-2"),
            ApprovalNonce
        );
        delegation_test!(
            authorization_delegates_reservation,
            check_reservation(None),
            ReservationMismatch
        );
        delegation_test!(
            authorization_delegates_witness,
            check_witness_subject(None),
            WitnessSubject
        );
        delegation_test!(
            authorization_delegates_audit,
            check_audit(&[5; 32], 9, &[0; 32]),
            AuditCount
        );
        delegation_test!(
            authorization_delegates_expiry,
            check_not_expired(1_500),
            Expired
        );

        #[test]
        #[serial_test::serial]
        fn authorization_transaction_claim_requires_ledger_record() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            keyring_mock::install().unwrap();
            assert_eq!(
                Fixture::new().tx().claim(),
                Err(MainnetAuthorizationError::Refused(P::UnknownAuthorization))
            );
        }

        #[test]
        #[serial_test::serial]
        fn authorization_soroban_claim_requires_ledger_record() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            keyring_mock::install().unwrap();
            assert_eq!(
                soroban_authorization(&Fixture::new()).claim(),
                Err(MainnetAuthorizationError::Refused(P::UnknownAuthorization))
            );
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn authorization_read_deadline_uses_expiry() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            keyring_mock::install().unwrap();
            let a = Fixture::new().tx();
            let _clock = crate::clock::set_now_ms_for_test(1_000);
            let before = tokio::time::Instant::now();
            let deadline = crate::policy_state::recovery::bound_read_deadline(&a);
            let after = tokio::time::Instant::now();
            let share = std::time::Duration::from_millis(250);
            assert!((before + share..=after + share).contains(&deadline));
        }

        #[test]
        #[serial_test::serial]
        fn every_header_check_accepts_the_bound_fact_and_refuses_another() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            // The expiry check reads the approval decision time from the
            // keyring, so the test installs its own store.
            keyring_mock::install().unwrap();
            let f = Fixture::new();
            let a = f.tx();
            a.check_profile("mainnet-profile").unwrap();
            assert_eq!(refused(a.check_profile("other")), P::ProfileMismatch);

            a.check_chain(Caip2::Mainnet).unwrap();
            assert_eq!(refused(a.check_chain(Caip2::Testnet)), P::ChainNotMainnet);

            a.check_consumer(MainnetConsumer::CliPay).unwrap();
            assert_eq!(
                refused(a.check_consumer(MainnetConsumer::McpPay)),
                P::ConsumerMismatch
            );

            a.check_signer(&[1; 32], SignerRole::AgentSigner).unwrap();
            assert_eq!(
                refused(a.check_signer(&[2; 32], SignerRole::AgentSigner)),
                P::SignerKeyMismatch
            );
            assert_eq!(
                refused(a.check_signer(&[1; 32], SignerRole::FeePayer)),
                P::SignerRoleMismatch
            );

            a.check_endpoint(Some(("rpc.example:443", 3))).unwrap();
            assert_eq!(refused(a.check_endpoint(None)), P::EndpointPresence);
            assert_eq!(
                refused(a.check_endpoint(Some(("other.example:443", 3)))),
                P::EndpointAuthority
            );
            assert_eq!(
                refused(a.check_endpoint(Some(("rpc.example:443", 4)))),
                P::EndpointClient
            );

            a.check_policy(7, &[7; 32]).unwrap();
            assert_eq!(refused(a.check_policy(8, &[7; 32])), P::PolicySequence);
            assert_eq!(refused(a.check_policy(7, &[8; 32])), P::PolicyDigest);

            a.check_enablement(&[8; 32]).unwrap();
            assert_eq!(refused(a.check_enablement(&[9; 32])), P::EnablementMismatch);

            a.check_approval("nonce-secret-1").unwrap();
            assert_eq!(refused(a.check_approval("nonce-2")), P::ApprovalNonce);

            let id = AuthorizationId::from_bytes(ID);
            a.check_reservation(Some(id)).unwrap();
            assert_eq!(refused(a.check_reservation(None)), P::ReservationMismatch);
            assert_eq!(
                refused(a.check_reservation(Some(AuthorizationId::from_bytes([0; 32])))),
                P::ReservationMismatch
            );

            a.check_witness_subject(Some([4; 32])).unwrap();
            assert_eq!(refused(a.check_witness_subject(None)), P::WitnessSubject);
            assert_eq!(
                refused(a.check_witness_subject(Some([0; 32]))),
                P::WitnessSubject
            );

            a.check_audit(&[5; 32], 10, &[0; 32]).unwrap();
            a.check_audit(&[5; 32], 11, &[0; 32]).unwrap();
            assert_eq!(refused(a.check_audit(&[5; 32], 9, &[0; 32])), P::AuditCount);
            assert_eq!(
                refused(a.check_audit(&[0; 32], 10, &[0; 32])),
                P::AuditLogPath
            );

            a.check_not_expired(1_000).unwrap();
            a.check_not_expired(1_499).unwrap();
            assert_eq!(refused(a.check_not_expired(1_500)), P::Expired);
            assert_eq!(refused(a.check_not_expired(999)), P::NotYetValid);

            assert_eq!(a.id(), id);
            assert_eq!(a.expires_at_ms(), 1_500);
            assert_eq!(a.signer_public_key(), [1; 32]);
            assert_eq!(a.signer_role(), SignerRole::AgentSigner);
            assert_eq!(a.endpoint(), Some(("rpc.example:443", 3)));
        }

        /// An approval authorization whose record of an enforced kind lives in
        /// a real window store checks its expiry at the fresh evidence floor.
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn approval_expiry_uses_the_fresh_floor() {
            use crate::policy_state::approvals::lifecycle_tests::{
                advance_floor, corrupt_evidence, keyed_evidence,
            };
            use crate::policy_state::approvals::{
                ApprovalRecorder, ConsentEvidenceEnforcementGuard, PendingApprovalFacts,
            };
            use crate::policy_state::operations::{
                BusinessId, IntentSlot, OpenOutcome, OpenRequest, OperationAudit, OperationKind,
                OperationRecorder, OperationTool,
            };
            use stellar_agent_core::approval::{
                ApprovalKind,
                mainnet_fixtures::MainnetConsentFixture,
                subject::{SubjectKind, approval_subject_classic},
                witness::ApprovedKind,
            };
            struct Rows;
            impl OperationAudit for Rows {
                fn append(
                    &mut self,
                    _: stellar_agent_core::audit_log::AuditEntry,
                ) -> Result<(), String> {
                    Ok(())
                }
            }
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let core = MainnetConsentFixture::new("floor-header");
            let entry = core.payment(300_000);
            let _clock = set_now_ms_for_test(entry.created_at_unix_ms);
            let store = PersistedWindowStore::for_profile(core.name());
            let opened = OperationRecorder::new(&store, core.profile(), &mut Rows, "open")
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse("floor-header").unwrap()),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    intent: IntentSlot::Canonical {
                        intent_digest: [1; 32],
                        intent: serde_json::json!({"op":"pay"}),
                    },
                    envelope_xdr: Some("AAAA".to_owned()),
                    prepared_decision: None,
                    rule_ttl_ms: Some(300_000),
                })
                .unwrap();
            let OpenOutcome::New(handle) = opened else {
                panic!("new operation")
            };
            let ApprovalKind::PaymentSimulated {
                envelope_xdr_b64, ..
            } = &entry.kind
            else {
                panic!("payment")
            };
            ApprovalRecorder::new(&store, core.profile(), &mut Rows, "pending")
                .open_pending(
                    handle.id(),
                    &PendingApprovalFacts {
                        nonce: entry.approval_nonce.clone(),
                        kind: ApprovedKind::Payment,
                        subject_kind: SubjectKind::EnvelopeText,
                        subject: approval_subject_classic(envelope_xdr_b64),
                        intent_digest: [1; 32],
                        created_at_ms: entry.created_at_unix_ms,
                        waiting_expires_at_ms: entry.expires_at_unix_ms,
                        rule_ttl_ms: 300_000,
                    },
                    stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                )
                .unwrap();
            let _evidence = keyed_evidence(core.profile(), core.name());
            let f = Fixture::new();
            let mut a = f.tx();
            a.header.claim = ClaimTarget {
                store: PersistedWindowStore::for_profile(core.name()),
                profile: core.profile().clone(),
            };
            a.header.authority = AuthorityBinding::Approval(ApprovalBinding {
                nonce: entry.approval_nonce.clone(),
                expires_at_ms: 2_000,
            });
            let enabled = ConsentEvidenceEnforcementGuard::new(core.name(), ApprovedKind::Payment);
            a.check_not_expired(1_000).unwrap();
            advance_floor(core.profile(), core.name(), 1_499);
            a.check_not_expired(1_000).unwrap();
            for floor in [1_500, 1_501] {
                advance_floor(core.profile(), core.name(), floor);
                assert_eq!(
                    refused(a.check_not_expired(1_000)),
                    P::Expired,
                    "a caller time before the floor {floor} cannot revive expiry"
                );
            }
            // A Policy header of the same profile keeps wall time beside a
            // floor above its expiry.
            let mut policy = f.tx();
            policy.header.claim = ClaimTarget {
                store: PersistedWindowStore::for_profile(core.name()),
                profile: core.profile().clone(),
            };
            policy.header.authority =
                AuthorityBinding::Policy(crate::policy_state::PolicyAuthorityBinding {
                    policy_digest: [7; 32],
                    policy_sequence: 7,
                    rule_index: 0,
                    evaluated_at_ms: 1_000,
                    governing_until_ms: 2_000,
                    scope: stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
                });
            policy
                .check_not_expired(1_000)
                .expect("a Policy header decides at wall time, not at the floor");
            assert_eq!(refused(policy.check_not_expired(1_500)), P::Expired);
            drop(enabled);
            // An unenforced payment decides at wall time.
            let unenforced = crate::policy_state::approvals::ConsentEvidenceDisableGuard::new(
                core.name(),
                ApprovedKind::Payment,
            );
            a.check_not_expired(1_000).unwrap();
            drop(unenforced);
            let enabled = ConsentEvidenceEnforcementGuard::new(core.name(), ApprovedKind::Payment);
            // A nonce without a retained record names no kind, so its check
            // reads no floor.
            let mut other = f.tx();
            other.header.claim = ClaimTarget {
                store: PersistedWindowStore::for_profile(core.name()),
                profile: core.profile().clone(),
            };
            other.check_not_expired(1_000).unwrap();
            corrupt_evidence(core.profile());
            assert_eq!(
                refused(a.check_not_expired(1_000)),
                P::StoreUnavailable,
                "an unreadable floor is a storage refusal"
            );
            drop(enabled);
        }

        #[test]
        #[serial_test::serial]
        fn absence_is_compared_never_skipped() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = Fixture::new();
            let m = f.message();
            m.check_endpoint(None).unwrap();
            assert_eq!(
                refused(m.check_endpoint(Some(("rpc.example:443", 3)))),
                P::EndpointPresence
            );
            m.check_reservation(None).unwrap();
            assert_eq!(
                refused(m.check_reservation(Some(AuthorizationId::from_bytes(ID)))),
                P::ReservationMismatch
            );
            m.check_witness_subject(None).unwrap();
            assert_eq!(
                refused(m.check_witness_subject(Some([4; 32]))),
                P::WitnessSubject
            );
            assert_eq!(m.endpoint(), None);
            assert_eq!(m.signer_role(), SignerRole::Sep10Ephemeral);
        }

        #[test]
        #[serial_test::serial]
        fn an_inconsistent_header_refuses_its_own_checks() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = Fixture::new();
            let mut header = f.header(AuthorizationDomain::Transaction, true);
            header.chain = Caip2::Testnet;
            header.expires_at_ms = 2_500;
            let a = MainnetTxSignAuthorization {
                header,
                payload: TxSignInner {
                    entries: vec![],

                    binding: DomainBinding::Transaction {
                        unsigned_envelope_sha256: [0x11; 32],
                        tx_hash: [0x22; 32],
                        source: SOURCE.to_owned(),
                        sequence: 42,
                        max_time: None,
                    },
                    _restriction: None,
                },
            };
            assert_eq!(refused(a.check_chain(Caip2::Mainnet)), P::ChainNotMainnet);
            assert_eq!(
                refused(a.check_not_expired(1_200)),
                P::LifetimeInvalid,
                "an expiry beyond the approval's is inconsistent"
            );
        }

        #[test]
        #[serial_test::serial]
        fn the_transaction_checks_compare_each_fact() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = Fixture::new();
            let a = f.tx();
            a.check_unsigned_envelope(&[0x11; 32]).unwrap();
            assert_eq!(
                refused(a.check_unsigned_envelope(&[0x22; 32])),
                P::UnsignedEnvelope
            );
            a.check_tx_hash(&[0x22; 32]).unwrap();
            assert_eq!(refused(a.check_tx_hash(&[0x11; 32])), P::TxHash);
            a.check_source_sequence(SOURCE, 42).unwrap();
            assert_eq!(
                refused(a.check_source_sequence(FEE_SOURCE, 42)),
                P::SourceAccount
            );
            assert_eq!(refused(a.check_source_sequence(SOURCE, 43)), P::Sequence);
        }

        fn soroban_authorization(f: &Fixture) -> MainnetSorobanIntentAuthorization {
            MainnetSorobanIntentAuthorization {
                header: f.header(AuthorizationDomain::Soroban, true),
                payload: SorobanIntentInner {
                    entries: vec![],
                    facts: crate::mainnet::digest::BindingFacts {
                        endpoint: None,
                        signer: [0; 32],
                        policy: [0; 32],
                        enablement: [0; 32],
                        witness: None,
                        reservation: None,
                        authority: [0; 32],
                        audit: [0; 32],
                        restriction: None,
                    },
                    authorization_ttl_ms: 120_000,

                    binding: DomainBinding::Soroban {
                        intent_digest: [0x44; 32],
                    },
                    nonce: 7,
                    signature_expiration_ledger: 1_000,
                },
            }
        }

        macro_rules! soroban_check_test {
            ($name:ident, $body:expr) => {
                #[test]
                #[serial_test::serial]
                fn $name() {
                    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                    let _home =
                        stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
                    let f = Fixture::new();
                    let check: fn(MainnetSorobanIntentAuthorization, &Fixture) = $body;
                    check(soroban_authorization(&f), &f);
                }
            };
        }
        soroban_check_test!(authorization_soroban_digest_equality, |a, _| {
            assert!(a.payload.check_intent_digest(&[0x44; 32]).is_ok());
        });
        soroban_check_test!(authorization_soroban_digest_error, |a, _| {
            assert!(matches!(
                a.payload.check_intent_digest(&[0x45; 32]),
                Err(MainnetAuthorizationError::Refused(P::IntentDigest))
            ));
        });
        soroban_check_test!(authorization_soroban_binding_mismatch, |mut a, f| {
            a.payload.binding = f.tx().payload.binding;
            assert!(matches!(
                a.payload.check_intent_digest(&[0x44; 32]),
                Err(MainnetAuthorizationError::Refused(P::BindingMismatch))
            ));
        });

        #[test]
        #[serial_test::serial]
        fn the_soroban_and_submit_checks_compare_each_fact() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = Fixture::new();
            let intent = soroban_authorization(&f);
            intent.check_intent_digest(&[0x44; 32]).unwrap();
            assert_eq!(
                refused(intent.check_intent_digest(&[0x45; 32])),
                P::IntentDigest
            );
            intent.check_entry(7, 1_000).unwrap();
            assert_eq!(refused(intent.check_entry(8, 1_000)), P::EntryNonce);
            assert_eq!(refused(intent.check_entry(7, 1_001)), P::EntryExpiration);

            let parent = AuthorizationId::from_bytes([0x55; 32]);
            let mut header = f.header(AuthorizationDomain::X402Submit, true);
            header.reservation = None;
            let submit = MainnetSubmitAuthorization {
                header,
                payload: SubmitInner {
                    binding: DomainBinding::X402Submit {
                        final_envelope_sha256: [0x66; 32],
                        root_invocation_digest: [0x77; 32],
                    },
                    intent_record: parent,
                },
            };
            submit.check_intent_record(parent).unwrap();
            assert_eq!(
                refused(submit.check_intent_record(AuthorizationId::from_bytes(ID))),
                P::IntentRecordMismatch
            );
            submit.check_final_envelope(&[0x66; 32]).unwrap();
            assert_eq!(
                refused(submit.check_final_envelope(&[0x67; 32])),
                P::FinalEnvelope
            );
            submit.check_root_invocation(&[0x77; 32]).unwrap();
            assert_eq!(
                refused(submit.check_root_invocation(&[0x78; 32])),
                P::RootInvocation
            );
        }

        #[test]
        #[serial_test::serial]
        fn the_fee_bump_checks_follow_the_phase() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = Fixture::new();
            let inner: MainnetFeeBumpAuthorization<Inner> =
                f.fee_bump(DomainBinding::FeeBumpInner {
                    inner_tx_hash: [0x10; 32],
                    inner_source: SOURCE.to_owned(),
                    inner_sequence: 300,
                    fee_source: FEE_SOURCE.to_owned(),
                    max_fee: 1_000,
                });
            inner.check_inner_tx_hash(&[0x10; 32]).unwrap();
            assert_eq!(
                refused(inner.check_inner_tx_hash(&[0x11; 32])),
                P::InnerTxHash
            );
            assert_eq!(
                refused(inner.check_outer_tx_hash(&[0x30; 32])),
                P::OuterTxHashAbsent
            );
            inner.check_fee(FEE_SOURCE, 1_000).unwrap();
            assert_eq!(refused(inner.check_fee(SOURCE, 1_000)), P::FeeSource);
            assert_eq!(refused(inner.check_fee(FEE_SOURCE, 1_001)), P::MaxFee);

            let outer: MainnetFeeBumpAuthorization<Outer> =
                f.fee_bump(DomainBinding::FeeBumpOuter {
                    inner_tx_hash: [0x10; 32],
                    outer_tx_hash: [0x30; 32],
                    inner_source: SOURCE.to_owned(),
                    inner_sequence: 300,
                    fee_source: FEE_SOURCE.to_owned(),
                    max_fee: 1_000,
                });
            outer.check_outer_tx_hash(&[0x30; 32]).unwrap();
            assert_eq!(
                refused(outer.check_outer_tx_hash(&[0x31; 32])),
                P::OuterTxHash
            );
            outer.check_inner_tx_hash(&[0x10; 32]).unwrap();
            outer.check_fee(FEE_SOURCE, 1_000).unwrap();

            let submit: MainnetFeeBumpAuthorization<Submit> =
                f.fee_bump(DomainBinding::FeeBumpSubmit {
                    inner_tx_hash: [0x10; 32],
                    outer_tx_hash: [0x30; 32],
                    inner_source: SOURCE.to_owned(),
                    inner_sequence: 300,
                    fee_source: FEE_SOURCE.to_owned(),
                    max_fee: 1_000,
                    final_envelope_sha256: [0x50; 32],
                });
            submit.check_outer_tx_hash(&[0x30; 32]).unwrap();
            assert_eq!(
                refused(submit.check_outer_tx_hash(&[0x31; 32])),
                P::OuterTxHash
            );
            assert_eq!(
                refused(submit.check_inner_tx_hash(&[0x11; 32])),
                P::InnerTxHash
            );
            assert_eq!(refused(submit.check_fee(FEE_SOURCE, 999)), P::MaxFee);
        }

        #[test]
        #[serial_test::serial]
        fn the_message_check_compares_every_component() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = Fixture::new();
            let m = f.message();
            m.check_message(&message_domain(), &[0x33; 32]).unwrap();
            let cases = [
                (
                    MessageDomain {
                        home_domain: "other.com".to_owned(),
                        ..message_domain()
                    },
                    [0x33; 32],
                    P::MessageHomeDomain,
                ),
                (
                    MessageDomain {
                        web_auth_domain: "other.example.com".to_owned(),
                        ..message_domain()
                    },
                    [0x33; 32],
                    P::MessageWebAuthDomain,
                ),
                (
                    MessageDomain {
                        server_key: [0; 32],
                        ..message_domain()
                    },
                    [0x33; 32],
                    P::MessageServerKey,
                ),
                (message_domain(), [0x34; 32], P::MessageContent),
            ];
            for (domain, content, precondition) in cases {
                assert_eq!(refused(m.check_message(&domain, &content)), precondition);
            }
        }

        #[test]
        #[serial_test::serial]
        fn debug_shows_the_domain_and_an_identity_prefix_only() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = Fixture::new();
            let rendered = format!("{:?}", f.tx());
            assert_eq!(
                rendered,
                "MainnetTxSignAuthorization { domain: Transaction, id: AuthorizationId(abababab…), .. }"
            );
            for secret in ["nonce-secret-1", "rpc.example", "mainnet-profile", SOURCE] {
                assert!(!rendered.contains(secret), "{rendered}");
            }
            let fee: MainnetFeeBumpAuthorization<Inner> = f.fee_bump(DomainBinding::FeeBumpInner {
                inner_tx_hash: [0x10; 32],
                inner_source: SOURCE.to_owned(),
                inner_sequence: 300,
                fee_source: FEE_SOURCE.to_owned(),
                max_fee: 1_000,
            });
            assert!(
                format!("{fee:?}")
                    .starts_with("MainnetFeeBumpAuthorization { domain: FeeBumpInner")
            );
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn authorization_debug_retains_redaction() {
            mainnet_debug_labels();
        }

        fn mainnet_debug_labels() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            keyring_mock::install().unwrap();
            let f = Fixture::new();
            macro_rules! check {
                ($use:ty, $payload:expr, $label:literal) => {{
                    let mut auth = Authorization::<crate::Mainnet, $use> {
                        header: f.header(AuthorizationDomain::Soroban, true),
                        payload: $payload,
                    };
                    auth.header.claim.profile.audit_log_path = f._dir.path().join("audit.jsonl");
                    super::typed_header::observe_without_effects(
                        &auth.header.claim.profile,
                        &auth.header.claim.store,
                        || {
                            assert_eq!(
                                format!("{auth:?}"),
                                concat!(
                                    $label,
                                    " { domain: Soroban, id: AuthorizationId(abababab…), .. }"
                                )
                            );
                        },
                    );
                }};
            }
            let payload = || SorobanIntentInner {
                entries: vec![],
                facts: crate::mainnet::digest::BindingFacts {
                    endpoint: Some([1; 32]),
                    signer: [2; 32],
                    policy: [3; 32],
                    enablement: [4; 32],
                    witness: Some([5; 32]),
                    reservation: Some([6; 32]),
                    authority: [7; 32],
                    audit: [8; 32],
                    restriction: None,
                },
                authorization_ttl_ms: 10,
                binding: DomainBinding::Soroban {
                    intent_digest: [9; 32],
                },
                nonce: 11,
                signature_expiration_ledger: 12,
            };
            check!(Transaction, f.tx().payload, "MainnetTxSignAuthorization");
            check!(
                SorobanIntent,
                payload(),
                "MainnetSorobanIntentAuthorization"
            );
            check!(SignedSorobanIntent, payload(), "MainnetSignedSorobanIntent");
            check!(
                X402Submit,
                SubmitInner {
                    binding: DomainBinding::X402Submit {
                        final_envelope_sha256: [13; 32],
                        root_invocation_digest: [14; 32]
                    },
                    intent_record: AuthorizationId::from_bytes([15; 32])
                },
                "MainnetSubmitAuthorization"
            );
            check!(
                MessageSign,
                f.message().payload,
                "MainnetMessageSignAuthorization"
            );
            macro_rules! fee {
                ($phase:ty) => {
                    check!(
                        FeeBump<$phase>,
                        FeeBumpInner {
                            binding: DomainBinding::Soroban {
                                intent_digest: [16; 32]
                            },
                            role: PhantomData
                        },
                        "MainnetFeeBumpAuthorization"
                    );
                };
            }
            fee!(Inner);
            fee!(Outer);
            fee!(Submit);
        }

        async fn proof_composition(
            domain: AuthorizationDomain,
            holds_entries: bool,
            rotation: Option<u64>,
        ) {
            use crate::mainnet::digest::{BindingFacts, approval_subject_classic, bindings_digest};
            use crate::policy_state::{FeeBumpFacts, SubmissionBinding};
            use crate::signing::{Signer, SoftwareSigningKey};
            use stellar_agent_core::approval::store::PendingApproval;
            use stellar_agent_core::mainnet::fact::{
                FACT_LABEL_ENABLEMENT, FACT_LABEL_POLICY, FactDigest,
            };
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            use stellar_agent_core::profile::signer_identity::SignerIdentityRecord;
            use stellar_agent_core::profile::{
                loader::save_to_dir, schema::signer_identity_entry_ref,
            };
            use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
            let name = format!(
                "composition-{}-{}",
                domain.tag(),
                rotation.map_or("plain".to_owned(), |count| count.to_string())
            );
            let signer = SoftwareSigningKey::new_from_bytes([1; 32]);
            let public = signer.public_key().await.unwrap();
            let source = public.to_string().to_string();
            let envelope = SignedTestEnvelope::builder([1; 32])
                .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                .sequence(42)
                .build();
            let envelope_text = envelope.envelope_xdr().to_owned();
            // The approval of the envelope is consented and verified on a
            // mainnet profile of the same name under its own home and
            // keyring, which the setup below replaces.
            let approval = crate::mainnet::fixtures::witness_under_own_home(&name, |_| {
                PendingApproval::new_payment_pending(
                    envelope_text.clone(),
                    envelope_text.as_bytes(),
                    source.clone(),
                    1,
                    "XLM".to_owned(),
                    None,
                    100,
                    42,
                    "1000".to_owned(),
                    600_000,
                )
                .unwrap()
            });
            keyring_mock::install().unwrap();
            let dir = TempDir::new().unwrap();
            let mut profile = Profile::builder_mainnet_named(
                &name,
                "https://rpc.example",
                "composition-signer",
                &source,
                "composition-nonce",
                "nonce",
            )
            .build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            save_to_dir(&name, &profile, dir.path()).unwrap();
            crate::keyring::write_keyring_string(
                &signer_identity_entry_ref(&profile.mcp_signer_default),
                &SignerIdentityRecord::signed_for_test(
                    public.0,
                    &name,
                    &profile,
                    &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
                )
                .render()
                .unwrap(),
            )
            .unwrap();
            let enrolled = crate::keyring::enrolled_signer(
                &name,
                dir.path(),
                &profile,
                crate::keyring::EnrolledRole::Agent,
                &public.0,
                &ed25519_dalek::SigningKey::from_bytes(&[11; 32])
                    .verifying_key()
                    .to_bytes(),
            )
            .unwrap();
            let client = crate::StellarRpcClient::new("https://rpc.example").unwrap();
            let endpoint = crate::EndpointIdentity::checked(
                Some(Caip2::Mainnet),
                29,
                "rpc.example".to_owned(),
                client.id(),
            );
            // The verified policy and the enablement record enter the
            // authorization as their facts and fact digests, computed here in
            // the layouts `VerifiedPolicy::fact_digest` and
            // `EnablementRecord::fact_digest` document.
            let (policy_sequence, policy_digest, policy_owner) = (7_i64, [0x71; 32], [1; 32]);
            let nonce_digest = [3; 32];
            let mut policy_fact = FactDigest::new(FACT_LABEL_POLICY);
            policy_fact
                .i64(policy_sequence)
                .fixed(&policy_digest)
                .fixed(&policy_owner)
                .present(true)
                .bytes(name.as_bytes())
                .bytes(b"rpc.example")
                .fixed(&nonce_digest)
                .u32(1000)
                .opt_u32(Some(60))
                .thresholds(None);
            let mut enablement_fact = FactDigest::new(FACT_LABEL_ENABLEMENT);
            enablement_fact
                .bytes(name.as_bytes())
                .bytes(b"rpc.example")
                .fixed(&nonce_digest)
                .i64(policy_sequence)
                .u32(1000)
                .opt_u32(Some(60))
                .thresholds(None);
            let tx_hash = stellar_agent_core::hex::decode_hex32(envelope.tx_hash_hex()).unwrap();
            let witness = crate::cross_check::CrossCheckWitness::for_crate_tests(
                "https://oracle.example",
                42,
                tx_hash,
                vec![],
            )
            .bound_for_crate_tests(tx_hash);
            let now = approval.created_at_ms();
            let _clock = set_now_ms_for_test(now);
            let subject = approval_subject_classic(&envelope_text);
            crate::keyring::rotate_keyring_secret_32(
                &profile.audit_log_hash_chain_key_id.service,
                &profile.audit_log_hash_chain_key_id.account,
            )
            .unwrap();
            let row = || {
                stellar_agent_core::audit_log::AuditEntry::new_approval_attested(
                    "PaymentSimulated",
                    "test",
                    None,
                    "ABCDEFGHIJKLMNOPQRSTUV",
                    "cli",
                    "row",
                )
            };
            let audit = crate::mainnet::audit_readiness::audit_readiness(&profile, &name).unwrap();
            if let Some(count) = rotation {
                for _ in 0..count {
                    audit.writer().lock().unwrap().write_entry(row()).unwrap();
                }
            }
            let audit = crate::mainnet::audit_readiness::audit_readiness(&profile, &name).unwrap();
            // The composition's subject is the proofs and the ledger record,
            // so it proceeds under the policy: an approval authority needs a
            // durable record, which this profile's replaced keyring cannot
            // consent to.
            let policy_authority = crate::policy_state::PolicyAuthorityBinding {
                policy_digest,
                policy_sequence,
                rule_index: 0,
                evaluated_at_ms: now,
                governing_until_ms: approval.expires_at_ms(),
                scope: stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
            };
            let mut facts = BindingFacts {
                endpoint: Some(endpoint.fact_digest()),
                signer: enrolled.fact_digest(),
                policy: policy_fact.finish(),
                enablement: enablement_fact.finish(),
                witness: Some(witness.fact_digest()),
                reservation: None,
                authority: policy_authority.digest(),
                audit: audit.fact_digest(),
                restriction: None,
            };
            let binding = match domain {
                AuthorizationDomain::Transaction => DomainBinding::Transaction {
                    unsigned_envelope_sha256: subject,
                    tx_hash,
                    source: source.clone(),
                    sequence: 42,
                    max_time: None,
                },
                AuthorizationDomain::FeeBumpInner => DomainBinding::FeeBumpInner {
                    inner_tx_hash: tx_hash,
                    inner_source: source.clone(),
                    inner_sequence: 42,
                    fee_source: source.clone(),
                    max_fee: 1000,
                },
                AuthorizationDomain::FeeBumpOuter => DomainBinding::FeeBumpOuter {
                    inner_tx_hash: tx_hash,
                    outer_tx_hash: [8; 32],
                    inner_source: source.clone(),
                    inner_sequence: 42,
                    fee_source: source.clone(),
                    max_fee: 1000,
                },
                AuthorizationDomain::FeeBumpSubmit => DomainBinding::FeeBumpSubmit {
                    inner_tx_hash: tx_hash,
                    outer_tx_hash: [8; 32],
                    inner_source: source.clone(),
                    inner_sequence: 42,
                    fee_source: source.clone(),
                    max_fee: 1000,
                    final_envelope_sha256: subject,
                },
                AuthorizationDomain::Soroban => DomainBinding::Soroban {
                    intent_digest: tx_hash,
                },
                AuthorizationDomain::X402Submit => DomainBinding::X402Submit {
                    final_envelope_sha256: subject,
                    root_invocation_digest: tx_hash,
                },
                AuthorizationDomain::Message => DomainBinding::Message {
                    domain: MessageDomain {
                        home_domain: "example.org".to_owned(),
                        web_auth_domain: "auth.example.org".to_owned(),
                        server_key: public.0,
                    },
                    content_digest: subject,
                    ephemeral_public_key: public.0,
                },
            };
            let holds = if holds_entries {
                vec![WindowEntry::new(
                    StateKey::new(&name, 1, "native", 86400),
                    now,
                    1,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 100,
                    },
                )]
            } else {
                vec![]
            };
            let store = PersistedWindowStore::at_path(dir.path().join("state.window"));
            {
                let lock = WindowStoreLock::acquire_for(
                    &dir.path().join("state.window"),
                    &profile.policy_window_state_key_id,
                )
                .unwrap();
                pin::write_for_test(
                    &lock,
                    &PinScope::for_profile(&dir.path().join("state.window"), &profile),
                    &Pin::new(policy_sequence, policy_digest, policy_owner).unwrap(),
                )
                .unwrap();
            }
            let request = MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                intent_digest: None,
                predecessor: None,
                approval_operation: None,
                chain: Caip2::Mainnet,
                binding: binding.clone(),
                // A Message record is minted only for the authenticated x402
                // payment.
                consumer: if domain == AuthorizationDomain::Message {
                    MainnetConsumer::X402Authenticated
                } else {
                    MainnetConsumer::X402Create
                },
                policy_sequence,
                policy_digest,
                authority: crate::policy_state::MintAuthority::Policy(policy_authority.clone()),
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: 60_000,
                bindings: facts,
                holds: holds.clone(),
                parent: None,
                operation: None,
                floor: None,
                native_reservation: None,
            };
            let minted = store.mint_authorization(&profile, &request).unwrap();
            facts.reservation = minted
                .reservation
                .as_ref()
                .map(WindowReservation::fact_digest);
            assert_eq!(minted.bindings_digest, bindings_digest(&facts));
            let header = Header {
                chain_marker: crate::mainnet::fixtures::mainnet_marker(),
                operation: None,
                intent_digest: None,
                predecessor: None,
                claim: ClaimTarget {
                    store: store.clone(),
                    profile: profile.clone(),
                },
                id: minted.id,
                profile: name,
                chain: Caip2::Mainnet,
                domain,
                consumer: request.consumer,
                endpoint: Some(EndpointBinding {
                    authority: "rpc.example".to_owned(),
                    client_id: client.id(),
                }),
                signer: SignerBinding {
                    public_key: enrolled.public_key(),
                    role: SignerRole::AgentSigner,
                },
                policy: PolicyBinding {
                    sequence: policy_sequence,
                    digest: policy_digest,
                },
                enablement_nonce_digest: nonce_digest,
                authority: AuthorityBinding::Policy(policy_authority),
                reservation: minted.reservation,
                witness_subject: witness.subject(),
                submission_anchor: None,
                oracle_scope: None,
                audit,
                issued_at_ms: minted.issued_at_ms,
                expires_at_ms: minted.expires_at_ms,
                bindings_digest: minted.bindings_digest,
            };
            let recomputed = RecomputedFacts {
                content_digest: binding.content_digest(),
                entries_digest: entries_digest(&holds),
                audit: header.audit.fresh_facts().unwrap(),
            };
            let consumption = match binding.clone() {
                DomainBinding::Transaction { tx_hash, .. } => {
                    ConsumptionBinding::Transaction(SubmissionBinding {
                        destinations: Default::default(),
                        chain_scope: Some(crate::policy_state::ChainScope::for_chain(
                            stellar_agent_core::profile::caip2::Caip2::Mainnet,
                        )),
                        fee_bump: None,
                        envelope_hash: subject,
                        tx_hash,
                        source,
                        sequence: 42,
                        max_time: 0,
                        pending_since_ms: now,
                        submission_ledger: 42,
                        submission_anchor: None,
                    })
                }
                DomainBinding::FeeBumpInner { .. } | DomainBinding::FeeBumpOuter { .. } => {
                    ConsumptionBinding::Transaction(SubmissionBinding {
                        destinations: Default::default(),
                        chain_scope: Some(crate::policy_state::ChainScope::for_chain(
                            stellar_agent_core::profile::caip2::Caip2::Mainnet,
                        )),
                        fee_bump: Some(FeeBumpFacts {
                            inner_tx_hash: tx_hash,
                            fee_source: source.clone(),
                            max_fee: 1000,
                        }),
                        envelope_hash: subject,
                        tx_hash: [8; 32],
                        source,
                        sequence: 42,
                        max_time: 0,
                        pending_since_ms: now,
                        submission_ledger: 42,
                        submission_anchor: None,
                    })
                }
                DomainBinding::Soroban { intent_digest } => {
                    ConsumptionBinding::RetainedIntent { intent_digest }
                }
                DomainBinding::Message {
                    domain,
                    content_digest,
                    ephemeral_public_key,
                } => ConsumptionBinding::Message {
                    domain,
                    content_digest,
                    ephemeral_public_key,
                },
                DomainBinding::FeeBumpSubmit { .. } => ConsumptionBinding::PayloadRelease {
                    intent_record: None,
                    final_envelope_sha256: subject,
                    root_invocation_digest: None,
                },
                DomainBinding::X402Submit { .. } => unreachable!(),
            };
            if let Some(count) = rotation {
                header
                    .audit
                    .writer()
                    .lock()
                    .unwrap()
                    .write_entry(row())
                    .unwrap();
                let threshold =
                    stellar_agent_core::audit_log::rotation::test_seam::set_rotation_threshold(
                        &profile.audit_log_path,
                        1,
                    );
                header
                    .audit
                    .writer()
                    .lock()
                    .unwrap()
                    .write_entry(row())
                    .unwrap();
                drop(threshold);
                // The new segment reaches the recorded count, so only the
                // segment refuses the authority.
                for _ in 0..count {
                    header
                        .audit
                        .writer()
                        .lock()
                        .unwrap()
                        .write_entry(row())
                        .unwrap();
                }
                let fresh = header.audit.fresh_facts().unwrap();
                assert!(fresh.anchored_count >= header.audit.anchored_count());
                assert_eq!(
                    refused(header.check_audit(
                        &fresh.log_path_digest,
                        fresh.anchored_count,
                        &fresh.segment
                    )),
                    P::AuditSegment
                );
                let before = std::fs::read(dir.path().join("state.window")).unwrap();
                let changed = RecomputedFacts {
                    audit: fresh,
                    ..recomputed
                };
                assert!(matches!(
                    store.consume_authorization(
                        &profile,
                        minted.id,
                        &header.consume_expect(binding, &changed),
                        &consumption
                    ),
                    Err(
                        crate::policy_state::WindowStoreError::AuthorizationRefused {
                            precondition: P::AuditSegment
                        }
                    )
                ));
                assert_eq!(
                    std::fs::read(dir.path().join("state.window")).unwrap(),
                    before
                );
                return;
            }
            store
                .consume_authorization(
                    &profile,
                    minted.id,
                    &header.consume_expect(binding, &recomputed),
                    &consumption,
                )
                .unwrap();
        }

        /// A real witness consented under the operator's signed policy does
        /// not authorize under a separately verified policy whose sequence,
        /// enablement facts and evaluation are equal: the classic and the
        /// authenticated message resolvers refuse at the final checks with
        /// the ledger untouched, so nothing reaches a signer. The same
        /// requests under the policy the consent named resolve.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn mainnet_authorization_rejects_receipt_from_another_policy() {
            use crate::mainnet::MainnetAuthorizationError;
            use crate::mainnet::fixtures::{
                MESSAGE_HOME_DOMAIN, ResolverFixture, message_facts, x402_fixture, x402_intent,
                x402_root,
            };
            use crate::mainnet::resolve::{TxSignRequest, resolve_message_sign, resolve_tx_sign};
            let policy_refusal = |error: MainnetAuthorizationError| {
                assert!(
                    matches!(
                        error,
                        MainnetAuthorizationError::Refused(P::ApprovalPolicyMismatch)
                    ),
                    "{error:?}"
                );
            };

            let f = ResolverFixture::new();
            let server = f.server().await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let client = context.primary_client().unwrap();
            let approval = f.approval(&f.envelope, f.now, 600_000);
            let other = f.another_policy();
            assert_eq!(other.sequence(), f.policy.sequence());
            assert_eq!(other.mainnet(), f.policy.mainnet());
            assert_ne!(other.digest(), f.policy.digest());
            assert_eq!(approval.policy_digest(), f.policy.digest());
            let authority = f.approval_authority(&approval);
            let request = |policy| TxSignRequest {
                context: &context,
                consumer: MainnetConsumer::CliPay,
                unsigned_envelope_xdr: &f.envelope,
                client: &client,
                probe_deadline: std::time::Duration::from_secs(1),
                witness: None,
                signer: &f.signer,
                policy,
                enablement: &f.enablement,
                authority: &authority,
                audit: f.audit(),
                store: &f.window,
                operation: f.link_of(&authority),
                restriction: None,
                sac_payment_context: None,
            };
            let before = f.wire();
            policy_refusal(resolve_tx_sign(request(&other)).await.unwrap_err());
            assert_eq!(f.wire(), before, "the refusal records nothing");
            resolve_tx_sign(request(&f.policy)).await.unwrap();
            drop(f);

            let f = x402_fixture();
            let root = x402_root(&f);
            let intent = x402_intent(&root, MainnetConsumer::X402Authenticated);
            let message = message_facts([1; 32], [0xe1; 32]);
            let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
            let other = f.another_policy();
            let authority = f.approval_authority(&approval);
            let mut req = f.message_request(&intent, &message, &authority);
            req.policy = &other;
            let before = f.wire();
            policy_refusal(resolve_message_sign(req).unwrap_err());
            assert_eq!(f.wire(), before, "the refusal records nothing");
            resolve_message_sign(f.message_request(&intent, &message, &authority)).unwrap();
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn consume_expect_matches_the_minted_record() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            proof_composition(AuthorizationDomain::Transaction, true, None).await;
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn real_proofs_compose_with_inner_holds() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            proof_composition(AuthorizationDomain::FeeBumpInner, true, None).await;
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn real_proofs_compose_with_outer_holds() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            proof_composition(AuthorizationDomain::FeeBumpOuter, true, None).await;
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn real_proofs_compose_with_intent_holds() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            proof_composition(AuthorizationDomain::Soroban, true, None).await;
        }

        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn real_proofs_compose_without_holds() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            proof_composition(AuthorizationDomain::Message, false, None).await;
        }

        #[test]
        #[serial_test::serial]
        fn soroban_consumer_checks_equality_and_family() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = Fixture::new();
            for consumer in [
                MainnetConsumer::X402Create,
                MainnetConsumer::X402Authenticated,
            ] {
                let mut header = f.header(AuthorizationDomain::Soroban, true);
                header.consumer = consumer;
                header.check_consumer(consumer).unwrap();
                let other = match consumer {
                    MainnetConsumer::X402Create => MainnetConsumer::X402Authenticated,
                    _ => MainnetConsumer::X402Create,
                };
                assert_eq!(refused(header.check_consumer(other)), P::ConsumerMismatch);
                assert_eq!(
                    refused(header.check_consumer(MainnetConsumer::CliPay)),
                    P::ConsumerMismatch
                );
                header.consumer = MainnetConsumer::CliPay;
                assert_eq!(
                    refused(header.check_consumer(MainnetConsumer::CliPay)),
                    P::ConsumerMismatch
                );
            }
        }

        #[test]
        #[serial_test::serial]
        fn audit_checks_the_segment_at_zero_and_after_count_recovery() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let f = Fixture::new();
            let header = f.header(AuthorizationDomain::Transaction, true);
            assert_eq!(
                refused(header.check_audit(&[5; 32], 11, &[1; 32])),
                P::AuditSegment
            );
            header.check_audit(&[5; 32], 11, &[0; 32]).unwrap();
        }

        /// Authority recorded over the boundary row alone, or over the
        /// boundary row and one more row, is refused after a rotation by its
        /// segment, while the new segment's count reaches the recorded one.
        #[tokio::test]
        #[serial(mainnet_clock)]
        #[serial]
        async fn rotation_refuses_authority_recorded_at_one_or_two() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for count in [0, 1] {
                proof_composition(AuthorizationDomain::Transaction, true, Some(count)).await;
            }
        }
    }
}
