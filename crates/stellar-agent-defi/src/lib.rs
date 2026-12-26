//! Shared parts of the DeFi protocol crates `stellar-agent-defindex` and
//! `stellar-agent-dex`.
//!
//! A protocol crate implements [`adapter::DefiAdapter`]. The CLI and the MCP
//! server run the policy gate, obtain a [`dispatch::SubmitWitness`] and hand it
//! to the adapter. Before signing, the adapter compares the contract's code with
//! a [`pins::DefiContractPin`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "test-helpers")]
pub mod acceptance_recorder;
pub mod adapter;
pub mod dispatch;
pub mod pins;
pub mod scval;
pub mod simulate;
