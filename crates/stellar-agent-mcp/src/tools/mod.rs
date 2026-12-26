//! The MCP tools and what they share: the policy gate and refusals
//! (`common`), the texts of several fields (`help`), the operation records
//! (`business_entry`, `canonical_commit`), the approvals already spent
//! (`approval_spent`), and the submission and audit records
//! (`submission_record`, `value_audit`).

mod amount_wire;
mod approval_spent;
pub(crate) mod approval_status;
pub(crate) mod balances;
mod business_entry;
mod canonical_commit;
pub(crate) mod common;
pub(crate) mod create_account;
pub(crate) mod fee_stats;
pub(crate) mod friendbot;
mod help;
mod message_signing;
pub(crate) mod mpp;
pub(crate) mod pay;
mod sep43_effects;
pub(crate) mod sep43_get_address;
pub(crate) mod sep43_get_network;
pub(crate) mod sep43_sign_and_submit_transaction;
pub(crate) mod sep43_sign_auth_entry;
pub(crate) mod sep43_sign_message;
pub(crate) mod sep43_sign_transaction;
mod submission_record;
pub(crate) mod transaction_status;
mod value_audit;

pub(crate) mod x402_create_payment;
pub(crate) mod x402_parse_receipt;

pub(crate) mod x402_authenticated_payment;

pub(crate) mod sep47_discover;
pub(crate) mod sep48_preview_invocation;

pub(crate) mod sep53_sign_message;
pub(crate) mod sep53_verify_message;

pub(crate) mod sep7_parse_uri;

pub(crate) mod sep24_interactive_url;
pub(crate) mod sep6_deposit_info;

pub(crate) mod toolsets;

pub(crate) mod vault;

pub(crate) mod dex_trade;

pub(crate) mod trustline;

pub(crate) mod claim;

pub(crate) mod rules;

pub(crate) mod rule_create;

// The mainnet refusal at entry of the commit and sign-and-submit tools.
#[cfg(test)]
pub(crate) mod mainnet_entry_refusal_tests;

#[cfg(test)]
pub(crate) mod sep10_double;

// The authenticated x402 payment on an enabled mainnet profile.
#[cfg(all(test, feature = "mainnet-write"))]
mod x402_authenticated_mainnet_tests;

// Mainnet consent at the commit boundary: presence-backed v5 and v6 proofs.
#[cfg(all(test, feature = "mainnet-write"))]
mod presence_tests;

// Business ids at the value tools: replay, conflict, mismatch and testnet echo.
#[cfg(all(test, feature = "mainnet-write"))]
mod operation_replay_tests;

#[cfg(all(test, feature = "mainnet-write"))]
mod toolsets_mainnet_tests;
// Canonical preparation and commit of the payment, create-account, trustline and claim tools.
#[cfg(all(test, feature = "mainnet-write"))]
mod canonical_commit_tests;

// The status views and the audit outbox of every mainnet value kind.
#[cfg(all(test, feature = "mainnet-write"))]
mod proof_row_status_tests;

#[cfg(test)]
pub(crate) mod identity_fixture;

#[cfg(test)]
mod message_signing_tests;

mod signed_intents;
