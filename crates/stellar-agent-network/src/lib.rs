//! Stellar RPC network client, account query, transaction assembly, and
//! hardware-signing adapter for the Stellar agent wallet.
//!
//! # What this crate does
//!
//! Provides a typed wrapper around `stellar-rpc-client` (`StellarRpcClient`),
//! the account-view projection (`AccountView`, `fetch_account`), transaction
//! assembly (`ClassicOpBuilder`, `builder::Asset`), SEP-29 memo-required
//! enforcement (`sep29`), hardware-signer preparation (`SigningKey`), Friendbot
//! funding (`fund_with_friendbot`), the submission primitive
//! (`submit_transaction_and_wait`), and the idempotent submit wrapper
//! ([`idempotent_submit::submit_transaction_idempotent`]).
//!
//! # Primary consumers
//!
//! - `stellar-agent-cli`: CLI binary; invokes `read_balances` for the
//!   `balances` command and `submit_transaction_and_wait` for write commands.
//! - `stellar-agent-mcp` — MCP server binary.
//!
//! # Non-goals
//!
//! - This crate does not implement policy evaluation; that lives in
//!   `stellar-agent-core`.
//! - This crate does not speak to the Horizon REST API. All account and
//!   submission traffic goes through Stellar RPC (`getLedgerEntries`,
//!   `sendTransaction`, `getTransaction`).
//! - Smart-account signing flows remain in `stellar-agent-core::smart_account`.
//!
//! # Related crates
//!
//! - `stellar-agent-core` — typed errors, amounts, envelopes.
//! - `stellar-rpc-client` — underlying JSON-RPC transport.
//! - `stellar-baselib` — classic-operation XDR builders.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "mainnet-write")]
const _: () = assert!(
    stellar_agent_core::build_info::MAINNET_WRITE,
    "the mainnet-write feature of stellar-agent-network requires stellar-agent-core/mainnet-write"
);

pub mod account;
pub mod audit_acquisition;
pub mod builder;
pub mod client;
pub mod clock;
pub mod context;
pub mod counterparty;
pub mod cross_check;
pub mod endpoint_identity;
pub mod fee_bump;
pub mod fee_bump_retry;
pub mod fees;
pub mod friendbot;
pub mod idempotent_submit;
#[cfg(any(test, feature = "test-helpers"))]
pub mod intent_view_test_helpers;
pub mod keyring;
pub mod mainnet;
pub mod memo;
pub mod operation_entry;
pub mod operational;
pub mod policy_engine;
pub mod policy_state;
pub mod policy_view;
#[cfg(test)]
mod poll_test_support;

#[cfg(test)]
mod muxed_destination_tests;
pub mod redact;
pub mod retry;
pub mod rpc_endpoint;
pub mod sac_payment;
pub mod sep29;
pub mod sep41;
pub mod sequence_floor;
pub mod signing;
pub mod simulation_audit;
pub mod submission_flow;
pub mod submission_record;
pub mod submit;
mod transaction_record;
pub mod wasm_hash;

pub use counterparty::fetch::build_bounded_https_client;
pub use counterparty::{
    CounterpartyCacheSnapshot, CounterpartyError, CounterpartyKindParseError, CounterpartyResolver,
    MinimalCurrency, MinimalSep1, NoopCounterpartyResolver, StellarTomlBinding,
    StellarTomlResolver, is_valid_ldh_home_domain, parse_minimal_sep1,
};
pub use memo::parse_memo_fields;
pub use redact::{
    MAX_SERVER_TEXT_CHARS, escape_server_text, quote_server_text, redact_rpc_error,
    redact_rpc_error_display, redact_url_authority,
};

pub use account::{
    AccountView, AssetType, AssetView, BASE_RESERVE_STROOPS, BalanceReadCompositionError,
    BalanceReadError, BalanceView, LedgerReadError, MAX_TRUSTLINE_ASSETS_PER_CALL, SignerView,
    ThresholdsView, fetch_account, fetch_account_observed, fetch_claimable_balance_entry,
    fetch_data_entry, fetch_trustline_entry, prepare_balance_assets, read_balances,
    validate_balance_read,
};
pub use builder::{Asset, ClassicOpBuilder};
pub use client::{
    ObservedTransaction, PreparedSigningLedgerRead, StellarRpcClient, TransactionStatusView,
};
pub use context::{
    CheckedChain, CheckedWriteContext, Mainnet, MainnetEndpointFlags, MainnetWriteContext,
    NetworkContext, Testnet,
};
pub use endpoint_identity::{
    EndpointIdentity, MUXED_CONTRACT_MIN_PROTOCOL, MainnetOracle, MuxedContractAdmission,
    ReadOracle, SUPPORTED_PROTOCOL_VERSIONS, SigningLedgerObservation, check_protocol_version,
};
pub use fee_bump::{FeeBumpError, build_and_sign_fee_bump};
pub use fee_bump_retry::submit_fee_bump_idempotent;
#[cfg(any(test, feature = "test-loopback"))]
pub use fees::validate_rpc_url_allowing_loopback;
pub use fees::{
    CLASSIC_SINGLE_OPERATION_COUNT, ClassicFeeChoice, ClassicFeeSelection, FeeDistribution,
    FeePercentile, FeeReadCompositionError, FeeStatsView, RpcUrlError, check_built_fee_cap,
    check_classic_fee_cap, check_contract_transfer_fee_cap, classic_fee_source,
    classic_fee_source_for_argument, contract_transfer_fee_cap,
    contract_transfer_fee_cap_for_requirements, fetch_fee_stats, parse_classic_fee_choice,
    read_fee_statistics, resolve_classic_fee_selection, select_signed_classic_fee_cap,
    validate_profile_rpc_url, validate_rpc_url,
};
pub use friendbot::{
    ALLOWED_FRIENDBOT_HOSTS, FriendbotResult, FriendbotUrlError, default_friendbot_url,
    fund_with_friendbot, fund_with_friendbot_unchecked_development, redact_url_userinfo,
    validate_friendbot_url,
};
pub use idempotent_submit::{reconcile_receipt, submit_transaction_idempotent};
pub use keyring::{
    KeyringSignHandle, enrolled_keyring_signer, enrolled_keyring_signer_sync,
    init_platform_keyring_store, read_rpc_credential, rpc_credential_present, signer_from_keyring,
    write_rpc_credential,
};
pub use retry::RetryPolicy;
pub use rpc_endpoint::{
    ReadClientError, ReadEndpoint, build_read_client, is_credential_error, profile_rpc_client,
};
pub use sequence_floor::{
    CATCHUP_MAX_POLLS, CATCHUP_POLL_INTERVAL, SequenceFloorHook,
    fetch_account_with_sequence_catchup,
};
pub use signing::source::{signer_from_env, signer_from_ledger};
pub use signing::wallet::signer_from_wallet;
pub use signing::{
    AuthorizedPayloadError, AuthorizedSorobanAuthPayload, HardwareSigningKey,
    MainnetSorobanAuthPayload, MessagePayload, Signer, SigningKey, SmartAccountAuthDigest,
    SoftwareSigningKey, SorobanAuthPayload, TxSigningPayload, WebAuthnAssertion,
};
pub use simulation_audit::{
    AuthEntryFingerprint, fingerprint_soroban_auth_entries, verify_auth_entries_unchanged,
};
pub use stellar_rpc_client::{GetLedgerEntriesResponse, LedgerEntryResult};
pub mod signed_intent;
pub use signed_intent::{
    AuthSubject, BindFacts, ExposedIntent, IntentBinding, IntentProof, IntentPurpose,
    IntentSubject, NoValueAdmission, PermittedSigning, PlannedPayload, SignedIntentPlan,
    SignerDescriptor, SigningAdmission, SigningPayload, SubjectKind, intent_xdr_hash,
};
pub use submission_record::{
    ApprovalTombstone, AttemptEnd, AuditWriterHandle, OperationAttempt, SubmissionIntent,
    SubmissionOutcome, SubmissionRecorder, WalletSubmissionRecorder, end_operation_attempt,
};
pub use submit::{
    MainnetSubmitGrant, PRE_SEND_BUDGET, PreSendBudget, PreSendStage, RecorderSubmitGrant,
    SentByError, SubmissionResult, SubmissionSignerKind, SubmitGrant, envelope_hash_hex,
    redact_tx_hash, refuse_mainnet_write, submit_authorized_transaction_and_wait,
    submit_transaction_and_wait, submit_transaction_and_wait_sent_by,
};
pub use transaction_record::TransactionRecord;
pub use wasm_hash::{
    ExternalRefExecutable, FetchContractWasmHashError, MalformedEntryReason,
    WasmHashDivergenceError, WasmHashFetch, executable_tag_ledger_key, fetch_contract_wasm_hash,
};
