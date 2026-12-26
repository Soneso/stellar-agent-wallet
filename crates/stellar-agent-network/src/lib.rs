//! Stellar RPC access, account queries, transaction assembly, signing, and
//! submission for the Stellar agent wallet.
//!
//! Uses `stellar-rpc-client` for JSON-RPC transport, and `stellar-baselib` and
//! `stellar_xdr` for classic-operation XDR.
//!
//! # API catalog
//!
//! - [`StellarRpcClient`] provides typed RPC access; [`AccountView`],
//!   [`fetch_account`], and [`read_balances`] provide account and balance queries.
//! - [`ClassicOpBuilder`] and [`builder::Asset`] support transaction assembly;
//!   [`sep29`] checks whether a destination requires a memo.
//! - The [`Signer`] implementations are [`SoftwareSigningKey`],
//!   [`HardwareSigningKey`] for Ledger devices, and [`KeyringSignHandle`] for
//!   keyring-backed signing. [`SigningKey`] aliases [`SoftwareSigningKey`].
//! - [`fund_with_friendbot`] funds accounts through Friendbot.
//! - [`submit_transaction_and_wait`], [`submit_transaction_and_wait_sent_by`],
//!   and [`submit_authorized_transaction_and_wait`] submit transactions and
//!   wait for confirmation.
//! - [`idempotent_submit::submit_transaction_idempotent`] provides
//!   receipt-backed idempotent submission.
//!
//! # Responsibility boundaries
//!
//! - Policy evaluation belongs to `stellar-agent-core`.
//! - Account queries and transaction submission use Stellar RPC.
//! - Smart-account signing orchestration and auth-entry assembly belong to
//!   `stellar-agent-smart-account`; this crate supplies signer primitives.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "mainnet-write")]
const _: () = assert!(
    stellar_agent_core::build_info::MAINNET_WRITE,
    "the mainnet-write feature of stellar-agent-network requires stellar-agent-core/mainnet-write"
);

pub mod account;
pub mod audit_acquisition;
mod blocking_task;
pub mod builder;
pub mod checked;
pub mod client;
pub mod clock;
pub mod context;
pub mod counterparty;
pub mod cross_check;
pub mod endpoint_identity;
pub mod fees;
pub mod friendbot;
pub mod http_body;
pub mod idempotent_submit;
#[cfg(any(test, feature = "test-helpers"))]
pub mod intent_view_test_helpers;
pub mod keyring;
pub mod memo;
pub mod operation_entry;
pub mod operational;
pub mod payment;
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
pub mod simulated_resources;
pub mod simulation_audit;
pub mod submission_flow;
pub mod submission_record;
pub mod submit;
mod transaction_record;
pub mod wasm_hash;

#[cfg(any(test, feature = "test-helpers"))]
pub use counterparty::fetch::build_bounded_https_client;
pub use counterparty::{
    CounterpartyCacheSnapshot, CounterpartyError, CounterpartyKindParseError, CounterpartyResolver,
    MinimalCurrency, MinimalSep1, NoopCounterpartyResolver, StellarTomlBinding,
    StellarTomlResolver, is_valid_ldh_home_domain, parse_minimal_sep1,
};
pub use memo::parse_memo_fields;
pub use policy_state::RecoverySurface;
pub use redact::{
    MAX_SERVER_TEXT_CHARS, escape_server_text, quote_server_text, redact_rpc_error,
    redact_url_authority,
};
pub use stellar_agent_core::classic_address::MUXED_ISSUER_REASON;

pub use account::{
    AccountView, AssetType, AssetView, BASE_RESERVE_STROOPS, BalanceReadCompositionError,
    BalanceReadError, BalanceView, LedgerReadError, MAX_TRUSTLINE_ASSETS_PER_CALL, SignerView,
    ThresholdsView, fetch_account, fetch_claimable_balance_entry, fetch_data_entry,
    fetch_trustline_entry, read_balances,
};
pub use builder::{Asset, ClassicOpBuilder, total_classic_fee};
pub(crate) use client::ObservedTransaction;
pub use client::{PreparedSigningLedgerRead, StellarRpcClient, TransactionStatusView};
pub use context::{
    CheckedChain, CheckedEndpointFlags, CheckedWriteContext, Mainnet, MainnetWriteContext,
    NetworkContext, Testnet,
};
pub use endpoint_identity::{
    EndpointIdentity, MuxedContractAdmission, ReadOracle, SUPPORTED_PROTOCOL_VERSIONS,
    SigningLedgerObservation,
};
#[cfg(any(test, feature = "test-loopback"))]
pub use fees::validate_rpc_url_allowing_loopback;
pub use fees::{
    BUILT_IN_DEFAULT_LABEL, CLASSIC_SINGLE_OPERATION_COUNT, ClassicFeeChoice, ClassicFeeSelection,
    FeeDistribution, FeePercentile, FeeReadCompositionError, FeeStatsView, RpcUrlError,
    check_classic_fee_cap, check_contract_transfer_fee_cap, check_fee_within, classic_fee_source,
    classic_fee_source_for_argument, contract_transfer_fee_cap,
    contract_transfer_fee_cap_for_requirements, default_classic_fee, fetch_fee_stats,
    parse_classic_fee_choice, read_fee_statistics, resolve_classic_fee_selection,
    select_signed_classic_fee_cap, validate_profile_rpc_url, validate_rpc_url,
};
pub use friendbot::{
    FriendbotError, FriendbotResult, FriendbotUrlError, default_friendbot_url, fund_with_friendbot,
    fund_with_friendbot_unchecked_development, redact_url_userinfo, validate_friendbot_url,
};
pub use idempotent_submit::{reconcile_receipt, submit_transaction_idempotent};
pub use keyring::{
    KeyringSignHandle, enrolled_keyring_signer, enrolled_keyring_signer_sync,
    init_platform_keyring_store, read_rpc_credential, rpc_credential_present, signer_from_keyring,
    write_rpc_credential,
};
pub use rpc_endpoint::{ReadClientError, ReadEndpoint, is_credential_error, profile_rpc_client};
pub use sequence_floor::{SequenceFloorHook, fetch_account_with_sequence_catchup};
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
#[cfg(any(test, feature = "test-helpers"))]
pub use signed_intent::intent_xdr_hash;
pub use signed_intent::{
    AuthSubject, BindFacts, ExposedIntent, IntentBinding, IntentProof, IntentPurpose,
    IntentSubject, NoValueAdmission, PermittedSigning, PlannedPayload, SignedIntentPlan,
    SignerDescriptor, SigningAdmission, SigningPayload, SubjectKind,
};
pub use submission_record::{
    ApprovalTombstone, AuditWriterHandle, OperationAttempt, SubmissionIntent, SubmissionOutcome,
    SubmissionRecorder, WalletSubmissionRecorder,
};
pub use submit::{
    MainnetSubmitGrant, PRE_SEND_BUDGET, PreSendBudget, PreSendStage, RecorderSubmitGrant,
    SentByError, SubmissionResult, SubmissionSignerKind, SubmitGrant, envelope_hash_hex,
    redact_tx_hash, refuse_mainnet_write, submit_authorized_transaction_and_wait,
    submit_transaction_and_wait, submit_transaction_and_wait_sent_by,
};
pub use transaction_record::TransactionRecord;
pub use wasm_hash::{
    EntryFetchError, ExternalRefExecutable, FetchContractWasmHashError, MalformedEntryReason,
    WasmHashDivergenceError, WasmHashFetch, contract_instance_ledger_key,
    executable_tag_ledger_key, fetch_contract_wasm_hash, fetch_contract_wasm_hashes,
    fetch_entry_for_key,
};
