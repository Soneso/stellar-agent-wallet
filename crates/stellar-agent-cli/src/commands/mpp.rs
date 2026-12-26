//! Testnet-only sponsored MPP charge CLI.

use std::{
    io,
    path::{Path, PathBuf},
};

use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use stellar_agent_core::profile::{ResolvedProfileName, name::shell_word};
use stellar_agent_core::{
    approval::user_id::process_uid_for_attestation,
    audit_log::{
        AuditEntry, BindingCheck, NewToolInvocation, PolicyDecision, verify::read_bounded,
    },
    envelope::Envelope,
    error::{ValidationError, WalletError},
    policy::v1::ValueClass,
    policy::{Decision, McpToolRegistration, PolicyEngine, ToolDescriptor, ToolValueKind},
    profile::{
        caip2::Caip2,
        schema::{Profile, default_approval_dir},
    },
    regular_file::{FinalLink, read_regular_file},
};
use stellar_agent_mpp::{
    ApprovalDisposition, ChallengeInput, MppAuthorizationStore, MppError, MppErrorCode,
    ReceiptInput, StellarReconciliationRpc, StellarSponsoredRpc,
    absent_state_approval_lookup_error, absent_state_lookup_error, authorization_status,
    mpp_value_effects, parse_receipt, persist_prepared_authorization, prepare_sponsored,
    reconcile_transaction, select_and_validate,
    service::{
        ApprovalStoreOpener, COMMIT_TOOL, CommitError, PREPARE_TOOL, StoredChange,
        commit_with_audit, open_and_verify_approval, open_mpp_approval_store,
        stored_without_audit_row, write_receipt_row, write_settlement_row,
    },
};
use stellar_agent_network::{
    NetworkContext, audit_acquisition, init_platform_keyring_store,
    keyring::{lazy_signer_from_keyring, load_hmac_key_32},
};

use crate::commands::{
    policy_engine::build_v1_policy_engine, value_audit::drain_consent_rows_before_signing,
};
use crate::common::help;
use crate::common::profile_access::{
    ProfileAccessError, ensure_cli_write_supported, load_profile_reconciled,
    profile_access_envelope,
};
use crate::common::render::render_json;
use crate::common::resolve_profile_name;

/// Upper bound on a challenge or receipt input. The help of `--input-stdin` and
/// `--receipt-stdin` names this limit.
const MAX_INPUT_BYTES: u64 = 128 * 1024;
/// Upper bound on a prune reason. The help of `--reason-stdin` names this limit.
const MAX_REASON_BYTES: u64 = 4 * 1024;
/// Upper bound on the settlement reference input: a Stellar transaction hash
/// is 64 hex characters, and the bound leaves room for the surrounding
/// whitespace the command trims. The help of `--reference-stdin` names this
/// limit.
const MAX_REFERENCE_BYTES: u64 = 128;

// The command names that `render_wallet_error` takes.
const AUTHORIZE: &str = "mpp charge authorize";
const STATUS: &str = "mpp authorization status";
const RECORD_RECEIPT: &str = "mpp receipt record";
const RECONCILE: &str = "mpp settlement reconcile";
const PRUNE: &str = "mpp state prune";

/// MPP command group.
#[derive(Debug, Args)]
pub(crate) struct MppArgs {
    /// MPP operation family.
    #[command(subcommand)]
    command: MppCommand,
}

#[derive(Debug, Subcommand)]
enum MppCommand {
    /// Authorize a payment that a service asks for.
    Charge(MppChargeArgs),
    /// Look up authorized payments.
    Authorization(MppAuthorizationArgs),
    /// Record receipts from services.
    Receipt(MppReceiptGroupArgs),
    /// Check payments on the chain.
    Settlement(MppSettlementArgs),
    /// Clean up stored authorizations.
    State(MppStateArgs),
}

#[derive(Debug, Args)]
struct MppChargeArgs {
    #[command(subcommand)]
    command: MppChargeCommand,
}

#[derive(Debug, Subcommand)]
enum MppChargeCommand {
    /// Authorize one payment that a service asks for
    ///
    /// Works on standard testnet only. The answer holds an `authorization_id` and a `credential`:
    /// send the credential to the service, which then collects the payment. The wallet itself sends
    /// no transaction.
    ///
    /// When the rules ask for your approval, the answer has `ok: false`, exit code 1 and an
    /// `approval_id`. Approve it, then run this command again with `--approval-id` instead of the
    /// input.
    ///
    /// The input is JSON with `transport`, the payment requests of the service and the `context` of
    /// your own request. `selected_challenge_id` picks one of several payment requests.
    ///
    /// - `"transport": "http"` has `www_authenticate`, a list of the header values. Its `context`
    ///   has `origin`, `http_method`, `canonical_resource` and, if you have them, `content_digest`
    ///   and `idempotency_key_hash`.
    /// - `"transport": "mcp"` has `challenges`, the list from the error. Its `context` has
    ///   `server_identity`, `operation` (`tool`, `resource` or `prompt`), `target` and
    ///   `params_digest`, the hex SHA-256 of `{"present":true,"value":PARAMETERS}` as RFC 8785 JSON,
    ///   or of `{"present":false}` when the request has no parameters.
    #[command(verbatim_doc_comment)]
    Authorize(MppAuthorizeArgs),
}

/// Arguments for `mpp charge authorize`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("authorization_source")
        .required(true)
        .args(["input_stdin", "input_file", "approval_id"])
))]
#[command(
    after_help = "Example:\n  stellar-agent mpp charge authorize --profile shop --input-file challenge.json"
)]
struct MppAuthorizeArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    profile: Option<String>,
    /// Read the input from stdin, at most 128 KiB. Give this option, `--input-file` or
    /// `--approval-id`.
    #[arg(long, conflicts_with_all = ["input_file", "approval_id"])]
    input_stdin: bool,
    /// Read the input from this file, with the same size limit. It must be a regular file, not a
    /// link.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["input_stdin", "approval_id"])]
    input_file: Option<PathBuf>,
    /// Finish the authorization that you approved under this id; no other input is needed.
    #[arg(long, value_name = "ID", allow_hyphen_values = true, conflicts_with_all = ["input_stdin", "input_file"])]
    approval_id: Option<String>,
}

#[derive(Debug, Args)]
struct MppAuthorizationArgs {
    #[command(subcommand)]
    command: MppAuthorizationCommand,
}

#[derive(Debug, Subcommand)]
enum MppAuthorizationCommand {
    /// Show the state of one authorized payment, without its credential.
    Status(MppStatusArgs),
}

#[derive(Debug, Args)]
struct MppStatusArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    profile: Option<String>,
    #[arg(long, value_name = "ID", help = help::AUTHORIZATION_ID)]
    authorization_id: String,
}

#[derive(Debug, Args)]
struct MppReceiptGroupArgs {
    #[command(subcommand)]
    command: MppReceiptCommand,
}

#[derive(Debug, Subcommand)]
enum MppReceiptCommand {
    /// Store the receipt that a service sent for a payment.
    ///
    /// A receipt is only the word of the service. `mpp settlement reconcile` checks the payment
    /// on the chain.
    ///
    /// An audit error with `state_stored: true` means that the receipt is stored and only its
    /// audit row is not confirmed. When the audit log works again, run the command again with the
    /// same receipt: it changes nothing else and writes the row. Another receipt refuses with
    /// `mpp.receipt_conflict`.
    Record(MppReceiptArgs),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ReceiptTransport {
    Http,
    Mcp,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("receipt_source")
        .required(true)
        .args(["receipt_stdin", "receipt_file"])
))]
struct MppReceiptArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    profile: Option<String>,
    #[arg(long, value_name = "ID", help = help::AUTHORIZATION_ID)]
    authorization_id: String,
    /// How the service sent the receipt: as an HTTP header or in an MCP result.
    #[arg(long)]
    transport: ReceiptTransport,
    /// Read the receipt from stdin, at most 128 KiB. Give this option or `--receipt-file`. For
    /// `http` it is the value of the `Payment-Receipt` header, for `mcp` the JSON receipt
    /// object.
    #[arg(long, conflicts_with = "receipt_file")]
    receipt_stdin: bool,
    /// Read the receipt from this file, with the same size limit. It must be a regular file, not
    /// a link.
    #[arg(long, value_name = "PATH", conflicts_with = "receipt_stdin")]
    receipt_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct MppSettlementArgs {
    #[command(subcommand)]
    command: MppSettlementCommand,
}

#[derive(Debug, Subcommand)]
enum MppSettlementCommand {
    /// Check on the chain that an authorized payment took place.
    ///
    /// The wallet looks up the transaction, compares it with the authorization and stores the
    /// result.
    ///
    /// An audit error with `state_stored: true` means that the result is stored and only its audit
    /// row is not confirmed. `mpp authorization status` shows the result. When the audit log works
    /// again, run the command again to write the row. If the RPC server no longer holds the
    /// transaction, that answers `mpp.reconciliation_unavailable` and the stored result stays.
    Reconcile(MppReconcileArgs),
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("reference_source")
        .required(true)
        .args(["reference_stdin", "reference_file"])
))]
struct MppReconcileArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    profile: Option<String>,
    #[arg(long, value_name = "ID", help = help::AUTHORIZATION_ID)]
    authorization_id: String,
    /// Read the transaction hash from stdin: 64 hex characters, at most 128 bytes with the
    /// spaces around it. Give this option or `--reference-file`.
    #[arg(long, conflicts_with = "reference_file")]
    reference_stdin: bool,
    /// Read the transaction hash from this file, with the same size limit. It must be a regular
    /// file, not a link.
    #[arg(long, value_name = "PATH", conflicts_with = "reference_stdin")]
    reference_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct MppStateArgs {
    #[command(subcommand)]
    command: MppStateCommand,
}

#[derive(Debug, Subcommand)]
enum MppStateCommand {
    /// Delete finished authorizations that expired more than 30 days ago.
    ///
    /// An authorization with the status `indeterminate` stays. An expired one with the status
    /// `authorizing` gets that status and stays too. Any other expired one that nobody settled
    /// counts as finished and is deleted after the 30 days, even if its payment may have happened.
    /// The audit log stores a hash of your reason, not its text.
    Prune(MppPruneArgs),
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("reason_source")
        .required(true)
        .args(["reason_stdin", "reason_file"])
))]
struct MppPruneArgs {
    #[arg(long, help = help::PROFILE_REQUIRED)]
    profile: String,
    /// Read your reason from stdin, at most 4 KiB and not empty. Give this option or
    /// `--reason-file`.
    #[arg(long, conflicts_with = "reason_file")]
    reason_stdin: bool,
    /// Read your reason from this file, with the same size limit. It must be a regular file, not
    /// a link.
    #[arg(long, value_name = "PATH", conflicts_with = "reason_stdin")]
    reason_file: Option<PathBuf>,
}

/// Dispatches the MPP command group.
pub(crate) async fn run(args: MppArgs) -> i32 {
    match args.command {
        MppCommand::Charge(group) => match group.command {
            MppChargeCommand::Authorize(args) => authorize(args).await,
        },
        MppCommand::Authorization(group) => match group.command {
            MppAuthorizationCommand::Status(args) => status(&args),
        },
        MppCommand::Receipt(group) => match group.command {
            MppReceiptCommand::Record(args) => record_receipt(&args),
        },
        MppCommand::Settlement(group) => match group.command {
            MppSettlementCommand::Reconcile(args) => reconcile(args).await,
        },
        MppCommand::State(group) => match group.command {
            MppStateCommand::Prune(args) => prune(&args),
        },
    }
}

async fn authorize(args: MppAuthorizeArgs) -> i32 {
    let resolved = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved.name.clone();
    let profile = match load_profile_reconciled(&resolved) {
        Ok(profile) => profile,
        Err(error) => return render_profile_error(&MppProfileError::Access(error)),
    };
    if let Err(error) = ensure_cli_write_supported(&profile, &profile_name) {
        return render_wallet_error(AUTHORIZE, &error);
    }
    let context = match testnet_context(&profile) {
        Ok(context) => context,
        Err(error) => return render_profile_error(&error),
    };

    let now_ms = match stellar_agent_network::clock::now_ms() {
        Ok(now) => now,
        Err(error) => return render_wallet_error(AUTHORIZE, &error),
    };
    if let Err(error) = init_platform_keyring_store() {
        return render_wallet_error(AUTHORIZE, &error);
    }
    if let Some(approval_id) = args.approval_id.as_deref() {
        let state = match MppAuthorizationStore::open_for_read(
            &profile_name,
            &profile,
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        ) {
            Ok(Some(state)) => state,
            // A profile with no MPP state holds no authorization under any
            // approval, which is the same answer as a store that holds none.
            Ok(None) => return render_error(&absent_state_approval_lookup_error(approval_id)),
            Err(error) => return render_error(&error),
        };
        let record = match state.load_by_approval_nonce(approval_id) {
            Ok(record) => record,
            Err(error) => return render_error(&error),
        };
        return commit_cli(&context, &profile_name, &profile, &state, &record).await;
    }
    // First-use key material is created only after validation, a successful
    // simulation, and the prepare and commit rules.
    prepare_and_authorize_without_state(&context, &args, &profile_name, &profile, now_ms).await
}

async fn prepare_and_authorize_without_state(
    context: &NetworkContext,
    args: &MppAuthorizeArgs,
    profile_name: &str,
    profile: &Profile,
    now_ms: u64,
) -> i32 {
    // `u64::MAX / 1_000` is below `i64::MAX`, so the conversion is exact.
    let now_unix = (now_ms / 1_000).cast_signed();
    let input = match read_authorize_input(args) {
        Ok(input) => input,
        Err(error) => return render_error(&error),
    };
    let selected = match select_and_validate(&input, now_unix) {
        Ok(selected) => selected,
        Err(error) => return render_error(&error),
    };
    let rpc = match context.primary_client() {
        Ok(client) => StellarSponsoredRpc::new(client),
        Err(error) => return render_wallet_error(AUTHORIZE, &error),
    };
    let prepared = match prepare_sponsored(
        selected,
        &profile.mcp_signer_default.account,
        context.network_passphrase(),
        &rpc,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return render_error(&error),
    };
    crate::commands::submission_record::observe_intents(profile, profile_name).await;
    let engine =
        match build_v1_policy_engine("mpp charge", &profile.policy.engine, profile, profile_name) {
            Ok(engine) => engine,
            Err(_) => return render_error(&MppError::state_unavailable()),
        };
    let disposition = match evaluate_policy(
        context,
        engine.as_ref(),
        profile,
        &[PREPARE_TOOL, COMMIT_TOOL],
        &mpp_value_effects(prepared.selected()),
        now_ms,
    ) {
        Ok(disposition) => disposition,
        Err(error) => return render_error(&error),
    };
    let state = match MppAuthorizationStore::open_for_prepare(
        profile_name,
        profile,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    ) {
        Ok(state) => state,
        Err(error) => return render_error(&error),
    };
    let mut approvals = if disposition == ApprovalDisposition::RequireApproval {
        match open_mpp_approval_store(default_approval_dir(), profile_name) {
            Ok(store) => Some(store),
            Err(error) => return render_error(&error),
        }
    } else {
        None
    };
    let uid = match process_uid_for_attestation() {
        Ok(uid) => uid,
        Err(_) => return render_error(&MppError::state_unavailable()),
    };
    let preview = match persist_prepared_authorization(
        profile_name,
        context.network_passphrase(),
        &prepared,
        disposition,
        &uid,
        now_unix,
        &state,
        approvals.as_mut(),
    ) {
        Ok(preview) => preview,
        Err(error) => return render_error(&error),
    };
    if disposition == ApprovalDisposition::RequireApproval {
        render_json(&json!({
            "ok": false,
            "error": {
                "code": "mpp.approval_required",
                "message": "MPP authorization requires operator approval"
            },
            "data": {
                "authorization_id": &preview.authorization_id,
                "approval_id": &preview.approval_id,
                "preview": preview,
            }
        }));
        return 1;
    }
    let record = match state.load(&preview.authorization_id) {
        Ok(record) => record,
        Err(error) => return render_error(&error),
    };
    commit_cli(context, profile_name, profile, &state, &record).await
}

/// Commits `record` and prints its credential.
///
/// The checks use the time after the observation of open submissions, which
/// waits for the network. The commit reads the clock again right before it
/// starts, because a key store call before it can wait for a person. An older
/// time would let an expired approval pass and the signature outlive the
/// challenge.
async fn commit_cli(
    context: &NetworkContext,
    profile_name: &str,
    profile: &Profile,
    state: &MppAuthorizationStore,
    record: &stellar_agent_mpp::AuthorizationRecord,
) -> i32 {
    crate::commands::submission_record::observe_intents(profile, profile_name).await;
    let now_ms = match stellar_agent_network::clock::now_ms() {
        Ok(now) => now,
        Err(error) => return render_wallet_error(AUTHORIZE, &error),
    };
    let now_unix = (now_ms / 1_000).cast_signed();
    let engine =
        match build_v1_policy_engine("mpp charge", &profile.policy.engine, profile, profile_name) {
            Ok(engine) => engine,
            Err(_) => return render_error(&MppError::state_unavailable()),
        };
    let prepared = match record.prepared_charge() {
        Ok(prepared) => prepared,
        Err(error) => return render_error(&error),
    };
    let disposition = match evaluate_policy(
        context,
        engine.as_ref(),
        profile,
        &[COMMIT_TOOL],
        &mpp_value_effects(prepared.selected()),
        now_ms,
    ) {
        Ok(disposition) => disposition,
        Err(error) => return render_error(&error),
    };
    if disposition == ApprovalDisposition::RequireApproval && record.approval_nonce().is_none() {
        return render_error(&MppError::approval_invalid());
    }
    let open_store = || open_mpp_approval_store(default_approval_dir(), profile_name);
    let mut open_approvals: Option<&ApprovalStoreOpener<'_>> = None;
    let mut approval_key = None;
    if record.approval_nonce().is_some() {
        open_approvals = Some(&open_store);
        approval_key = match load_mpp_attestation_key(profile, profile_name) {
            Ok(key) => Some(key),
            Err(_) => return render_error(&MppError::approval_invalid()),
        };
    }
    let binding = stellar_agent_core::approval::AttestationBinding::new(
        profile_name,
        context.chain_id.caip2_str(),
    );
    if let Err(error) = open_and_verify_approval(
        state,
        open_approvals,
        approval_key.as_deref(),
        &binding,
        record.authorization_id(),
        now_unix,
    ) {
        return render_error(&error);
    }
    // The approval has been read. Acquiring the keyed writer drains the audit
    // outbox at open, so a consent row `stellar-agent approve` queued for this
    // charge is in the log before the signing key loads, unless the drain
    // defers the batch. Fail closed: a refused drain stops the signing.
    if let Err(error) = drain_consent_rows_before_signing(profile, profile_name) {
        return render_wallet_error(AUTHORIZE, &error);
    }
    // The identity record must serve this profile before the lazy handle can
    // read the seed at the signing call. MPP runs on testnet only.
    if let Err(error) =
        stellar_agent_network::keyring::read_and_check_signer_binding(profile_name, profile, None)
    {
        return render_wallet_error(AUTHORIZE, &error);
    }
    let signer = match lazy_signer_from_keyring(
        &profile.mcp_signer_default,
        &profile.mcp_signer_default.account,
    ) {
        Ok(signer) => signer,
        Err(_) => return render_error(&MppError::signing_failed()),
    };
    let rpc = match context.primary_client() {
        Ok(client) => StellarSponsoredRpc::new(client),
        Err(error) => return render_wallet_error(AUTHORIZE, &error),
    };
    let descriptor = policy_descriptor(context, COMMIT_TOOL);
    let commit_ms = match stellar_agent_network::clock::now_ms() {
        Ok(now) => now,
        Err(error) => return render_wallet_error(AUTHORIZE, &error),
    };
    match commit_with_audit(
        state,
        open_approvals,
        approval_key.as_deref(),
        &binding,
        record.authorization_id(),
        (commit_ms / 1_000).cast_signed(),
        context.network_passphrase(),
        &signer,
        &rpc,
        engine.as_ref(),
        &descriptor,
        profile,
        profile_name,
        BindingCheck::Enforce,
    )
    .await
    {
        Ok(credential) => {
            render_json(&Envelope::ok(json!({
                "authorization_id": record.authorization_id(),
                "credential": credential,
            })));
            0
        }
        Err(CommitError::Wallet(wallet_error)) => render_wallet_error(AUTHORIZE, &wallet_error),
        Err(CommitError::Mpp(error)) => render_error(&error),
    }
}

fn status(args: &MppStatusArgs) -> i32 {
    let resolved = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved.name.clone();
    let (profile, _context) = match load_testnet_profile(&resolved) {
        Ok(profile) => profile,
        Err(error) => return render_profile_error(&error),
    };
    let now_ms = match stellar_agent_network::clock::now_ms() {
        Ok(now) => now,
        Err(error) => return render_wallet_error(STATUS, &error),
    };
    if let Err(error) = init_platform_keyring_store() {
        return render_wallet_error(STATUS, &error);
    }
    let state = match MppAuthorizationStore::open_for_read(
        &profile_name,
        &profile,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    ) {
        Ok(Some(state)) => state,
        // A profile that has never prepared a charge holds no authorization
        // under any identifier, the store's own answer for an unknown one.
        Ok(None) => return render_error(&absent_state_lookup_error(&args.authorization_id)),
        Err(error) => return render_error(&error),
    };
    let now_unix = (now_ms / 1_000).cast_signed();
    match authorization_status(&state, &args.authorization_id, now_unix) {
        Ok(view) => {
            render_json(&Envelope::ok(view));
            0
        }
        Err(error) => render_error(&error),
    }
}

fn record_receipt(args: &MppReceiptArgs) -> i32 {
    let resolved = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved.name.clone();
    let (profile, _context) = match load_testnet_profile(&resolved) {
        Ok(profile) => profile,
        Err(error) => return render_profile_error(&error),
    };
    let now_ms = match stellar_agent_network::clock::now_ms() {
        Ok(now) => now,
        Err(error) => return render_wallet_error(RECORD_RECEIPT, &error),
    };
    if let Err(error) = init_platform_keyring_store() {
        return render_wallet_error(RECORD_RECEIPT, &error);
    }
    let bytes = match read_selected_input(args.receipt_file.as_deref(), MAX_INPUT_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => return render_error(&error),
    };
    let input = match args.transport {
        ReceiptTransport::Http => match String::from_utf8(bytes) {
            Ok(value) => ReceiptInput::Http {
                value: value.trim().to_owned(),
            },
            Err(_) => return render_error(&receipt_error()),
        },
        ReceiptTransport::Mcp => match stellar_agent_mpp::json::parse_strict_json(&bytes) {
            Ok(receipt) => ReceiptInput::Mcp { receipt },
            Err(error) => return render_error(&error),
        },
    };
    let receipt = match parse_receipt(&input) {
        Ok(receipt) => receipt,
        Err(error) => return render_error(&error),
    };
    let state = match MppAuthorizationStore::open_for_read(
        &profile_name,
        &profile,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    ) {
        Ok(Some(state)) => state,
        Ok(None) => return render_error(&absent_state_lookup_error(&args.authorization_id)),
        Err(error) => return render_error(&error),
    };
    let now_unix = (now_ms / 1_000).cast_signed();
    let record = match state.record_receipt(&args.authorization_id, &receipt, now_unix) {
        Ok(record) => record,
        Err(error) => return render_error(&error),
    };
    if let Err(error) = write_receipt_row(
        &profile,
        &profile_name,
        BindingCheck::Enforce,
        &args.authorization_id,
        &receipt,
        &input,
    ) {
        render_json(&stored_without_audit_row(
            &error,
            &args.authorization_id,
            StoredChange::Receipt {
                reconcile: &format!(
                    "`{}` with the transaction hash in `--reference-stdin` or `--reference-file`",
                    authorization_command(RECONCILE, &args.authorization_id, &profile_name)
                ),
            },
        ));
        return 1;
    }
    render_json(&Envelope::ok(json!({
        "authorization_id": record.authorization_id(),
        "status": record.status(),
        "receipt_observed": true,
        "ledger_settlement": "unknown",
    })));
    0
}

/// `command`, one of the names above, for a stored authorization of `profile_name`.
fn authorization_command(command: &str, authorization_id: &str, profile_name: &str) -> String {
    format!(
        "stellar-agent {command} --authorization-id {authorization_id} --profile {}",
        shell_word(profile_name)
    )
}

async fn reconcile(args: MppReconcileArgs) -> i32 {
    let resolved = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved.name.clone();
    let (profile, context) = match load_testnet_profile(&resolved) {
        Ok(profile) => profile,
        Err(error) => return render_profile_error(&error),
    };

    let now_ms = match stellar_agent_network::clock::now_ms() {
        Ok(now) => now,
        Err(error) => return render_wallet_error(RECONCILE, &error),
    };
    if let Err(error) = init_platform_keyring_store() {
        return render_wallet_error(RECONCILE, &error);
    }
    let reference = match read_selected_input(args.reference_file.as_deref(), MAX_REFERENCE_BYTES) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(value) => value.trim().to_owned(),
            Err(_) => return render_error(&reconciliation_error()),
        },
        Err(error) => return render_error(&error),
    };
    let state = match MppAuthorizationStore::open_for_read(
        &profile_name,
        &profile,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    ) {
        Ok(Some(state)) => state,
        Ok(None) => return render_error(&absent_state_lookup_error(&args.authorization_id)),
        Err(error) => return render_error(&error),
    };
    let rpc = match context.primary_client() {
        Ok(client) => StellarReconciliationRpc::new(client),
        Err(error) => return render_wallet_error(RECONCILE, &error),
    };
    let now_unix = (now_ms / 1_000).cast_signed();
    let result =
        match reconcile_transaction(&state, &args.authorization_id, &reference, now_unix, &rpc)
            .await
        {
            Ok(result) => result,
            Err(error) => return render_error(&error),
        };
    if let Err(error) =
        write_settlement_row(&profile, &profile_name, BindingCheck::Enforce, &result)
    {
        render_json(&stored_without_audit_row(
            &error,
            &args.authorization_id,
            StoredChange::LedgerOutcome {
                status: &format!(
                    "`{}`",
                    authorization_command(STATUS, &args.authorization_id, &profile_name)
                ),
            },
        ));
        return 1;
    }
    render_json(&Envelope::ok(result));
    0
}

fn prune(args: &MppPruneArgs) -> i32 {
    let (profile, context) =
        match load_testnet_profile(&ResolvedProfileName::from_flag(&args.profile)) {
            Ok(profile) => profile,
            Err(error) => return render_profile_error(&error),
        };

    let now_ms = match stellar_agent_network::clock::now_ms() {
        Ok(now) => now,
        Err(error) => return render_wallet_error(PRUNE, &error),
    };
    let reason = match read_selected_input(args.reason_file.as_deref(), MAX_REASON_BYTES) {
        Ok(reason) => reason,
        Err(error) => return render_error(&error),
    };
    if reason.trim_ascii().is_empty() {
        return render_wallet_error(
            PRUNE,
            &WalletError::Validation(ValidationError::EmptyInput {
                field: "--reason-stdin or --reason-file",
            }),
        );
    }
    if let Err(error) = init_platform_keyring_store() {
        return render_wallet_error(PRUNE, &error);
    }
    let state = match MppAuthorizationStore::open_for_read(
        &args.profile,
        &profile,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    ) {
        Ok(state) => state,
        Err(error) => return render_error(&error),
    };
    let reason_sha256 = hex::encode(Sha256::digest(&reason));
    let mut audit = NewToolInvocation::new(
        "stellar_mpp_state_prune",
        context.chain_id.caip2_str(),
        vec!["profile".to_owned(), "reason_sha256".to_owned()],
        PolicyDecision::Allow,
        uuid::Uuid::new_v4().to_string(),
    );
    audit.decision_reason = Some(format!("reason_sha256={reason_sha256}"));
    if let Err(error) = audit_acquisition::write_strict(
        &profile,
        &args.profile,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
        AuditEntry::new_tool_invocation(audit),
    ) {
        return render_wallet_error(PRUNE, &error);
    }
    // The maintenance request is recorded before the outcome is known, so the
    // audit trail carries the operator's reason whether or not there was
    // anything to prune. A profile with no MPP state prunes nothing, which is
    // the same result as pruning a store holding no removable record.
    let pruned = match state {
        Some(state) => match state.prune((now_ms / 1_000).cast_signed()) {
            Ok(pruned) => pruned,
            Err(error) => return render_error(&error),
        },
        None => 0,
    };
    render_json(&Envelope::ok(json!({
        "profile": args.profile,
        "pruned": pruned,
        "reason_sha256": reason_sha256,
    })));
    0
}

fn evaluate_policy(
    context: &NetworkContext,
    engine: &dyn PolicyEngine,
    profile: &Profile,
    tool_names: &[&'static str],
    effects: &stellar_agent_core::policy::v1::ValueEffects,
    now_ms: u64,
) -> Result<ApprovalDisposition, MppError> {
    let mut disposition = ApprovalDisposition::Allow;
    for &tool_name in tool_names {
        let descriptor = policy_descriptor(context, tool_name);
        let evaluation = engine
            .evaluate_with_value_full(
                &descriptor,
                &json!({}),
                profile,
                ValueClass::Value(effects.clone()),
                None,
                None,
                None,
                None,
                None,
                now_ms,
            )
            .map_err(|_| MppError::state_unavailable())?;
        match evaluation.decision {
            Decision::Allow => {}
            Decision::RequireApproval(_) => disposition = ApprovalDisposition::RequireApproval,
            Decision::Deny(_) => {
                return Err(MppError::new(
                    MppErrorCode::ApprovalInvalid,
                    "MPP authorization was denied by operator policy",
                ));
            }
            _ => return Err(MppError::state_unavailable()),
        }
    }
    Ok(disposition)
}

fn policy_descriptor(context: &NetworkContext, tool_name: &'static str) -> ToolDescriptor {
    let registration = McpToolRegistration {
        name: tool_name,
        destructive_hint: true,
        read_only_hint: false,
        chain_id_required: true,
        value_kind: ToolValueKind::MovesValue,
    };
    let mut descriptor = ToolDescriptor::from_registration(&registration);
    descriptor.chain_id = context.chain_id.caip2_str().to_owned();
    descriptor
}

/// Why MPP could not obtain a usable profile.
///
/// A failure of the profile step is about the operator's configuration and not
/// about MPP state, so it keeps its own cause instead of
/// `MppError::state_unavailable()`. A profile file that is a copy of another
/// profile needs another remedy than an MPP store that cannot be used.
enum MppProfileError {
    /// The profile could not be loaded, or names a different profile.
    Access(ProfileAccessError),
    /// The profile loaded but does not target testnet.
    Network(MppError),
}

fn load_testnet_profile(
    resolved: &ResolvedProfileName,
) -> Result<(Profile, NetworkContext), MppProfileError> {
    let profile = load_profile_reconciled(resolved).map_err(MppProfileError::Access)?;
    let context = testnet_context(&profile)?;
    Ok((profile, context))
}

fn testnet_context(profile: &Profile) -> Result<NetworkContext, MppProfileError> {
    let context = NetworkContext::from_profile(profile);
    if context.chain_id != Caip2::Testnet {
        return Err(MppProfileError::Network(MppError::network_forbidden()));
    }
    Ok(context)
}

/// Renders an [`MppProfileError`] and returns the CLI exit code.
///
/// The access arm keeps the profile subsystem's own wire code (including
/// `profile.name_mismatch`), so an agent can tell a mistyped or copied profile
/// apart from an MPP state failure.
fn render_profile_error(error: &MppProfileError) -> i32 {
    match error {
        MppProfileError::Access(e) => {
            render_json(&profile_access_envelope(e));
            1
        }
        MppProfileError::Network(e) => render_error(e),
    }
}

fn read_authorize_input(args: &MppAuthorizeArgs) -> Result<ChallengeInput, MppError> {
    let bytes = read_selected_input(args.input_file.as_deref(), MAX_INPUT_BYTES)?;
    let value = stellar_agent_mpp::json::parse_strict_json(&bytes)?;
    serde_json::from_value(value).map_err(|_| {
        MppError::new(
            MppErrorCode::ChallengeInvalid,
            "invalid tagged MPP challenge input",
        )
    })
}

/// Reads the input source the parser selected: `file` when given, and
/// otherwise stdin.
///
/// Each input's required argument group admits exactly one of its stdin flag
/// and its file flag, so an absent file means the stdin flag was given.
fn read_selected_input(file: Option<&Path>, limit: u64) -> Result<Vec<u8>, MppError> {
    match file {
        Some(path) => bounded_input(read_regular_file(path, FinalLink::Refuse, limit)),
        None => bounded_input(read_bounded(io::stdin().lock(), limit)),
    }
}

/// Names the MPP refusals of a bounded read: a longer input is
/// `mpp.input_too_large`, and an input that cannot be read is
/// `mpp.input_unreadable`.
fn bounded_input<E>(read: Result<Option<Vec<u8>>, E>) -> Result<Vec<u8>, MppError> {
    read.map_err(|_| MppError::input_unreadable())?
        .ok_or_else(MppError::input_too_large)
}

fn render_error(error: &MppError) -> i32 {
    render_json(&error.envelope());
    1
}

/// Loads the attestation key the MPP approval check verifies against.
///
/// A coordinate that names a policy pin, an owner key or the installation's
/// key is refused before the read, and a key equal to the owner public key of
/// `profile` selected as `profile_name` after decoding. The caller renders
/// every failure as the uniform approval refusal, so these refusals are logged
/// here with their code.
fn load_mpp_attestation_key(
    profile: &stellar_agent_core::profile::schema::Profile,
    profile_name: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, WalletError> {
    use stellar_agent_core::approval::attest::ATTESTATION_KEY_FIELD;
    use stellar_agent_core::profile::owner_key;
    let log_refusal = |e: WalletError| {
        if matches!(e, WalletError::Validation(_)) {
            tracing::warn!(
                profile = %profile_name,
                code = %e.code(),
                "mpp: attestation key refused: it names a reserved keyring place or is the owner public key"
            );
        }
        e
    };
    owner_key::refuse_reserved_key_coordinate(&profile.attestation_key_id, ATTESTATION_KEY_FIELD)
        .map_err(log_refusal)?;
    let key = load_hmac_key_32(&profile.attestation_key_id)?;
    owner_key::refuse_owner_public_key(
        key.as_ref(),
        &owner_key::OwnerKeyContext::for_profile(profile_name, profile),
        ATTESTATION_KEY_FIELD,
    )
    .map_err(log_refusal)?;
    Ok(key)
}

/// Renders policy, audit, clock, key store and argument refusals with their
/// wallet code and diagnostic. A policy refusal starts with the name of
/// `command`.
fn render_wallet_error(command: &str, error: &WalletError) -> i32 {
    render_json(&crate::commands::submission_record::error_envelope(
        error, "", command,
    ));
    1
}

const fn receipt_error() -> MppError {
    MppError::new(MppErrorCode::ReceiptInvalid, "invalid MPP receipt")
}

const fn reconciliation_error() -> MppError {
    MppError::new(
        MppErrorCode::ReconciliationUnavailable,
        "ledger reconciliation could not verify the MPP transaction",
    )
}

impl MppArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`] falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"`, the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    ///
    /// `mpp state prune` takes a required `--profile`, so its arm is always
    /// `Some`.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.command {
            MppCommand::Charge(g) => match &g.command {
                MppChargeCommand::Authorize(a) => a.profile.as_deref(),
            },
            MppCommand::Authorization(g) => match &g.command {
                MppAuthorizationCommand::Status(a) => a.profile.as_deref(),
            },
            MppCommand::Receipt(g) => match &g.command {
                MppReceiptCommand::Record(a) => a.profile.as_deref(),
            },
            MppCommand::Settlement(g) => match &g.command {
                MppSettlementCommand::Reconcile(a) => a.profile.as_deref(),
            },
            MppCommand::State(g) => match &g.command {
                MppStateCommand::Prune(a) => Some(a.profile.as_str()),
            },
        }
    }
}

#[cfg(test)]
pub(in crate::commands) mod tests {
    #![allow(
        clippy::expect_used,
        clippy::panic,
        reason = "test fixtures use expect for concise setup"
    )]

    use std::{
        fs,
        sync::{Arc, Mutex},
    };

    use clap::Parser;
    use stellar_agent_core::approval::PendingApprovalStore;
    use stellar_agent_mpp::service::accounting_error;
    use stellar_agent_test_support::rpc_credential::{
        RPC_CREDENTIAL, RPC_CREDENTIAL_HEADER, answer_with_status,
        assert_hides_endpoint_and_credential, carries_rpc_credential, require_rpc_credential,
    };
    use stellar_agent_test_support::signed_envelope::{
        MPP_CHALLENGE_LIFETIME_SECS, MPP_RECEIPT, MPP_SERVER_SEED, MPP_TX_HASH_REDACTED,
        mpp_server_envelope, serve_mpp_settlement, sha256_hex,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::common::render::take_rendered_for_test;

    fn challenge_args(home: &Path, input: &ChallengeInput) -> MppAuthorizeArgs {
        let path = home.join("challenge.json");
        fs::write(&path, serde_json::to_vec(input).expect("input")).expect("write");
        MppAuthorizeArgs {
            profile: None,
            input_stdin: false,
            input_file: Some(path),
            approval_id: None,
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn muxed_contract_challenge_refuses_before_state() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("keyring");
        let input = stellar_agent_mpp::ChallengeInput::Mcp {
            challenges: vec![serde_json::json!({
                "id": "challenge", "realm": "merchant", "method": "stellar", "intent": "charge",
                "expires": stellar_agent_core::timefmt::format_rfc3339_utc(
                    std::time::SystemTime::now() + std::time::Duration::from_secs(300)),
                "request": {
                    "amount": "10", "currency": stellar_strkey::Contract([8; 32]).to_string().as_str(),
                    "recipient": stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string(),
                    "methodDetails": {"network": "stellar:testnet", "feePayer": true}
                }
            })],
            selected_challenge_id: None,
            context: stellar_agent_mpp::McpRequestContext::from_params(
                "merchant",
                stellar_agent_mpp::McpOperationKind::Tool,
                "charge",
                None,
            )
            .expect("context"),
        };
        let mut ordinary = input.clone();
        if let stellar_agent_mpp::ChallengeInput::Mcp { challenges, .. } = &mut ordinary {
            challenges[0]["request"]["recipient"] = serde_json::json!(
                stellar_strkey::ed25519::PublicKey([1; 32])
                    .to_string()
                    .as_str()
            );
        }
        let now = i64::try_from(stellar_agent_core::timefmt::now_unix_ms().expect("clock") / 1000)
            .expect("time");
        stellar_agent_mpp::select_and_validate(&ordinary, now).expect("valid ordinary challenge");
        let args = challenge_args(home.path(), &input);
        let payer = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
        let profile =
            Profile::builder_testnet("svc", payer.as_str(), "nonce-svc", "nonce-acct").build();
        let context = NetworkContext::new(
            "stellar:testnet".parse().expect("chain"),
            crate::common::network::TESTNET_RPC_URL.to_owned(),
        );
        take_rendered_for_test();
        let now_ms = stellar_agent_network::clock::now_ms().expect("clock");
        assert_eq!(
            prepare_and_authorize_without_state(&context, &args, "operator", &profile, now_ms)
                .await,
            1
        );
        assert_eq!(last_rendered()["error"]["code"], "mpp.challenge_invalid");
        assert_eq!(
            std::fs::read_dir(home.path())
                .expect("state")
                .filter(|entry| entry.as_ref().expect("entry").file_name()
                    != stellar_agent_test_support::sandbox::MARKER)
                .count(),
            1
        );
    }

    fn put_raw(entry_ref: &stellar_agent_core::profile::schema::KeyringEntryRef, value: &str) {
        keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
            .expect("entry")
            .set_password(value)
            .expect("plant");
    }

    /// The attestation key loader of `mpp charge` refuses a key equal to the
    /// owner public key in the older form and logs the code at `warn`; the
    /// caller renders the uniform approval refusal. A G-strkey owner value and
    /// an owner-namespace coordinate refuse too. The raw value is never
    /// logged.
    #[test]
    #[serial_test::serial]
    fn the_attestation_loader_refuses_owner_key_forms() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use base64::Engine as _;
        use stellar_agent_core::profile::schema::KeyringEntryRef;
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let name = "mpp-attest-owner";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        let older_form = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x4f_u8; 32]);
        put_raw(&profile.attestation_key_id, &older_form);
        assert!(load_mpp_attestation_key(&profile, name).is_ok());

        put_raw(&KeyringEntryRef::default_owner_key(name), &older_form);
        let mut refused = None;
        let logs = stellar_agent_test_support::with_captured_logs(|| {
            refused = load_mpp_attestation_key(&profile, name).err();
        });
        let err = refused.expect("the owner key refuses");
        assert_eq!(err.code(), "validation.key_matches_owner_public_key");
        assert!(!logs.contains(&older_form), "the raw value is never logged");
        assert!(logs.contains("WARN"), "{logs}");
        assert!(
            logs.contains("validation.key_matches_owner_public_key"),
            "{logs}"
        );

        put_raw(
            &profile.attestation_key_id,
            &stellar_agent_core::profile::owner_key::encode_owner_public_key(&[0x4f; 32]),
        );
        let Err(err) = load_mpp_attestation_key(&profile, name) else {
            panic!("a G-strkey refuses");
        };
        assert!(err.to_string().contains("got 42"), "{err}");

        profile.attestation_key_id = KeyringEntryRef::new("stellar-agent-owner-B", "default");
        let Err(err) = load_mpp_attestation_key(&profile, name) else {
            panic!("an owner coordinate refuses");
        };
        assert_eq!(err.code(), "validation.key_matches_owner_public_key");
    }

    #[test]
    #[serial_test::serial]
    fn testnet_context_derives_the_canonical_passphrase() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = Profile::builder_testnet_named("context", "s", "a", "n", "a")
            .with_noop_engine()
            .build();
        profile.network_passphrase = "not the passphrase".to_owned();
        let context = testnet_context(&profile).ok().expect("testnet context");
        assert_eq!(
            context.network_passphrase(),
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE
        );
    }

    #[test]
    #[serial_test::serial]
    fn testnet_context_refuses_mainnet_with_network_error() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = Profile::builder_mainnet_named(
            "context",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .with_noop_engine()
        .build();
        assert!(matches!(
            testnet_context(&profile),
            Err(MppProfileError::Network(error)) if error.code() == MppError::network_forbidden().code()
        ));
    }

    #[test]
    fn accounting_denial_preserves_the_policy_code() {
        let reason = stellar_agent_core::policy::DenyReason::RateLimitExceeded {
            window: "1m".to_owned(),
            max_calls: 1,
            calls_in_window: 1,
        };
        let refusal = Mutex::new(None);
        let classified = accounting_error(
            stellar_agent_network::policy_state::WindowStoreError::PolicyDenied {
                reason: Box::new(reason),
            },
            &refusal,
        );
        assert!(matches!(
            classified,
            stellar_agent_mpp::BeforeSignError::PolicyRefused(_)
        ));
        let error = refusal
            .lock()
            .expect("refusal lock")
            .take()
            .expect("typed policy refusal");
        assert_eq!(error.code(), "policy.deny.rate_limit_exceeded");
        let failure = accounting_error(
            stellar_agent_network::policy_state::WindowStoreError::Io {
                kind: std::io::ErrorKind::Other,
            },
            &refusal,
        );
        assert!(matches!(
            failure,
            stellar_agent_mpp::BeforeSignError::Accounting(_)
        ));
        assert!(refusal.lock().expect("refusal lock").is_none());
    }

    #[test]
    fn accounting_epoch_refusal_preserves_its_code() {
        use stellar_agent_network::policy_state::WindowStoreError;
        for (error, code) in [
            (
                WindowStoreError::TotalEpochUnavailable {
                    detail: "pin unreadable".to_owned(),
                },
                "policy.total_epoch_unavailable",
            ),
            (
                WindowStoreError::TotalEpochStale,
                "policy.total_epoch_stale",
            ),
            (
                WindowStoreError::TotalEpochRetired,
                "policy.total_epoch_retired",
            ),
        ] {
            let refusal = Mutex::new(None);
            let classified = accounting_error(error, &refusal);
            assert!(matches!(
                classified,
                stellar_agent_mpp::BeforeSignError::PolicyRefused(_)
            ));
            let error = refusal
                .lock()
                .expect("refusal lock")
                .take()
                .expect("typed epoch refusal");
            assert_eq!(error.code(), code);
        }
    }

    #[derive(Parser)]
    struct Harness {
        #[command(flatten)]
        mpp: MppArgs,
    }

    #[test]
    fn parses_hyphen_prefixed_approval_id() {
        let nonce = "-AbCdEfGhIjKlMnOpQrStU";
        let parsed =
            Harness::try_parse_from(["mpp", "charge", "authorize", "--approval-id", nonce])
                .expect("hyphen-prefixed approval id parses");
        let MppCommand::Charge(charge) = parsed.mpp.command else {
            unreachable!("expected charge");
        };
        let MppChargeCommand::Authorize(args) = charge.command;
        assert_eq!(args.approval_id.as_deref(), Some(nonce));

        let parsed = Harness::try_parse_from([
            "mpp",
            "charge",
            "authorize",
            "--approval-id",
            "--input-stdin",
        ])
        .expect("the next token is the approval id");
        let MppCommand::Charge(charge) = parsed.mpp.command else {
            unreachable!("expected charge");
        };
        let MppChargeCommand::Authorize(args) = charge.command;
        assert_eq!(args.approval_id.as_deref(), Some("--input-stdin"));
        assert!(!args.input_stdin);
    }

    #[test]
    fn command_tree_parses_every_public_operation() {
        for args in [
            vec!["mpp", "charge", "authorize", "--input-stdin"],
            vec![
                "mpp",
                "charge",
                "authorize",
                "--approval-id",
                "AAAAAAAAAAAAAAAAAAAAAA",
            ],
            vec![
                "mpp",
                "authorization",
                "status",
                "--authorization-id",
                "mpp_00000000000000000000000000000000",
            ],
            vec![
                "mpp",
                "receipt",
                "record",
                "--authorization-id",
                "mpp_00000000000000000000000000000000",
                "--transport",
                "mcp",
                "--receipt-stdin",
            ],
            vec![
                "mpp",
                "settlement",
                "reconcile",
                "--authorization-id",
                "mpp_00000000000000000000000000000000",
                "--reference-stdin",
            ],
            vec![
                "mpp",
                "state",
                "prune",
                "--profile",
                "default",
                "--reason-stdin",
            ],
        ] {
            Harness::try_parse_from(args).expect("command must parse");
        }
    }

    #[test]
    fn authorize_requires_exactly_one_source() {
        assert!(Harness::try_parse_from(["mpp", "charge", "authorize"]).is_err());
        assert!(
            Harness::try_parse_from([
                "mpp",
                "charge",
                "authorize",
                "--input-stdin",
                "--input-file",
                "challenge.json",
            ])
            .is_err()
        );
    }

    #[test]
    fn bounded_file_reader_accepts_regular_file_and_rejects_oversize() {
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("input.json");
        fs::write(&path, b"{}").expect("write fixture");
        assert_eq!(
            read_selected_input(Some(&path), 2).expect("bounded read"),
            b"{}"
        );
        assert_eq!(
            read_selected_input(Some(&path), 1)
                .expect_err("oversize")
                .code(),
            "mpp.input_too_large"
        );
        assert_eq!(
            bounded_input(read_bounded(&b"{}"[..], 1))
                .expect_err("long stream")
                .code(),
            "mpp.input_too_large"
        );
    }

    #[test]
    fn a_stream_that_fails_is_an_unreadable_input() {
        struct Failing;
        impl io::Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("stream fault"))
            }
        }
        assert_eq!(
            bounded_input(read_bounded(Failing, 1))
                .expect_err("failing stream")
                .code(),
            "mpp.input_unreadable"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_file_reader_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new().expect("tempdir");
        let target = directory.path().join("target.json");
        let link = directory.path().join("link.json");
        fs::write(&target, b"{}").expect("write fixture");
        symlink(&target, &link).expect("symlink");
        assert_eq!(
            read_selected_input(Some(&link), 2)
                .expect_err("link")
                .code(),
            "mpp.input_unreadable"
        );
    }

    /// A home that holds the profile `name` alone, and an installed key store.
    fn saved_profile(
        name: &str,
    ) -> (
        stellar_agent_test_support::sandbox::StateSandbox,
        stellar_agent_test_support::StellarAgentHomeGuard,
    ) {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        let guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let payer = g_strkey([0x6a; 32]);
        let profile = stage_profile(name, &payer, home.path(), "http://127.0.0.1:1");
        stellar_agent_core::profile::loader::save(name, &profile).expect("save profile");
        (home, guard)
    }

    /// No key store is installed and the environment names none, while the
    /// guards live.
    fn no_key_store() -> (
        stellar_agent_test_support::keyring_mock::DefaultStoreGuard,
        crate::common::test_support::EnvGuard,
    ) {
        (
            stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared(),
            crate::common::test_support::EnvGuard::cleared(
                stellar_agent_headless_keyring::BACKEND_ENV_VAR.to_owned(),
            ),
        )
    }

    /// Runs `mpp` with `args` and returns the error of its one envelope.
    async fn refusal(args: &[&str]) -> serde_json::Value {
        let args = std::iter::once("mpp").chain(args.iter().copied());
        take_rendered_for_test();
        let parsed = Harness::try_parse_from(args).expect("command parses");
        assert_eq!(run(parsed.mpp).await, 1);
        let rendered = take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        rendered[0]["error"].clone()
    }

    const AUTHORIZATION: &str = "mpp_00000000000000000000000000000000";

    /// `prune` and `reconcile` name the fault of their input file, and an empty
    /// reason of `prune`, without a change to the wallet. `prune` reads its
    /// reason before it opens a key store: none is available here.
    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn an_input_fault_names_the_input_and_changes_nothing() {
        let (home, _guard) = saved_profile("input-fault");
        let inputs = TempDir::new().expect("tempdir");
        let path = |name: &str| inputs.path().join(name);
        fs::write(path("target"), b"reason").expect("write fixture");
        std::os::unix::fs::symlink(path("target"), path("link")).expect("symlink");
        let longest = usize::try_from(MAX_REASON_BYTES.max(MAX_REFERENCE_BYTES)).expect("limit");
        fs::write(path("long"), vec![b'a'; longest + 1]).expect("write fixture");
        fs::write(path("empty"), b"").expect("write fixture");
        fs::write(path("blank"), b" \t\r\n").expect("write fixture");
        let before = crate::common::test_support::tree(home.path());

        const UNREADABLE: (&str, &str) = (
            "mpp.input_unreadable",
            "MPP input is missing, a link, no regular file, or unreadable",
        );
        const TOO_LARGE: (&str, &str) = ("mpp.input_too_large", "MPP input exceeds the size limit");
        const EMPTY: (&str, &str) = (
            "validation.empty_input",
            "`--reason-stdin or --reason-file` must not be empty",
        );
        for (name, prune, reconcile) in [
            ("missing", UNREADABLE, Some(UNREADABLE)),
            ("link", UNREADABLE, Some(UNREADABLE)),
            ("long", TOO_LARGE, Some(TOO_LARGE)),
            ("empty", EMPTY, None),
            ("blank", EMPTY, None),
        ] {
            let file = path(name);
            let file = file.to_str().expect("UTF-8 path");
            let assert_error = |error: &serde_json::Value, (code, text): (&str, &str)| {
                assert_eq!(error["code"], code, "{name}: {error}");
                assert_eq!(error["message"], text, "{name}");
            };
            let pruned = {
                let _none = no_key_store();
                refusal(&[
                    "state",
                    "prune",
                    "--profile",
                    "input-fault",
                    "--reason-file",
                    file,
                ])
                .await
            };
            assert_error(&pruned, prune);
            if let Some(expected) = reconcile {
                let reconciled = refusal(&[
                    "settlement",
                    "reconcile",
                    "--profile",
                    "input-fault",
                    "--authorization-id",
                    AUTHORIZATION,
                    "--reference-file",
                    file,
                ])
                .await;
                assert_error(&reconciled, expected);
            }
        }
        assert_eq!(crate::common::test_support::tree(home.path()), before);
    }

    /// A key store that does not open is named by its own code in every
    /// command.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_key_store_that_does_not_open_keeps_its_own_code() {
        let (_home, _guard) = saved_profile("no-store");
        let inputs = TempDir::new().expect("tempdir");
        let reason = inputs.path().join("reason.txt");
        fs::write(&reason, b"housekeeping").expect("write fixture");
        let reason = reason.to_str().expect("UTF-8 path");
        let _none = no_key_store();
        let authorization = ["--authorization-id", AUTHORIZATION];
        for command in [
            &[
                "charge",
                "authorize",
                "--approval-id",
                "AAAAAAAAAAAAAAAAAAAAAA",
            ][..],
            &[&["authorization", "status"][..], &authorization].concat(),
            &[
                &[
                    "receipt",
                    "record",
                    "--transport",
                    "http",
                    "--receipt-stdin",
                ][..],
                &authorization,
            ]
            .concat(),
            &[
                &["settlement", "reconcile", "--reference-stdin"][..],
                &authorization,
            ]
            .concat(),
            &["state", "prune", "--reason-file", reason],
        ] {
            let error = refusal(&[command, &["--profile", "no-store"]].concat()).await;
            assert_eq!(
                error["code"], "auth.keyring_platform_error",
                "{command:?}: {error}"
            );
            let message = error["message"].as_str().expect("message");
            assert!(
                message.starts_with("keyring operation failed: "),
                "{command:?}: {message}"
            );
        }
    }

    // ── Sponsored commit: withheld stages and the queued consent row ─────────

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use stellar_xdr::{
        AccountId, HostFunction, Limits, OperationBody, PublicKey as XdrPublicKey, ReadXdr,
        ScAddress, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials,
        TransactionEnvelope, Uint256, VecM, WriteXdr,
    };

    const CONTRACT: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
    const RECIPIENT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
    const TRANSACTION_DATA: &str = "AAAAAAAAAAIAAAAGAAAAAcwD/nT9D7Dc2LxRdab+2vEUF8B+XoN7mQW21oxPT8ALAAAAFAAAAAEAAAAHy8vNUZ8vyZ2ybPHW0XbSrRtP7gEWsJ6zDzcfY9P8z88AAAABAAAABgAAAAHMA/50/Q+w3Ni8UXWm/trxFBfAfl6De5kFttaMT0/ACwAAABAAAAABAAAAAgAAAA8AAAAHQ291bnRlcgAAAAASAAAAAAAAAAAg4dbAxsGAGICfBG3iT2cKGYQ6hK4sJWzZ6or1C5v6GAAAAAEAHfKyAAAFiAAAAIgAAAAAAAAAAw==";
    const SIGNER_SERVICE: &str = "cli-mpp-stage-svc";

    /// The latest ledger that [`Simulate`] reports.
    const LATEST_LEDGER: u32 = 1_000;

    /// Endpoint for the sponsored charge: it reports [`LATEST_LEDGER`], the
    /// unsigned simulate is answered with the payer's authorization entry, the
    /// signed one by `on_signed` and then, unless `fail_signed`, with no
    /// entries.
    struct Simulate {
        payer: ScAddress,
        fail_signed: bool,
        on_signed: Option<Arc<dyn Fn() + Send + Sync>>,
        signed: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl wiremock::Respond for Simulate {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).expect("JSON-RPC body");
            let id = body["id"].clone();
            if body["method"] == "getLatestLedger" {
                return wiremock::ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": id,
                    "result": {"id": "ab".repeat(32), "protocolVersion": 27, "sequence": LATEST_LEDGER},
                }));
            }
            let envelope = TransactionEnvelope::from_xdr_base64(
                body["params"]["transaction"].as_str().expect("envelope"),
                Limits::none(),
            )
            .expect("decodable envelope");
            let TransactionEnvelope::Tx(transaction) = envelope else {
                unreachable!("v1 envelope");
            };
            let OperationBody::InvokeHostFunction(host) = transaction.tx.operations[0].body.clone()
            else {
                unreachable!("invoke host function");
            };
            let HostFunction::InvokeContract(invoke) = host.host_function else {
                unreachable!("contract invocation");
            };
            let auth = if host.auth.is_empty() {
                vec![
                    SorobanAuthorizationEntry {
                        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                            address: self.payer.clone(),
                            nonce: 7,
                            signature_expiration_ledger: 0,
                            signature: ScVal::Void,
                        }),
                        root_invocation: SorobanAuthorizedInvocation {
                            function: SorobanAuthorizedFunction::ContractFn(invoke),
                            sub_invocations: VecM::default(),
                        },
                    }
                    .to_xdr_base64(Limits::none())
                    .expect("entry encodes"),
                ]
            } else {
                self.signed
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Some(hook) = &self.on_signed {
                    hook();
                }
                if self.fail_signed {
                    return wiremock::ResponseTemplate::new(200).set_body_json(json!({
                        "jsonrpc": "2.0", "id": id,
                        "result": {"error": "re-simulation trapped", "latestLedger": LATEST_LEDGER},
                    }));
                }
                Vec::new()
            };
            wiremock::ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0", "id": id,
                "result": {
                    "transactionData": TRANSACTION_DATA,
                    "minResourceFee": "1000",
                    "results": [{
                        "auth": auth,
                        "xdr": ScVal::Void.to_xdr_base64(Limits::none()).expect("void"),
                    }],
                    "latestLedger": LATEST_LEDGER,
                },
            }))
        }
    }

    fn g_strkey(seed: [u8; 32]) -> String {
        stellar_strkey::ed25519::PublicKey(
            ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes(),
        )
        .to_string()
        .to_string()
    }

    fn payer_address(payer: &str) -> ScAddress {
        let key = stellar_strkey::ed25519::PublicKey::from_string(payer).expect("G-strkey");
        ScAddress::Account(AccountId(XdrPublicKey::PublicKeyTypeEd25519(Uint256(
            key.0,
        ))))
    }

    fn sponsored_challenge(round: u8) -> ChallengeInput {
        let request = json!({
            "amount": "10000000",
            "currency": CONTRACT,
            "methodDetails": {"feePayer": true, "network": "stellar:testnet"},
            "recipient": RECIPIENT,
        });
        let encoded = URL_SAFE_NO_PAD
            .encode(stellar_agent_mpp::json::canonical_json(&request).expect("canonical request"));
        let expires_unix = stellar_agent_network::clock::now_ms().expect("clock") / 1_000
            + MPP_CHALLENGE_LIFETIME_SECS;
        let expires = stellar_agent_core::timefmt::format_rfc3339_utc(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(expires_unix),
        );
        ChallengeInput::Http {
            www_authenticate: vec![format!(
                "Payment id=\"cli-challenge-{round}\", realm=\"merchant.example\", \
                 method=\"stellar\", intent=\"charge\", request={encoded}, \
                 expires=\"{expires}\""
            )],
            selected_challenge_id: None,
            context: stellar_agent_mpp::HttpRequestContext::new(
                "https://merchant.example",
                "POST",
                &format!("https://merchant.example/cli/{round}"),
                None,
                None,
            )
            .expect("request context"),
        }
    }

    /// A testnet profile for `name` with an audit key and its log in `dir`.
    pub(in crate::commands) fn stage_profile(
        name: &str,
        payer: &str,
        dir: &Path,
        rpc_url: &str,
    ) -> Profile {
        let mut profile =
            Profile::builder_testnet_named(name, SIGNER_SERVICE, payer, "n-svc", "n-acct")
                .with_noop_engine()
                .build();
        profile.rpc_url = rpc_url.to_owned();
        profile.audit_log_path = dir.join("audit").join(format!("{name}.jsonl"));
        let coord = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&coord.service, &coord.account)
            .expect("Entry::new")
            .set_password(&URL_SAFE_NO_PAD.encode([0x29_u8; 32]))
            .expect("seed audit key");
        profile
    }

    /// Prepares one sponsored charge for `profile`, with the RPC client the
    /// commands build from it, and returns its stored record. An approval is
    /// pending when `approvals` is supplied.
    async fn prepare_charge(
        profile: &Profile,
        name: &str,
        challenge: &ChallengeInput,
        approvals: Option<&mut PendingApprovalStore>,
    ) -> (
        MppAuthorizationStore,
        stellar_agent_mpp::AuthorizationRecord,
    ) {
        let now = (stellar_agent_network::clock::now_ms().expect("clock") / 1_000).cast_signed();
        let selected = select_and_validate(challenge, now).expect("challenge");
        let context = testnet_context(profile).ok().expect("context");
        let rpc = StellarSponsoredRpc::new(context.primary_client().expect("RPC"));
        let prepared = prepare_sponsored(
            selected,
            &profile.mcp_signer_default.account,
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            &rpc,
        )
        .await
        .expect("prepare");
        let state = MppAuthorizationStore::open_for_prepare(
            name,
            profile,
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .expect("state");
        let disposition = if approvals.is_some() {
            ApprovalDisposition::RequireApproval
        } else {
            ApprovalDisposition::Allow
        };
        let preview = persist_prepared_authorization(
            name,
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            &prepared,
            disposition,
            &process_uid_for_attestation().expect("uid"),
            now,
            &state,
            approvals,
        )
        .expect("persist");
        let record = state.load(&preview.authorization_id).expect("record");
        (state, record)
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn prune_writes_nothing_when_the_clock_cannot_be_read() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let name = "prune-clock";
        let payer = g_strkey([0x6a; 32]);
        let profile = stage_profile(name, &payer, home.path(), "http://127.0.0.1:1");
        stellar_agent_core::profile::loader::save(name, &profile).expect("save profile");
        let reason_file = home.path().join("reason.txt");
        fs::write(&reason_file, b"housekeeping").expect("reason");
        let args = MppPruneArgs {
            profile: name.to_owned(),
            reason_stdin: false,
            reason_file: Some(reason_file),
        };
        take_rendered_for_test();
        let clock = stellar_agent_network::clock::set_clock_error_for_test();
        assert_eq!(prune(&args), 1);
        assert_eq!(last_rendered()["error"]["code"], "wallet.clock_error");
        assert!(log_rows(&profile).is_empty());
        assert!(!home.path().join("mpp").exists());
        drop(clock);
        assert_eq!(prune(&args), 0, "only the clock stopped the command");
        assert!(!log_rows(&profile).is_empty());
    }

    fn log_rows(profile: &Profile) -> Vec<serde_json::Value> {
        stellar_agent_test_support::read_or_empty(&profile.audit_log_path)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("JSON row"))
            .collect()
    }

    /// The single row of `kind` in the log.
    fn single_row(profile: &Profile, kind: &str) -> serde_json::Value {
        let rows = log_rows(profile);
        let matching: Vec<_> = rows.iter().filter(|row| row["kind"] == kind).collect();
        assert_eq!(matching.len(), 1, "one {kind} row: {rows:?}");
        matching[0].clone()
    }

    /// Asserts the withheld row of a charge that failed after its booking.
    fn assert_withheld_after_booking(
        profile: &Profile,
        record: &stellar_agent_mpp::AuthorizationRecord,
        stage: &str,
        key_access_began: bool,
    ) {
        let row = single_row(profile, "mpp_authorization_withheld");
        assert_eq!(row["failure_stage"], stage);
        assert_eq!(row["key_access_began"], key_access_began);
        assert_eq!(row["policy_budget_consumed"], true);
        assert_eq!(
            row["authorization_id_hash"],
            sha256_hex(record.authorization_id().as_bytes())
        );
        assert_eq!(row["fingerprint_hash"], hex::encode(record.fingerprint()));
    }

    /// Drains the rendered envelopes and returns the last one.
    fn last_rendered() -> serde_json::Value {
        take_rendered_for_test().pop().expect("command envelope")
    }

    /// A policy refusal starts with the name of the command that ran.
    #[test]
    fn a_policy_refusal_names_its_command() {
        let error = WalletError::PolicyDenied {
            reason: Box::new(stellar_agent_core::policy::DenyReason::EvaluationError {
                detail: "fixture".to_owned(),
            }),
        };
        for command in [AUTHORIZE, RECONCILE] {
            assert_eq!(render_wallet_error(command, &error), 1);
            assert_eq!(
                last_rendered()["error"]["message"],
                format!("{command} operation denied by operator policy: fixture")
            );
        }
    }

    /// Commits `record` under the current clock and returns the exit code.
    async fn commit(
        profile: &Profile,
        name: &str,
        state: &MppAuthorizationStore,
        record: &stellar_agent_mpp::AuthorizationRecord,
    ) -> i32 {
        let context = testnet_context(profile).ok().expect("context");
        commit_cli(&context, name, profile, state, record).await
    }

    struct StageCase {
        _guard: stellar_agent_test_support::StellarAgentHomeGuard,
        _home: stellar_agent_test_support::sandbox::StateSandbox,
        _mock: wiremock::MockServer,
        profile: Profile,
        signed: Arc<std::sync::atomic::AtomicUsize>,
    }

    async fn stage_case(
        name: &str,
        seed: [u8; 32],
        seed_secret: bool,
        configure: impl FnOnce(&mut Simulate, &Path),
    ) -> StageCase {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("test home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let payer = g_strkey(seed);
        if seed_secret {
            keyring_core::Entry::new(SIGNER_SERVICE, &payer)
                .expect("Entry::new")
                .set_password(
                    stellar_strkey::ed25519::PrivateKey(seed)
                        .as_unredacted()
                        .to_string()
                        .as_str(),
                )
                .expect("seed signer");
        }
        let mut simulate = Simulate {
            payer: payer_address(&payer),
            fail_signed: false,
            on_signed: None,
            signed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let log_dir = home.path().join("audit");
        configure(&mut simulate, &log_dir.join(format!("{name}.jsonl")));
        let signed = Arc::clone(&simulate.signed);
        let mock = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(simulate)
            .mount(&mock)
            .await;
        let profile = stage_profile(name, &payer, home.path(), &mock.uri());
        crate::common::identity_fixture::store_signer_identity_of_seed(name, &profile, seed);
        StageCase {
            _home: home,
            _guard: guard,
            _mock: mock,
            profile,
            signed,
        }
    }

    /// Seeds a validated authorization state for the GC command's join tests.
    pub(in crate::commands) async fn gc_authorization_fixture(
        status: stellar_agent_mpp::AuthorizationStatus,
        nonce: &str,
    ) -> impl Sized {
        use stellar_agent_mpp::{AuthorizationRecord, AuthorizationStatus as S};
        let name = "gc-mpp";
        let case = stage_case(name, [0x69; 32], false, |_, _| {}).await;
        stellar_agent_core::profile::loader::save(name, &case.profile).expect("save GC profile");
        let now = (stellar_agent_network::clock::now_ms().expect("clock") / 1_000).cast_signed();
        let selected = select_and_validate(&sponsored_challenge(1), now).expect("GC challenge");
        let rpc = StellarSponsoredRpc::new(
            stellar_agent_network::StellarRpcClient::new(&case.profile.rpc_url).expect("GC RPC"),
        );
        let prepared = prepare_sponsored(
            selected,
            &case.profile.mcp_signer_default.account,
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            &rpc,
        )
        .await
        .expect("prepare GC authorization");
        let record = AuthorizationRecord::new(
            name,
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            &prepared,
            now,
        )
        .expect("GC authorization record");
        let mut wire = serde_json::to_value(record).expect("encode GC authorization");
        wire["status"] = serde_json::to_value(status).expect("encode GC status");
        if status != S::Prepared {
            wire["approval_nonce"] = json!(nonce);
        }
        if matches!(
            status,
            S::DeliveryPending
                | S::Authorized
                | S::AuthorizedWithheld
                | S::ReceiptObserved
                | S::Settled
        ) {
            wire["credential_digest"] = json!(([3; 32]));
            wire["policy_accounted"] = json!(true);
        }
        if status == S::ReceiptObserved {
            wire["host_observation"] = json!({
                "receipt_digest": ([4; 32]), "reference_digest": ([5; 32]), "observed_at": now
            });
        }
        if status == S::Settled {
            wire["ledger_outcome"] =
                json!({"outcome": "settled", "ledger": 7, "reconciled_at": now});
        }
        let state = MppAuthorizationStore::open_for_prepare(
            name,
            &case.profile,
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .expect("open GC authorization store");
        state
            .insert_prepared(
                serde_json::from_value(wire).expect("decode GC authorization"),
                now,
            )
            .expect("store GC authorization");
        let states = state
            .states_by_approval_nonce()
            .expect("GC evidence states");
        if status == S::Prepared {
            assert!(states.is_empty(), "prepared records have no approval nonce");
        } else {
            assert_eq!(states.get(nonce), Some(&status));
        }
        case
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn cli_commit_failure_at_the_sign_call_records_signing() {
        let case = stage_case("cli-stage-signing", [0x61; 32], false, |_, _| {}).await;
        let (state, record) = prepare_charge(
            &case.profile,
            "cli-stage-signing",
            &sponsored_challenge(1),
            None,
        )
        .await;
        let code = commit(&case.profile, "cli-stage-signing", &state, &record).await;
        assert_eq!(code, 1);
        assert_eq!(case.signed.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_withheld_after_booking(&case.profile, &record, "signing", true);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn cli_commit_failure_at_the_send_records_resimulation() {
        let case = stage_case("cli-stage-resim", [0x62; 32], true, |simulate, _| {
            simulate.fail_signed = true;
        })
        .await;
        let (state, record) = prepare_charge(
            &case.profile,
            "cli-stage-resim",
            &sponsored_challenge(2),
            None,
        )
        .await;
        let code = commit(&case.profile, "cli-stage-resim", &state, &record).await;
        assert_eq!(code, 1);
        assert_eq!(case.signed.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_withheld_after_booking(&case.profile, &record, "resimulation", true);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn cli_commit_failure_before_the_sign_call_records_pre_signing() {
        let case = stage_case("cli-stage-pre", [0x63; 32], true, |_, _| {}).await;
        let (state, record) = prepare_charge(
            &case.profile,
            "cli-stage-pre",
            &sponsored_challenge(3),
            None,
        )
        .await;
        // The same profile with another signer: the payer check refuses before
        // the sign call.
        let mut other = case.profile.clone();
        other.mcp_signer_default.account = g_strkey([0x64; 32]);
        let code = commit(&other, "cli-stage-pre", &state, &record).await;
        assert_eq!(code, 1);
        assert_eq!(case.signed.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_withheld_after_booking(&case.profile, &record, "pre_signing", false);
    }

    /// The commit after a slow preparation counts from its own clock reading, so
    /// the signed entry does not outlive the challenge.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_slow_preparation_does_not_extend_the_signature() {
        use stellar_agent_core::protocol_consts::ESTIMATED_LEDGER_CLOSE_SECONDS;

        /// The preparation began this long ago: several ledgers, and short enough
        /// that the challenge still passes the check against the older time.
        const PREPARATION_MS: u64 = 30_000;
        const NAME: &str = "cli-slow-prepare";

        let case = stage_case(NAME, [0x6b; 32], true, |_, _| {}).await;
        let context = testnet_context(&case.profile).ok().expect("context");
        let args = challenge_args(case._home.path(), &sponsored_challenge(13));
        let began_ms = stellar_agent_network::clock::now_ms().expect("clock") - PREPARATION_MS;
        let code =
            prepare_and_authorize_without_state(&context, &args, NAME, &case.profile, began_ms)
                .await;
        assert_eq!(code, 0);

        // The last request is the re-simulation, which carries the signed entry.
        let requests = case._mock.received_requests().await.expect("requests");
        let body: serde_json::Value =
            serde_json::from_slice(&requests.last().expect("request").body).expect("JSON-RPC body");
        let TransactionEnvelope::Tx(envelope) = TransactionEnvelope::from_xdr_base64(
            body["params"]["transaction"].as_str().expect("envelope"),
            Limits::none(),
        )
        .expect("decodable envelope") else {
            unreachable!("v1 envelope");
        };
        let OperationBody::InvokeHostFunction(host) = &envelope.tx.operations[0].body else {
            unreachable!("contract invocation");
        };
        let SorobanCredentials::Address(credentials) = &host.auth[0].credentials else {
            unreachable!("address credentials");
        };
        let signed_ledgers = u64::from(credentials.signature_expiration_ledger - LATEST_LEDGER);
        assert!(
            signed_ledgers * u64::from(ESTIMATED_LEDGER_CLOSE_SECONDS)
                <= MPP_CHALLENGE_LIFETIME_SECS,
            "the entry lives {signed_ledgers} ledgers"
        );
    }

    /// The commit counts from the time after the key store calls that precede it.
    /// A challenge that expires while one of them waits is refused and nothing is
    /// signed.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_challenge_that_expires_at_a_key_store_call_signs_nothing() {
        use stellar_agent_core::profile::schema::signer_identity_entry_ref;
        use stellar_agent_test_support::keyring_mock::{ReadHook, hook_reads};

        const NAME: &str = "cli-slow-key-store";
        let case = stage_case(NAME, [0x6e; 32], true, |_, _| {}).await;
        let (state, record) =
            prepare_charge(&case.profile, NAME, &sponsored_challenge(14), None).await;
        let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(
            stellar_agent_network::clock::now_ms().expect("clock"),
        ));
        // The identity record is read between the first check and the commit.
        let identity = signer_identity_entry_ref(&case.profile.mcp_signer_default);
        let expiry_ms =
            stellar_agent_mpp::service::unix_secs_to_ms(record.expires_at()).expect("expiry");
        let _hooks = hook_reads(vec![ReadHook::new(
            &identity.service,
            &identity.account,
            Arc::new(move || clock.set(expiry_ms)),
        )])
        .expect("read hook");

        assert_eq!(commit(&case.profile, NAME, &state, &record).await, 1);
        assert_eq!(last_rendered()["error"]["code"], "mpp.challenge_expired");
        assert_eq!(case.signed.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            state
                .load(record.authorization_id())
                .expect("record")
                .status(),
            stellar_agent_mpp::AuthorizationStatus::Ready
        );
    }

    /// A case whose anchored audit log is cut off when the signed entry reaches
    /// the RPC. `fail_signed` decides the answer to that entry.
    async fn log_cut_off_at_the_send(name: &str, seed: [u8; 32], fail_signed: bool) -> StageCase {
        let case = stage_case(name, seed, true, |simulate, log| {
            let log = log.to_path_buf();
            simulate.fail_signed = fail_signed;
            simulate.on_signed = Some(Arc::new(move || {
                fs::write(&log, b"").expect("roll the audit log back");
            }));
        })
        .await;
        // A non-empty, anchored log, so the rollback is a mismatch.
        let access = stellar_agent_network::keyring::keyed_audit_access(
            &case.profile,
            name,
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .expect("audit access");
        stellar_agent_core::audit_log::AuditWriterRegistry::get_or_open_keyed(
            name,
            &case.profile.audit_log_path,
            access,
        )
        .expect("writer")
        .lock()
        .expect("lock")
        .write_entry(AuditEntry::new_tool_invocation(NewToolInvocation::new(
            "test",
            "stellar:testnet",
            vec![],
            PolicyDecision::Allow,
            "anchor-row",
        )))
        .expect("anchor row");
        case
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn cli_withheld_row_write_failure_is_logged_and_the_primary_error_returned() {
        use stellar_agent_test_support::CaptureWriter;

        let case = log_cut_off_at_the_send("cli-stage-logged", [0x65; 32], true).await;
        let (state, record) = prepare_charge(
            &case.profile,
            "cli-stage-logged",
            &sponsored_challenge(4),
            None,
        )
        .await;

        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let code = commit(&case.profile, "cli-stage-logged", &state, &record).await;
        drop(guard);

        assert_eq!(code, 1, "the primary error is returned");
        let logs = capture.captured_str();
        let line = logs
            .lines()
            .find(|line| line.contains("mpp_authorization_withheld"))
            .unwrap_or_else(|| unreachable!("the refused withheld row is logged: {logs}"));
        assert!(line.contains("ERROR"), "{line}");
        assert!(line.contains("audit.tip_anchor_mismatch"), "{line}");
        assert!(line.contains("resimulation"), "{line}");
    }

    /// The strict authorized row withholds the credential, and the command
    /// answers with the audit code instead of the uniform state refusal.
    #[tokio::test]
    #[serial_test::serial]
    async fn cli_authorized_row_write_failure_withholds_the_credential() {
        const NAME: &str = "cli-authorized-row";
        let case = log_cut_off_at_the_send(NAME, [0x6b; 32], false).await;
        let (state, record) =
            prepare_charge(&case.profile, NAME, &sponsored_challenge(6), None).await;
        assert_eq!(commit(&case.profile, NAME, &state, &record).await, 1);
        assert_eq!(case.signed.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            last_rendered()["error"]["code"],
            "audit.tip_anchor_mismatch"
        );
    }

    /// A consent row queued while this process held the writer is in the log
    /// when the signed entry reaches the RPC. While the approval store is held,
    /// the commit names the lock. The commit itself holds no store during that
    /// request, and has spent the approval before it.
    #[tokio::test]
    #[serial_test::serial]
    async fn cli_commit_drains_a_queued_consent_row_before_the_signed_resimulation() {
        use stellar_agent_core::approval::{ConsentAudit, Surface, attest_and_persist};
        use stellar_agent_core::audit_log::{AuditOutbox, AuditWriterRegistry};

        const NAME: &str = "cli-consent-drain";
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_in_handler = Arc::clone(&seen);
        let case = stage_case(NAME, [0x66; 32], true, |simulate, log| {
            let log = log.to_path_buf();
            simulate.on_signed = Some(Arc::new(move || {
                let approvals = open_mpp_approval_store(default_approval_dir(), NAME)
                    .expect("the commit holds no approval store");
                seen_in_handler.lock().expect("seen").push((
                    stellar_agent_test_support::read_or_empty(&log)
                        .contains(r#""kind":"approval_attested""#),
                    approvals
                        .snapshot(0)
                        .iter()
                        .map(|view| view.kind_name)
                        .collect::<Vec<_>>(),
                ));
            }));
        })
        .await;
        let attestation_key = [0x4b_u8; 32];
        keyring_core::Entry::new(
            &case.profile.attestation_key_id.service,
            &case.profile.attestation_key_id.account,
        )
        .expect("Entry::new")
        .set_password(&URL_SAFE_NO_PAD.encode(attestation_key))
        .expect("seed attestation key");
        let mut approvals =
            open_mpp_approval_store(default_approval_dir(), NAME).expect("approval store");
        let (state, record) = prepare_charge(
            &case.profile,
            NAME,
            &sponsored_challenge(5),
            Some(&mut approvals),
        )
        .await;
        let nonce = record
            .approval_nonce()
            .expect("approval required")
            .to_owned();

        // An earlier keyed call caches the writer in this process.
        let access = stellar_agent_network::keyring::keyed_audit_access(
            &case.profile,
            NAME,
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .expect("access");
        let _cached =
            AuditWriterRegistry::get_or_open_keyed(NAME, &case.profile.audit_log_path, access)
                .expect("writer cached");

        // `approve --id` beside this process: queue the row, then persist.
        let entry = approvals.get(&nonce).expect("pending entry").clone();
        let outbox = AuditOutbox::for_log(
            &case.profile.audit_log_path,
            stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                &case.profile.audit_log_hash_chain_key_id,
                &case.profile.audit_log_path,
            ),
        );
        attest_and_persist(
            &mut approvals,
            &entry,
            &attestation_key,
            &stellar_agent_core::approval::fixtures::standard_binding(NAME),
            Surface::Cli,
            ConsentAudit::Outbox(&outbox),
            stellar_agent_core::approval::ConsentAuthorization::Standard(
                &stellar_agent_core::approval::AttestedApprover::Local,
            ),
            |_, _| Err("no grant".to_owned()),
        )
        .expect("approve");
        assert_eq!(commit(&case.profile, NAME, &state, &record).await, 1);
        let refused = last_rendered();
        assert_eq!(refused["error"]["code"], "mpp.state_unavailable");
        assert_eq!(
            refused["error"]["message"],
            "The MPP state or the approval store is locked"
        );
        drop(approvals);

        let code = commit(&case.profile, NAME, &state, &record).await;
        assert_eq!(code, 0, "the commit succeeds");
        assert_eq!(
            *seen.lock().expect("seen"),
            vec![(true, vec!["Consumed"])],
            "the consent row must be in the log when the signed entry reaches the RPC"
        );
        let authorized = single_row(&case.profile, "mpp_charge_authorized");
        assert_eq!(authorized["tool"], "stellar_mpp_charge_commit");
        assert_eq!(authorized["chain_id"], "stellar:testnet");
        assert_eq!(
            authorized["authorization_id_hash"],
            sha256_hex(record.authorization_id().as_bytes())
        );
        assert_eq!(
            authorized["fingerprint_hash"],
            hex::encode(record.fingerprint())
        );
        assert_eq!(
            authorized["legs"],
            json!([{
                "action": "mpp_charge",
                "amount": "10000000",
                "asset": CONTRACT,
                "destination_redacted": stellar_agent_core::observability::RedactedStrkey::from_full(RECIPIENT).as_str(),
            }])
        );
        assert_eq!(
            authorized["payer_redacted"],
            stellar_agent_core::observability::RedactedStrkey::from_full(
                &case.profile.mcp_signer_default.account,
            )
            .as_str()
        );
        assert_eq!(authorized["approval_present"], true);
        assert_eq!(authorized["policy_decision"], "allow");
    }

    /// Commits one charge for a saved profile. The authorized row leaves an
    /// anchored log, and the credential is the last rendered envelope.
    async fn authorized_charge(
        name: &str,
        seed: [u8; 32],
        round: u8,
    ) -> (
        StageCase,
        MppAuthorizationStore,
        stellar_agent_mpp::AuthorizationRecord,
    ) {
        let case = stage_case(name, seed, true, |_, _| {}).await;
        stellar_agent_core::profile::loader::save(name, &case.profile).expect("save profile");
        let (state, record) =
            prepare_charge(&case.profile, name, &sponsored_challenge(round), None).await;
        assert_eq!(commit(&case.profile, name, &state, &record).await, 0);
        (case, state, record)
    }

    /// A payment service names its own challenge, and the credential repeats
    /// that name. Its control and format characters leave the wallet escaped.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn cli_credential_escapes_the_text_of_the_service() {
        // A terminal control introducer and a character that reorders text.
        const ID: &str = "id\u{9b}\u{202e}";
        let case = stage_case("mpp-escape", [0x6e; 32], true, |_, _| {}).await;
        let expires = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(
                stellar_agent_network::clock::now_ms().expect("clock") / 1_000
                    + MPP_CHALLENGE_LIFETIME_SECS,
            );
        let challenge = ChallengeInput::Mcp {
            challenges: vec![json!({
                "id": ID, "realm": "merchant", "method": "stellar", "intent": "charge",
                "expires": stellar_agent_core::timefmt::format_rfc3339_utc(expires),
                "request": {
                    "amount": "10000000", "currency": CONTRACT, "recipient": RECIPIENT,
                    "methodDetails": {"network": "stellar:testnet", "feePayer": true}
                }
            })],
            selected_challenge_id: None,
            context: stellar_agent_mpp::McpRequestContext::from_params(
                "merchant",
                stellar_agent_mpp::McpOperationKind::Tool,
                "charge",
                None,
            )
            .expect("context"),
        };
        let (state, record) = prepare_charge(&case.profile, "mpp-escape", &challenge, None).await;
        crate::common::render::take_rendered_raw_for_test();
        assert_eq!(
            commit(&case.profile, "mpp-escape", &state, &record).await,
            0
        );
        let rendered = crate::common::render::take_rendered_raw_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert!(rendered[0].contains("id\\u009b\\u202e"), "{rendered:?}");
        assert!(
            !rendered[0].contains(['\u{9b}', '\u{202e}']),
            "{rendered:?}"
        );
    }

    /// Runs a command once while the audit log is cut off, then again with the
    /// log restored, and returns the stored authorization as the refused run
    /// left it.
    ///
    /// The refusal says that the state is stored and ends with `next_step`,
    /// and the repeated run changes nothing in the stored authorization.
    async fn refused_then_repeated(
        profile: &Profile,
        state: &MppAuthorizationStore,
        record: &stellar_agent_mpp::AuthorizationRecord,
        next_step: &str,
        run: impl AsyncFn() -> i32,
    ) -> stellar_agent_mpp::AuthorizationRecord {
        let anchored = fs::read(&profile.audit_log_path).expect("anchored log");
        fs::write(&profile.audit_log_path, b"").expect("cut the audit log off");
        assert_eq!(run().await, 1);
        let error = last_rendered()["error"].take();
        assert_eq!(error["code"], "audit.tip_anchor_mismatch");
        assert_eq!(
            error["details"],
            json!({"state_stored": true, "authorization_id": record.authorization_id()})
        );
        let message = error["message"].as_str().expect("message");
        assert!(message.ends_with(next_step), "{message}");
        let refused = state.load(record.authorization_id()).expect("record");
        fs::write(&profile.audit_log_path, anchored).expect("restore the audit log");
        assert_eq!(run().await, 0);
        let repeated = state.load(record.authorization_id()).expect("record");
        assert_eq!(
            serde_json::to_value(repeated).expect("record JSON"),
            serde_json::to_value(&refused).expect("record JSON"),
            "the repeated run changes no state"
        );
        refused
    }

    /// A receipt whose row cannot be written answers the audit code and stays
    /// in the state; the repeated command writes the one row.
    #[tokio::test]
    #[serial_test::serial]
    async fn cli_receipt_row_failure_is_answered_and_a_repeat_writes_one_row() {
        const NAME: &str = "cli-receipt-row";
        let (case, state, record) = authorized_charge(NAME, [0x6c; 32], 7).await;
        let receipt_file = case._home.path().join("receipt.json");
        fs::write(&receipt_file, MPP_RECEIPT).expect("write receipt");
        let digest = sha256_hex(MPP_RECEIPT.as_bytes());
        let args = MppReceiptArgs {
            profile: Some(NAME.to_owned()),
            authorization_id: record.authorization_id().to_owned(),
            transport: ReceiptTransport::Mcp,
            receipt_stdin: false,
            receipt_file: Some(receipt_file),
        };
        let next_step = format!(
            ". The receipt is stored; its audit row is not confirmed. When the audit log works \
             again, repeat this call with the same receipt to write the row. Then call \
             `stellar-agent mpp settlement reconcile --authorization-id {} --profile \
             cli-receipt-row` with the transaction hash in `--reference-stdin` or \
             `--reference-file`.",
            record.authorization_id()
        );
        let refused =
            refused_then_repeated(&case.profile, &state, &record, &next_step, async || {
                record_receipt(&args)
            })
            .await;
        assert_eq!(
            refused.status(),
            stellar_agent_mpp::AuthorizationStatus::ReceiptObserved
        );
        assert_eq!(
            refused
                .host_observation()
                .map(|observed| hex::encode(observed.receipt_digest)),
            Some(digest.clone())
        );

        let row = single_row(&case.profile, "mpp_receipt_observed");
        assert_eq!(row["tool"], "stellar_mpp_record_receipt");
        assert_eq!(row["chain_id"], "stellar:testnet");
        assert_eq!(
            row["authorization_id_hash"],
            sha256_hex(record.authorization_id().as_bytes())
        );
        assert_eq!(row["receipt_digest"], digest);
        assert_eq!(row["transaction_reference_redacted"], MPP_TX_HASH_REDACTED);
        assert_eq!(row["source_transport"], "mcp");
        assert_eq!(row["claimed_status"], "success");
    }

    /// Lets the endpoint report the settlement of the credential that
    /// [`authorized_charge`] rendered last, and returns the transaction hash.
    async fn serve_settlement(case: &StageCase) -> String {
        use stellar_agent_network::signing::{
            SoftwareSigningKey, envelope_signing::attach_signature,
        };

        let rendered = last_rendered();
        let authorization = rendered["data"]["credential"]["authorization"]
            .as_str()
            .expect("HTTP credential");
        let signed = attach_signature(
            &mpp_server_envelope(authorization),
            &SoftwareSigningKey::new_from_bytes(MPP_SERVER_SEED),
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
        )
        .await
        .expect("server signature");
        serve_mpp_settlement(&case._mock, &signed).await
    }

    /// Runs `mpp settlement reconcile` for `record` with `hash` in a file.
    async fn reconcile_by_file(
        case: &StageCase,
        name: &str,
        record: &stellar_agent_mpp::AuthorizationRecord,
        hash: &str,
    ) -> i32 {
        let reference_file = case._home.path().join("reference.txt");
        fs::write(&reference_file, hash).expect("write reference");
        reconcile(MppReconcileArgs {
            profile: Some(name.to_owned()),
            authorization_id: record.authorization_id().to_owned(),
            reference_stdin: false,
            reference_file: Some(reference_file),
        })
        .await
    }

    /// The command stores the settlement of an interrupted charge. The
    /// endpoint gives each charge the same nonce, and the fixed clock the same
    /// expiry, so the settlement of the first charge also proves the second.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn cli_reconcile_settles_an_interrupted_charge() {
        const NAME: &str = "cli-settle-interrupted";
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(
            stellar_agent_network::clock::now_ms().expect("clock"),
        );
        let (case, _state, _record) = authorized_charge(NAME, [0x6e; 32], 9).await;
        let hash = serve_settlement(&case).await;
        let (state, record) =
            prepare_charge(&case.profile, NAME, &sponsored_challenge(10), None).await;
        let (id, now) = (record.authorization_id(), record.updated_at());
        state.claim_ready(id, now).expect("claim");
        state.mark_indeterminate(id, now).expect("interrupted");

        assert_eq!(reconcile_by_file(&case, NAME, &record, &hash).await, 0);
        assert_eq!(last_rendered()["data"]["outcome"], "settled");
        assert_eq!(
            state.load(id).expect("record").status(),
            stellar_agent_mpp::AuthorizationStatus::Settled
        );
    }

    /// A settlement whose row cannot be written answers the audit code and
    /// keeps its ledger outcome; the repeated command writes the one row.
    #[tokio::test]
    #[serial_test::serial]
    async fn cli_settlement_row_failure_is_answered_and_a_repeat_writes_one_row() {
        const NAME: &str = "cli-settlement-row";
        let (case, state, record) = authorized_charge(NAME, [0x6d; 32], 8).await;
        let hash = serve_settlement(&case).await;
        let next_step = format!(
            ". The outcome is stored; its audit row is not confirmed. Read it with \
             `stellar-agent mpp authorization status --authorization-id {} --profile \
             cli-settlement-row`. When the audit log works again, repeat this call to write the \
             row.",
            record.authorization_id()
        );
        let refused =
            refused_then_repeated(&case.profile, &state, &record, &next_step, async || {
                reconcile_by_file(&case, NAME, &record, &hash).await
            })
            .await;
        assert_eq!(
            refused.status(),
            stellar_agent_mpp::AuthorizationStatus::Settled
        );
        assert!(matches!(
            refused.ledger_outcome(),
            stellar_agent_mpp::state::LedgerOutcome::Settled { ledger: 1_234, .. }
        ));

        let row = single_row(&case.profile, "mpp_settlement_reconciled");
        assert_eq!(row["tool"], "stellar_mpp_reconcile_transaction");
        assert_eq!(row["chain_id"], "stellar:testnet");
        assert_eq!(
            row["authorization_id_hash"],
            sha256_hex(record.authorization_id().as_bytes())
        );
        assert_eq!(
            row["transaction_reference_redacted"],
            stellar_agent_core::hex::redact_hex_first8_last8(&hash)
        );
        assert_eq!(row["ledger"], 1_234);
        assert_eq!(row["verified_outcome"], "settled");
    }

    /// Names an RPC credential in `profile` and stores `value` for it, or
    /// leaves the entry absent, then saves the profile as `name`.
    fn save_with_rpc_credential(profile: &mut Profile, name: &str, value: Option<&str>) {
        use stellar_agent_core::profile::schema::{
            KeyringEntryRef, PrimaryProviderRecord, RpcCredentialPlacement,
        };
        let entry = KeyringEntryRef::new("stellar-agent-rpc-mpp-test", "primary");
        let stored = keyring_core::Entry::new(&entry.service, &entry.account).expect("entry");
        match value {
            Some(value) => stored.set_password(value).expect("store the credential"),
            // The entry is absent on the first call.
            None => drop(stored.delete_credential()),
        }
        let placement = RpcCredentialPlacement::Header {
            name: RPC_CREDENTIAL_HEADER.to_owned(),
        };
        profile
            .providers
            .get_or_insert_with(Default::default)
            .primary = Some(
            PrimaryProviderRecord::new("Primary RPC", "127.0.0.1")
                .with_credential(entry, placement),
        );
        stellar_agent_core::profile::loader::save(name, profile).expect("save profile");
    }

    /// Reconciles `authorization_id` with a transaction hash.
    async fn reconcile_hash(home: &Path, name: &str, authorization_id: &str) -> i32 {
        let reference_file = home.join("reference.txt");
        fs::write(&reference_file, "ab".repeat(32)).expect("write reference");
        reconcile(MppReconcileArgs {
            profile: Some(name.to_owned()),
            authorization_id: authorization_id.to_owned(),
            reference_stdin: false,
            reference_file: Some(reference_file),
        })
        .await
    }

    /// A charge and a reconciliation send the credential on every request to
    /// an endpoint that answers HTTP 401 without it.
    #[tokio::test]
    #[serial_test::serial]
    async fn cli_mpp_commands_send_the_primary_credential() {
        const NAME: &str = "cli-credential";
        let mut case = stage_case(NAME, [0x6e; 32], true, |_, _| {}).await;
        require_rpc_credential(&case._mock).await;
        wiremock::Mock::given(wiremock::matchers::body_partial_json(
            json!({"method": "getTransaction"}),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            json!({"status": "NOT_FOUND", "latestLedger": 2000, "oldestLedger": 1}),
        ))
        .with_priority(2)
        .mount(&case._mock)
        .await;
        save_with_rpc_credential(&mut case.profile, NAME, Some(RPC_CREDENTIAL));

        let args = MppAuthorizeArgs {
            profile: Some(NAME.to_owned()),
            ..challenge_args(case._home.path(), &sponsored_challenge(13))
        };
        assert_eq!(authorize(args).await, 0, "{}", last_rendered());
        assert_eq!(case.signed.load(std::sync::atomic::Ordering::SeqCst), 1);
        let id = last_rendered()["data"]["authorization_id"]
            .as_str()
            .expect("authorization_id")
            .to_owned();
        assert_eq!(reconcile_hash(case._home.path(), NAME, &id).await, 1);
        assert_eq!(
            last_rendered()["error"]["code"],
            "mpp.reconciliation_unavailable"
        );
        let requests = case._mock.received_requests().await.expect("requests");
        assert!(requests.iter().all(carries_rpc_credential));
    }

    /// An endpoint that refuses the configured credential gives its own code from
    /// the charge, its commit and the reconciliation, and the text names no
    /// endpoint and no key. HTTP 500 at the same request keeps the code of the
    /// command. Every request carries the key.
    ///
    /// A refused charge stores and signs nothing, and a refused ledger read
    /// leaves the charge ready. Only the re-simulation follows a signature: its
    /// answer names the signed request, and the charge stays indeterminate.
    #[tokio::test]
    #[serial_test::serial]
    async fn cli_mpp_commands_report_a_refused_credential() {
        use stellar_agent_core::profile::ownership::mpp_state_absent;
        use stellar_agent_mpp::AuthorizationStatus;
        use stellar_agent_test_support::rpc_requests;

        const REFUSED: &str = "network.rpc_credential_refused";
        for (status, name, failed, unavailable) in [
            (401, "cli-refused-401", REFUSED, REFUSED),
            (403, "cli-refused-403", REFUSED, REFUSED),
            (
                500,
                "cli-refused-500",
                "mpp.simulation_failed",
                "mpp.reconciliation_unavailable",
            ),
        ] {
            let mut case = stage_case(name, [0x70; 32], true, |_, _| {}).await;
            save_with_rpc_credential(&mut case.profile, name, Some(RPC_CREDENTIAL));
            let answer = async |method: &str| {
                answer_with_status(&case._mock, json!({"method": method}), status).await
            };
            let refusal = |expected: &str| {
                let rendered = last_rendered();
                assert_eq!(rendered["error"]["code"], expected, "{status}: {rendered}");
                assert_hides_endpoint_and_credential(&rendered.to_string(), &case._mock);
                rendered
            };

            let answered = answer("simulateTransaction").await;
            let args = MppAuthorizeArgs {
                profile: Some(name.to_owned()),
                ..challenge_args(case._home.path(), &sponsored_challenge(16))
            };
            assert_eq!(authorize(args).await, 1);
            assert!(refusal(failed)["error"]["details"].is_null());
            assert!(mpp_state_absent(case._home.path(), name));
            // The unsigned simulation is the first request, and a signature
            // needs a ledger read after it.
            assert_eq!(rpc_requests(&case._mock).await.len(), 1);
            drop(answered);

            let (state, record) =
                prepare_charge(&case.profile, name, &sponsored_challenge(17), None).await;
            let id = record.authorization_id();
            let stored = || state.load(id).expect("record").status();
            let answered = answer("getLatestLedger").await;
            assert_eq!(commit(&case.profile, name, &state, &record).await, 1);
            assert!(refusal(failed)["error"]["details"].is_null());
            assert_eq!(stored(), AuthorizationStatus::Ready);
            drop(answered);

            let answered = answer("simulateTransaction").await;
            assert_eq!(commit(&case.profile, name, &state, &record).await, 1);
            let signed = refusal(failed);
            assert!(
                signed["error"]["details"]["signature_expiration_ledger"].is_u64(),
                "{signed}"
            );
            drop(answered);

            assert_eq!(stored(), AuthorizationStatus::Indeterminate);
            let _answered = answer("getTransaction").await;
            assert_eq!(reconcile_hash(case._home.path(), name, id).await, 1);
            refusal(unavailable);
            assert_eq!(stored(), AuthorizationStatus::Indeterminate);

            let requests = case._mock.received_requests().await.expect("requests");
            assert!(requests.iter().all(carries_rpc_credential));
        }
    }

    /// Without a usable client the charge, its commit and the reconciliation
    /// answer the fault and send no request.
    #[tokio::test]
    #[serial_test::serial]
    async fn cli_mpp_commands_report_a_primary_client_fault() {
        const NAME: &str = "cli-client-fault";
        let case = stage_case(NAME, [0x6f; 32], true, |_, _| {}).await;
        let (state, record) =
            prepare_charge(&case.profile, NAME, &sponsored_challenge(14), None).await;
        let before = case
            ._mock
            .received_requests()
            .await
            .expect("requests")
            .len();
        let authorize_args = || MppAuthorizeArgs {
            profile: Some(NAME.to_owned()),
            ..challenge_args(case._home.path(), &sponsored_challenge(15))
        };
        for (value, code) in [
            (None, "auth.keyring_not_found"),
            (Some(""), "network.rpc_credential_refused"),
        ] {
            let mut profile = case.profile.clone();
            save_with_rpc_credential(&mut profile, NAME, value);
            assert_eq!(authorize(authorize_args()).await, 1);
            assert_eq!(last_rendered()["error"]["code"], code, "authorize");
            assert_eq!(commit(&profile, NAME, &state, &record).await, 1);
            assert_eq!(last_rendered()["error"]["code"], code, "commit");
            let id = record.authorization_id();
            assert_eq!(reconcile_hash(case._home.path(), NAME, id).await, 1);
            assert_eq!(last_rendered()["error"]["code"], code, "reconcile");
        }

        // A profile file with this URL does not load, so the steps after the
        // load take the profile from here.
        let mut profile = case.profile.clone();
        profile.rpc_url = "ftp://transport.invalid".to_owned();
        let context = testnet_context(&profile).ok().expect("context");
        let now_ms = stellar_agent_network::clock::now_ms().expect("clock");
        let args = authorize_args();
        let authorized =
            prepare_and_authorize_without_state(&context, &args, NAME, &profile, now_ms).await;
        assert_eq!(authorized, 1);
        assert_eq!(
            last_rendered()["error"]["code"],
            "network.rpc_unreachable",
            "authorize"
        );
        assert_eq!(commit(&profile, NAME, &state, &record).await, 1);
        assert_eq!(
            last_rendered()["error"]["code"],
            "network.rpc_unreachable",
            "commit"
        );
        assert_eq!(
            case._mock
                .received_requests()
                .await
                .expect("requests")
                .len(),
            before
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn early_observation_precedes_window_gate() {
        use crate::commands::submission_record::intent_gate_fixture::IntentGateState;
        for (name, fresh) in [("intent-mpp-fresh", true), ("intent-mpp", false)] {
            let mut case = stage_case(name, [0x67; 32], false, |_, _| {}).await;
            let (stored, attempts): (_, &[bool]) = if fresh {
                (None, &[false, true])
            } else {
                let charge =
                    prepare_charge(&case.profile, name, &sponsored_challenge(12), None).await;
                (Some(charge), &[false, false, true])
            };
            let context = testnet_context(&case.profile).ok().expect("fixture");
            let descriptor = policy_descriptor(&context, "stellar_mpp_charge_commit");
            let state = IntentGateState::seed_for_tool(name, &mut case.profile, &descriptor).await;
            let audit_key = &case.profile.audit_log_hash_chain_key_id;
            keyring_core::Entry::new(&audit_key.service, &audit_key.account)
                .expect("fixture")
                .delete_credential()
                .expect("fixture");
            for &after in attempts {
                if after {
                    state.after_retention();
                }
                let before = state.bytes();
                take_rendered_for_test();
                let code = if let Some((authorization, record)) = &stored {
                    commit_cli(&context, name, &case.profile, authorization, record).await
                } else {
                    let args = challenge_args(case._home.path(), &sponsored_challenge(12));
                    prepare_and_authorize_without_state(
                        &context,
                        &args,
                        name,
                        &case.profile,
                        stellar_agent_network::clock::now_ms().expect("clock"),
                    )
                    .await
                };
                assert_eq!(code, 1);
                assert_eq!(
                    last_rendered()["error"]["code"],
                    if after {
                        "audit.chain_key_unavailable"
                    } else {
                        "mpp.approval_invalid"
                    }
                );
                state.assert_closed(&case.profile, u32::from(!after)).await;
                assert_eq!(case.signed.load(std::sync::atomic::Ordering::SeqCst), 0);
                if after {
                    assert_eq!(state.bytes(), before);
                }
            }
        }
    }
}
